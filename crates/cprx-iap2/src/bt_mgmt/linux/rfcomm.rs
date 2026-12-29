// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct `AF_BLUETOOTH` / `BTPROTO_RFCOMM` socket connect and peer-channel inspection.

use super::{AF_BLUETOOTH, OwnedFdGuard};
use crate::bt_cache::{MAX_RFCOMM_CHANNEL, MIN_RFCOMM_CHANNEL};
use crate::bt_mgmt::{
    DirectRfcommErrnoClass, DirectRfcommOutcome, classify_direct_rfcomm_errno, mac_to_bdaddr_le,
};
use std::io;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

const BTPROTO_RFCOMM: libc::c_int = 3;
const SOL_BLUETOOTH: libc::c_int = 274;
const BT_SECURITY: libc::c_int = 4;
const BT_SECURITY_MEDIUM: u8 = 2;

#[repr(C)]
struct SockAddrRc {
    rc_family: libc::sa_family_t,
    rc_bdaddr: [u8; 6],
    rc_channel: u8,
}

#[repr(C)]
struct BtSecurity {
    level: u8,
    key_size: u8,
}

/// Queries the remote RFCOMM server channel (`1..=30`) on a connected `AF_BLUETOOTH` socket
/// (used inside BlueZ `Profile1.NewConnection` on `IAP2_CLIENT_PROFILE_PATH` to learn iPhone's
/// dynamically assigned `IAP2_PHONE_UUID` RFCOMM channel).
pub fn get_rfcomm_peer_channel(fd: RawFd) -> Option<u8> {
    let mut sa = SockAddrRc {
        rc_family: 0,
        rc_bdaddr: [0u8; 6],
        rc_channel: 0,
    };
    let mut len = std::mem::size_of::<SockAddrRc>() as libc::socklen_t;
    // SAFETY: `fd` is a socket descriptor and `&mut sa` / `&mut len` are valid writable buffers.
    let rc = unsafe { libc::getpeername(fd, (&raw mut sa).cast::<libc::sockaddr>(), &mut len) };
    if rc != 0 {
        return None;
    }
    if libc::c_int::from(sa.rc_family) == AF_BLUETOOTH
        && (MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&sa.rc_channel)
    {
        Some(sa.rc_channel)
    } else {
        None
    }
}

fn prepare_rfcomm_socket(local_adapter_mac: Option<[u8; 6]>) -> Result<OwnedFdGuard, String> {
    // SAFETY: `libc::socket` takes integer constants and returns a fresh fd or `-1`.
    let fd = unsafe {
        libc::socket(
            AF_BLUETOOTH,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            BTPROTO_RFCOMM,
        )
    };
    if fd < 0 {
        return Err(format!(
            "RFCOMM socket failed: {}",
            io::Error::last_os_error()
        ));
    }
    let guard = OwnedFdGuard(fd);

    if let Some(src_mac) = local_adapter_mac
        && src_mac != [0u8; 6]
    {
        let local_addr = SockAddrRc {
            rc_family: AF_BLUETOOTH as libc::sa_family_t,
            rc_bdaddr: mac_to_bdaddr_le(src_mac),
            rc_channel: 0,
        };
        // SAFETY: `fd` is an open `BTPROTO_RFCOMM` socket and `&local_addr` is a valid `SockAddrRc`.
        let brc = unsafe {
            libc::bind(
                fd,
                (&raw const local_addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockAddrRc>() as libc::socklen_t,
            )
        };
        if brc < 0 {
            return Err(format!(
                "RFCOMM bind local adapter failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    let sec = BtSecurity {
        level: BT_SECURITY_MEDIUM,
        key_size: 0,
    };
    // SAFETY: `fd` is an open `BTPROTO_RFCOMM` socket and `&sec` is a valid `BtSecurity` struct.
    let sec_rc = unsafe {
        libc::setsockopt(
            fd,
            SOL_BLUETOOTH,
            BT_SECURITY,
            (&raw const sec).cast::<libc::c_void>(),
            std::mem::size_of::<BtSecurity>() as libc::socklen_t,
        )
    };
    if sec_rc < 0 {
        return Err(format!(
            "BT_SECURITY_MEDIUM failed: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(guard)
}

fn wait_rfcomm_connect<F: Fn() -> bool>(
    guard: OwnedFdGuard,
    timeout: Duration,
    should_abort: F,
) -> DirectRfcommOutcome {
    let fd = guard.0;
    let deadline = Instant::now() + timeout;
    loop {
        if should_abort() {
            return DirectRfcommOutcome::Aborted;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return DirectRfcommOutcome::TimedOut;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `&mut pfd` points to one valid `pollfd` for the open RFCOMM socket.
        let prc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(50) as i32) };
        if prc < 0 {
            let perr = io::Error::last_os_error();
            if perr.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return DirectRfcommOutcome::Unavailable(format!("RFCOMM poll failed: {perr}"));
        }
        if prc == 0 {
            continue;
        }
        let mut so_err: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is open and `&mut so_err` / `&mut opt_len` are valid writable buffers.
        let grc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &mut opt_len,
            )
        };
        if grc < 0 {
            return DirectRfcommOutcome::Unavailable(format!(
                "RFCOMM SO_ERROR failed: {}",
                io::Error::last_os_error()
            ));
        }
        if so_err == 0 {
            return DirectRfcommOutcome::Connected(guard.into_raw_fd());
        }
        return match classify_direct_rfcomm_errno(so_err) {
            DirectRfcommErrnoClass::ChannelRefused => DirectRfcommOutcome::ChannelRefused,
            DirectRfcommErrnoClass::AuthFailed => DirectRfcommOutcome::AuthFailed(format!(
                "RFCOMM connect SO_ERROR={so_err} ({})",
                io::Error::from_raw_os_error(so_err)
            )),
            DirectRfcommErrnoClass::TimedOut => DirectRfcommOutcome::TimedOut,
            DirectRfcommErrnoClass::Unavailable => DirectRfcommOutcome::Unavailable(format!(
                "RFCOMM connect SO_ERROR={so_err} ({})",
                io::Error::from_raw_os_error(so_err)
            )),
        };
    }
}

/// Opens a direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` connection with `BT_SECURITY_MEDIUM`
/// straight to `(peer_mac, channel)`, completely skipping BlueZ `psm=1` SDP lookup.
pub fn connect_direct_rfcomm<F>(
    local_adapter_mac: Option<[u8; 6]>,
    peer_mac: [u8; 6],
    channel: u8,
    timeout: Duration,
    should_abort: F,
) -> DirectRfcommOutcome
where
    F: Fn() -> bool,
{
    if !(MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&channel) {
        return DirectRfcommOutcome::Unavailable(format!("invalid RFCOMM channel {channel}"));
    }
    let guard = match prepare_rfcomm_socket(local_adapter_mac) {
        Ok(g) => g,
        Err(msg) => return DirectRfcommOutcome::Unavailable(msg),
    };

    let addr = SockAddrRc {
        rc_family: AF_BLUETOOTH as libc::sa_family_t,
        rc_bdaddr: mac_to_bdaddr_le(peer_mac),
        rc_channel: channel,
    };
    // SAFETY: `guard.0` is an open non-blocking RFCOMM socket and `&addr` is a valid `SockAddrRc`.
    let crc = unsafe {
        libc::connect(
            guard.0,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrRc>() as libc::socklen_t,
        )
    };
    if crc == 0 {
        return DirectRfcommOutcome::Connected(guard.into_raw_fd());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EINPROGRESS) | Some(libc::EAGAIN) => {
            wait_rfcomm_connect(guard, timeout, should_abort)
        }
        Some(code) => match classify_direct_rfcomm_errno(code) {
            DirectRfcommErrnoClass::ChannelRefused => DirectRfcommOutcome::ChannelRefused,
            DirectRfcommErrnoClass::AuthFailed => {
                DirectRfcommOutcome::AuthFailed(format!("RFCOMM connect failed: {err}"))
            }
            DirectRfcommErrnoClass::TimedOut => DirectRfcommOutcome::TimedOut,
            DirectRfcommErrnoClass::Unavailable => {
                DirectRfcommOutcome::Unavailable(format!("RFCOMM connect failed: {err}"))
            }
        },
        None => DirectRfcommOutcome::Unavailable(format!("RFCOMM connect failed: {err}")),
    }
}
