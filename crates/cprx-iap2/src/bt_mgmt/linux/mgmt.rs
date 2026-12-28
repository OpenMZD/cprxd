// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux `HCI_CHANNEL_CONTROL` Bluetooth Management socket transactions.

use super::{AF_BLUETOOTH, OwnedFdGuard};
use crate::bt_cache::{format_mac, load_bluez_link_keys, parse_mac};
use crate::bt_mgmt::{
    ColdPowerPlan, MGMT_OP_DISCONNECT, MGMT_OP_LOAD_LINK_KEYS, MGMT_OP_READ_INFO,
    MGMT_OP_SET_BREDR, MGMT_OP_SET_CONNECTABLE, MGMT_OP_SET_FAST_CONNECTABLE, MGMT_OP_SET_POWERED,
    MGMT_OP_SET_SECURE_CONN, MGMT_OP_SET_SSP, MGMT_SETTING_BREDR, MGMT_SETTING_CONNECTABLE,
    MGMT_SETTING_FAST_CONNECTABLE, MGMT_SETTING_SECURE_CONN, MGMT_SETTING_SSP,
    MGMT_STATUS_INVALID_INDEX, MGMT_STATUS_SUCCESS, MgmtControllerInfo, MgmtDisconnectOutcome,
    MgmtReply, decode_mgmt_frame, encode_disconnect_params, encode_load_link_keys_params,
    encode_mgmt_cmd, is_mgmt_disconnect_confirmed, parse_hci_index, parse_read_info_reply,
    plan_cold_power_on,
};
use std::io;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const BTPROTO_HCI: libc::c_int = 1;
const HCI_DEV_NONE: u16 = 0xFFFF;
const HCI_CHANNEL_CONTROL: u16 = 3;

#[repr(C)]
struct SockAddrHci {
    hci_family: libc::sa_family_t,
    hci_dev: u16,
    hci_channel: u16,
}

fn open_mgmt_socket() -> io::Result<OwnedFdGuard> {
    // SAFETY: `libc::socket` takes integer domain/type/protocol constants and returns a fresh fd or `-1`.
    let fd = unsafe {
        libc::socket(
            AF_BLUETOOTH,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            BTPROTO_HCI,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = OwnedFdGuard(fd);
    let addr = SockAddrHci {
        hci_family: AF_BLUETOOTH as libc::sa_family_t,
        hci_dev: HCI_DEV_NONE,
        hci_channel: HCI_CHANNEL_CONTROL,
    };
    // SAFETY: `fd` is an open `BTPROTO_HCI` socket and `&addr` points to a valid `SockAddrHci`.
    let rc = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrHci>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(guard)
}

fn write_mgmt_frame(fd: RawFd, frame: &[u8], deadline: Instant) -> io::Result<()> {
    let mut off = 0usize;
    while off < frame.len() {
        // SAFETY: `fd` is an open MGMT socket and `&frame[off..]` is a valid readable slice.
        let n = unsafe {
            libc::write(
                fd,
                frame[off..].as_ptr().cast::<libc::c_void>(),
                frame.len() - off,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "MGMT write timed out",
                    ));
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: `&mut pfd` points to one valid `pollfd` for the open MGMT socket.
                let _ = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(200) as i32) };
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "MGMT write returned 0",
            ));
        }
        off += n as usize;
    }
    Ok(())
}

fn mgmt_transact(
    fd: RawFd,
    hci_index: u16,
    opcode: u16,
    params: &[u8],
    timeout: Duration,
) -> io::Result<(u8, Vec<u8>)> {
    let frame = encode_mgmt_cmd(opcode, hci_index, params);
    let deadline = Instant::now() + timeout;
    write_mgmt_frame(fd, &frame, deadline)?;

    let mut buf = [0u8; 1024];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("MGMT op 0x{opcode:04x} timed out"),
            ));
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `&mut pfd` points to one valid `pollfd` for the open MGMT socket.
        let prc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(100) as i32) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if prc == 0 {
            continue;
        }
        // SAFETY: `fd` is an open MGMT socket and `buf` is a valid writable 1024-byte buffer.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted || err.kind() == io::ErrorKind::WouldBlock {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "MGMT socket EOF",
            ));
        }
        if let Some(reply) = decode_mgmt_frame(&buf[..n as usize], hci_index) {
            match reply {
                MgmtReply::CmdComplete {
                    cmd_opcode,
                    status,
                    params,
                } if cmd_opcode == opcode => return Ok((status, params)),
                MgmtReply::CmdStatus { cmd_opcode, status } if cmd_opcode == opcode => {
                    return Ok((status, Vec::new()));
                }
                _ => {}
            }
        }
    }
}

fn read_hci_info_with_wait(
    fd: RawFd,
    hci: &str,
    hci_index: u16,
    stop: &AtomicBool,
    wait_budget: Duration,
) -> Result<MgmtControllerInfo, String> {
    let deadline = Instant::now() + wait_budget;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped".into());
        }
        match mgmt_transact(
            fd,
            hci_index,
            MGMT_OP_READ_INFO,
            &[],
            Duration::from_millis(500),
        ) {
            Ok((MGMT_STATUS_SUCCESS, params)) => {
                return parse_read_info_reply(&params)
                    .ok_or_else(|| "malformed MGMT READ_INFO reply".into());
            }
            Ok((MGMT_STATUS_INVALID_INDEX, _)) => {
                if Instant::now() >= deadline {
                    return Err(format!("{hci} not registered yet (INVALID_INDEX)"));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Ok((status, _)) => return Err(format!("MGMT READ_INFO status=0x{status:02x}")),
            Err(e) => return Err(format!("MGMT READ_INFO io error: {e}")),
        }
    }
}

fn send_required_mgmt_flag(
    fd: RawFd,
    hci_index: u16,
    opcode: u16,
    label: &str,
    timeout: Duration,
) -> Result<(), String> {
    let (st, _) = mgmt_transact(fd, hci_index, opcode, &[1u8], timeout)
        .map_err(|e| format!("{label} failed: {e}"))?;
    if st != MGMT_STATUS_SUCCESS {
        return Err(format!("{label} status=0x{st:02x}"));
    }
    Ok(())
}

fn send_optional_mgmt_flag(
    fd: RawFd,
    hci_index: u16,
    opcode: u16,
    label: &str,
    timeout: Duration,
    warnings: &mut Vec<String>,
) {
    match mgmt_transact(fd, hci_index, opcode, &[1u8], timeout) {
        Ok((MGMT_STATUS_SUCCESS, _)) => {}
        Ok((st, _)) => warnings.push(format!("{label} status=0x{st:02x}")),
        Err(e) => warnings.push(format!("{label} failed: {e}")),
    }
}

/// Ensures `hci` is powered with BR/EDR + SSP + persisted `[LinkKey]`s loaded so direct
/// `AF_BLUETOOTH` `BTPROTO_RFCOMM` works immediately even before `dbus-daemon`/`bluetoothd`
/// start. If `hci` is already powered, returns immediately without touching kernel link keys.
/// Non-fatal best-effort MGMT warnings (`SET_SECURE_CONN`, `SET_CONNECTABLE`,
/// `SET_FAST_CONNECTABLE`) are returned alongside [`MgmtControllerInfo`] so callers can log
/// them loudly instead of swallowing.
pub fn ensure_hci_ready_for_direct_rfcomm(
    hci: &str,
    bt_lib_dir: &Path,
    stop: &AtomicBool,
    wait_budget: Duration,
) -> Result<(MgmtControllerInfo, Vec<String>), String> {
    let hci_index = parse_hci_index(hci).ok_or_else(|| format!("invalid hci name '{hci}'"))?;
    let sock = open_mgmt_socket().map_err(|e| format!("open MGMT socket failed: {e}"))?;
    let info = read_hci_info_with_wait(sock.0, hci, hci_index, stop, wait_budget)?;

    let plan = plan_cold_power_on(&info);
    if matches!(plan, ColdPowerPlan::AlreadyPowered) {
        return Ok((info, Vec::new()));
    }

    let adapter_mac_str = format_mac(&info.adapter_mac);
    let keys = load_bluez_link_keys(bt_lib_dir, &adapter_mac_str);
    if keys.is_empty() {
        return Err(format!(
            "no persisted [LinkKey] under {}/{adapter_mac_str}",
            bt_lib_dir.display()
        ));
    }

    let cmd_timeout = Duration::from_millis(1_000);
    let mut warnings = Vec::new();
    if plan.needs_setting(MGMT_SETTING_BREDR) {
        send_required_mgmt_flag(
            sock.0,
            hci_index,
            MGMT_OP_SET_BREDR,
            "MGMT SET_BREDR",
            cmd_timeout,
        )?;
    }
    if plan.needs_setting(MGMT_SETTING_SSP) {
        send_required_mgmt_flag(
            sock.0,
            hci_index,
            MGMT_OP_SET_SSP,
            "MGMT SET_SSP",
            cmd_timeout,
        )?;
    }
    if plan.needs_setting(MGMT_SETTING_SECURE_CONN) {
        send_optional_mgmt_flag(
            sock.0,
            hci_index,
            MGMT_OP_SET_SECURE_CONN,
            "MGMT SET_SECURE_CONN",
            cmd_timeout,
            &mut warnings,
        );
    }
    // Per Linux `net/bluetooth/mgmt.c`, enable `MGMT_OP_SET_CONNECTABLE (0x0007)` strictly
    // BEFORE `MGMT_OP_SET_FAST_CONNECTABLE (0x0008)` and `MGMT_OP_SET_POWERED (0x0005)` so
    // fast page-scan is immediately active on cold power-on even before `bluetoothd` boots.
    if plan.needs_setting(MGMT_SETTING_CONNECTABLE) {
        send_optional_mgmt_flag(
            sock.0,
            hci_index,
            MGMT_OP_SET_CONNECTABLE,
            "MGMT SET_CONNECTABLE",
            cmd_timeout,
            &mut warnings,
        );
    }
    if plan.needs_setting(MGMT_SETTING_FAST_CONNECTABLE) {
        send_optional_mgmt_flag(
            sock.0,
            hci_index,
            MGMT_OP_SET_FAST_CONNECTABLE,
            "MGMT SET_FAST_CONNECTABLE",
            cmd_timeout,
            &mut warnings,
        );
    }
    let payload = encode_load_link_keys_params(&keys);
    let (st, _) = mgmt_transact(
        sock.0,
        hci_index,
        MGMT_OP_LOAD_LINK_KEYS,
        &payload,
        cmd_timeout,
    )
    .map_err(|e| format!("MGMT LOAD_LINK_KEYS failed: {e}"))?;
    if st != MGMT_STATUS_SUCCESS {
        return Err(format!("MGMT LOAD_LINK_KEYS status=0x{st:02x}"));
    }
    send_required_mgmt_flag(
        sock.0,
        hci_index,
        MGMT_OP_SET_POWERED,
        "MGMT SET_POWERED",
        Duration::from_millis(2_000),
    )?;
    Ok((info, warnings))
}

/// Immediately disconnects a BR/EDR peer ACL via kernel `MGMT_OP_DISCONNECT` (`0x0014`).
/// Bypasses BlueZ's 2 s `DISCONNECT_TIMER`, completing baseband `HCI_Disconnect` in ~50–155 ms
/// and working even before `dbus-daemon`/`bluetoothd` have started.
pub fn mgmt_disconnect_acl(
    hci: &str,
    peer_mac: &str,
    timeout: Duration,
) -> Result<MgmtDisconnectOutcome, String> {
    let start = Instant::now();
    let hci_index = parse_hci_index(hci).ok_or_else(|| format!("invalid hci name '{hci}'"))?;
    let mac = parse_mac(peer_mac).ok_or_else(|| format!("invalid peer MAC '{peer_mac}'"))?;
    let sock = open_mgmt_socket().map_err(|e| format!("open MGMT socket failed: {e}"))?;
    let params = encode_disconnect_params(mac);
    let (status, _) = mgmt_transact(sock.0, hci_index, MGMT_OP_DISCONNECT, &params, timeout)
        .map_err(|e| format!("MGMT DISCONNECT failed: {e}"))?;
    let confirmed = is_mgmt_disconnect_confirmed(status);
    Ok(MgmtDisconnectOutcome {
        confirmed,
        elapsed_ms: start.elapsed().as_millis() as u64,
        status,
    })
}
