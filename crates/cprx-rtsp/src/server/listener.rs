// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack RTSP/1.0 TCP listener (`spawn_rtsp_server`), accept context, and `poll(2)` helper.

use super::callbacks::RtspCallbacks;
use super::connection::RtspConnection;
use super::control::ActiveSessionControl;
use crate::rtsp_wire::{bind_dual_stack_tcp_qos, normalize_ip};
use cprx_hap::store::PairingStore;
use cprx_mfi::MfiProvider;
use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub(super) enum PollFdResult {
    Ready(libc::c_short),
    Woken,
    Timeout,
    Interrupted,
    Error,
}

pub(super) fn poll_fd_readable(fd: RawFd, timeout_ms: libc::c_int) -> PollFdResult {
    poll_fd_readable_or_wake(fd, None, timeout_ms)
}

pub(super) fn poll_fd_readable_or_wake(
    fd: RawFd,
    wake_fd: Option<RawFd>,
    timeout_ms: libc::c_int,
) -> PollFdResult {
    let mut pfds = [
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_fd.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let nfds: libc::nfds_t = if wake_fd.is_some() { 2 } else { 1 };
    // SAFETY: `pfds` is a valid stack array of open descriptors owned by the caller.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
    if rc == 0 {
        PollFdResult::Timeout
    } else if rc < 0 {
        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            PollFdResult::Interrupted
        } else {
            PollFdResult::Error
        }
    } else if wake_fd.is_some() && pfds[1].revents != 0 {
        PollFdResult::Woken
    } else {
        PollFdResult::Ready(pfds[0].revents)
    }
}

pub(super) struct RtspAcceptContext {
    pub(super) iface_index: u32,
    pub(super) store: Arc<Mutex<PairingStore>>,
    pub(super) mfi: Option<Arc<dyn MfiProvider>>,
    pub(super) cb: Arc<dyn RtspCallbacks>,
    pub(super) session_ctl: ActiveSessionControl,
    pub(super) daemon_stop: Arc<AtomicBool>,
}

/// Spawns the AirPlay CarPlay RTSP/1.0 TCP server on `[::]:port` (dual-stack IPv6+IPv4).
pub fn spawn_rtsp_server(
    port: u16,
    iface_index: u32,
    store: Arc<Mutex<PairingStore>>,
    mfi: Option<Arc<dyn MfiProvider>>,
    cb: Arc<dyn RtspCallbacks>,
    session_ctl: ActiveSessionControl,
    daemon_stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let listener = bind_dual_stack_tcp_qos(port, Some(0xC0))?;
    listener.set_nonblocking(true)?;

    let accept_ctx = RtspAcceptContext {
        iface_index,
        store,
        mfi,
        cb,
        session_ctl,
        daemon_stop,
    };

    thread::Builder::new()
        .name("cprx-rtsp-accept".into())
        .spawn(move || {
            while !accept_ctx.daemon_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        let norm_ip = normalize_ip(peer_addr.ip());
                        if accept_ctx.cb.should_suppress_incoming_session()
                            || accept_ctx.cb.should_suppress_incoming_peer(norm_ip)
                        {
                            accept_ctx.cb.on_rtsp_suppressed(&peer_addr.to_string());
                            drop(stream);
                            continue;
                        }
                        // Defer `session_ctl.install(...)` until AFTER HAP Pair-Verify M4 succeeds
                        // so an unauthenticated TCP connection cannot hijack or kill an active session.
                        let conn = RtspConnection::new(stream, peer_addr, &accept_ctx);
                        if let Err(e) = thread::Builder::new()
                            .name("cprx-rtsp-sess".into())
                            .spawn(move || conn.run())
                        {
                            accept_ctx
                                .cb
                                .on_log_info(&format!("spawn cprx-rtsp-sess failed: {e}"));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let _ = poll_fd_readable(listener.as_raw_fd(), 250);
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        })?;

    Ok(())
}
