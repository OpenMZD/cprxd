// SPDX-License-Identifier: GPL-3.0-or-later
//! Non-blocking Happy-Eyeballs TCP connect race and HTTP/1.1 `/ctrl-int/1/connect` transport.

use super::{CTRL_CONNECT_TIMEOUT, build_connect_invite_http};
use crate::rtsp_wire::{set_socket_qos, set_tcp_quickack};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(super) struct InviteErr {
    pub(super) message: String,
    pub(super) unreachable: bool,
    pub(super) refused: bool,
}

fn is_unreachable_io_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable
    ) || matches!(
        e.raw_os_error(),
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH)
    )
}

fn is_unreachable_errno(errno: libc::c_int) -> bool {
    matches!(errno, libc::ENETUNREACH | libc::EHOSTUNREACH)
}

fn is_refused_io_err(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionRefused
        || e.raw_os_error() == Some(libc::ECONNREFUSED)
}

fn is_refused_errno(errno: libc::c_int) -> bool {
    errno == libc::ECONNREFUSED
}

struct PendingConnect {
    addr: SocketAddr,
    fd: RawFd,
}

impl Drop for PendingConnect {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an exclusively owned socket descriptor opened by
            // `start_nonblocking_tcp_connect` and not transferred to a `TcpStream` (`fd == -1`).
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

fn build_sockaddr(addr: SocketAddr) -> (libc::c_int, libc::sockaddr_storage, libc::socklen_t) {
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: `libc::sockaddr_storage` is a plain-old-data C struct for which all-zero
            // bytes are valid, and POSIX guarantees size and alignment sufficient for `sockaddr_in`.
            let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is uniquely borrowed and properly aligned for `libc::sockaddr_in`.
            let sa = unsafe { &mut *(&raw mut st).cast::<libc::sockaddr_in>() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            (
                libc::AF_INET,
                st,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            // SAFETY: `libc::sockaddr_storage` is a plain-old-data C struct for which all-zero
            // bytes are valid, and POSIX guarantees size and alignment sufficient for `sockaddr_in6`.
            let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is uniquely borrowed and properly aligned for `libc::sockaddr_in6`.
            let sa = unsafe { &mut *(&raw mut st).cast::<libc::sockaddr_in6>() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_flowinfo = v6.flowinfo();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sa.sin6_scope_id = v6.scope_id();
            (
                libc::AF_INET6,
                st,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

fn start_nonblocking_tcp_connect(addr: SocketAddr) -> Result<(RawFd, bool), InviteErr> {
    let (domain, storage, salen) = build_sockaddr(addr);

    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    // SAFETY: Standard POSIX `socket(2)` syscall with scalar domain/type/protocol arguments.
    let fd = unsafe { libc::socket(domain, sock_type, 0) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(InviteErr {
            message: format!("socket {addr}: {e}"),
            unreachable: is_unreachable_io_err(&e),
            refused: false,
        });
    }
    #[cfg(not(target_os = "linux"))]
    // SAFETY: `fd` is a valid open socket FD just created above and exclusively owned here.
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    // SAFETY: `fd` is an open socket FD, `storage` is initialized for `domain`, and `salen`
    // matches the initialized address length.
    let rc = unsafe { libc::connect(fd, (&raw const storage).cast::<libc::sockaddr>(), salen) };
    if rc == 0 {
        return Ok((fd, true));
    }
    let err = std::io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
    ) {
        return Ok((fd, false));
    }
    // SAFETY: `fd` is exclusively owned by this function and is not returned on error.
    unsafe {
        libc::close(fd);
    }
    Err(InviteErr {
        message: format!("connect {addr}: {err}"),
        unreachable: is_unreachable_io_err(&err),
        refused: is_refused_io_err(&err),
    })
}

fn finalize_connected_stream(fd: RawFd) -> TcpStream {
    // SAFETY: `fd` is a live connected TCP socket FD whose exclusive ownership has been
    // transferred here (caller either never wrapped it or disarmed `PendingConnect.fd = -1`).
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
        TcpStream::from_raw_fd(fd)
    }
}

pub(super) enum RaceConnectOutcome {
    Connected {
        addr: SocketAddr,
        stream: TcpStream,
        failures: Vec<(SocketAddr, InviteErr)>,
    },
    AllFailed {
        failures: Vec<(SocketAddr, InviteErr)>,
    },
    Aborted {
        failures: Vec<(SocketAddr, InviteErr)>,
    },
}

enum BatchStart {
    Ready(RaceConnectOutcome),
    Pending {
        pending: Vec<PendingConnect>,
        failures: Vec<(SocketAddr, InviteErr)>,
    },
}

fn begin_race_batch<F>(batch: &[SocketAddr], should_abort: &F) -> BatchStart
where
    F: Fn() -> bool,
{
    let mut pending: Vec<PendingConnect> = Vec::with_capacity(batch.len());
    let mut failures: Vec<(SocketAddr, InviteErr)> = Vec::new();

    for &addr in batch {
        if should_abort() {
            return BatchStart::Ready(RaceConnectOutcome::Aborted { failures });
        }
        match start_nonblocking_tcp_connect(addr) {
            Ok((fd, true)) => {
                // Immediate connect winner -> drop any previously opened pending sockets.
                pending.clear();
                return BatchStart::Ready(RaceConnectOutcome::Connected {
                    addr,
                    stream: finalize_connected_stream(fd),
                    failures,
                });
            }
            Ok((fd, false)) => pending.push(PendingConnect { addr, fd }),
            Err(err) => failures.push((addr, err)),
        }
    }

    BatchStart::Pending { pending, failures }
}

fn check_ready_sockets(
    pending: &mut Vec<PendingConnect>,
    pfds: &mut Vec<libc::pollfd>,
    failures: &mut Vec<(SocketAddr, InviteErr)>,
) -> Option<(SocketAddr, TcpStream)> {
    // Check completed sockets in priority order; first `SO_ERROR == 0` wins.
    let mut idx = 0usize;
    while idx < pending.len() {
        let revents = pfds[idx].revents;
        if revents == 0 {
            idx += 1;
            continue;
        }
        let fd = pending[idx].fd;
        let addr = pending[idx].addr;
        let mut so_err: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is an open socket FD owned by `pending[idx]`, `so_err` is valid writable
        // memory of size `opt_len`, and `opt_len` is valid writable storage for the output length.
        let grc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &raw mut opt_len,
            )
        };
        if grc == 0 && so_err == 0 && (revents & (libc::POLLERR | libc::POLLNVAL)) == 0 {
            let mut winner = pending.remove(idx);
            let win_fd = winner.fd;
            winner.fd = -1; // transfer ownership to TcpStream
            drop(winner);
            // Close all losing pending sockets immediately.
            pending.clear();
            return Some((addr, finalize_connected_stream(win_fd)));
        }
        let err_code = if grc != 0 {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
        } else if so_err != 0 {
            so_err
        } else {
            libc::ECONNREFUSED
        };
        let io_e = std::io::Error::from_raw_os_error(err_code);
        failures.push((
            addr,
            InviteErr {
                message: format!("connect {addr}: {io_e}"),
                unreachable: is_unreachable_errno(err_code),
                refused: grc == 0 && is_refused_errno(so_err),
            },
        ));
        pending.remove(idx);
        pfds.remove(idx);
    }
    None
}

/// True `0 ms` parallel Happy-Eyeballs TCP connect race over up to 2 addresses in a single
/// `libc::poll()` loop (zero extra threads). The first `POLLOUT` with `SO_ERROR == 0` wins and
/// immediately closes the losing socket.
pub(super) fn connect_parallel_race<F>(
    batch: &[SocketAddr],
    timeout: Duration,
    should_abort: &F,
) -> RaceConnectOutcome
where
    F: Fn() -> bool,
{
    let (mut pending, mut failures) = match begin_race_batch(batch, should_abort) {
        BatchStart::Ready(outcome) => return outcome,
        BatchStart::Pending { pending, failures } => (pending, failures),
    };

    let deadline = Instant::now() + timeout;
    while !pending.is_empty() {
        if should_abort() {
            return RaceConnectOutcome::Aborted { failures };
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            for p in pending.drain(..) {
                failures.push((
                    p.addr,
                    InviteErr {
                        message: format!(
                            "connect {}: timed out ({} ms)",
                            p.addr,
                            timeout.as_millis()
                        ),
                        unreachable: false,
                        refused: false,
                    },
                ));
            }
            break;
        }

        let mut pfds: Vec<libc::pollfd> = pending
            .iter()
            .map(|p| libc::pollfd {
                fd: p.fd,
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        let wait_ms = rem.as_millis().min(50) as libc::c_int;
        // SAFETY: `pfds` is a valid contiguous buffer of `pfds.len()` initialized `pollfd`
        // entries whose descriptors remain open for the duration of this syscall.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, wait_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            for p in pending.drain(..) {
                failures.push((
                    p.addr,
                    InviteErr {
                        message: format!("poll {}: {err}", p.addr),
                        unreachable: false,
                        refused: false,
                    },
                ));
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        if let Some((addr, stream)) = check_ready_sockets(&mut pending, &mut pfds, &mut failures) {
            return RaceConnectOutcome::Connected {
                addr,
                stream,
                failures,
            };
        }
    }

    RaceConnectOutcome::AllFailed { failures }
}

pub(super) fn send_invite_on_stream(
    mut stream: TcpStream,
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, InviteErr> {
    let _ = stream.set_nodelay(true);
    set_tcp_quickack(stream.as_raw_fd());
    set_socket_qos(stream.as_raw_fd(), 0xC0); // WMM AC_VO (DSCP CS6)
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let req = build_connect_invite_http(port, receiver_mac);
    stream.write_all(&req).map_err(|e| InviteErr {
        message: format!("write invite {addr}: {e}"),
        unreachable: false,
        refused: false,
    })?;
    let _ = stream.flush();

    let mut resp = Vec::with_capacity(256);
    let mut buf = [0u8; 256];
    while resp.len() < 2048 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                set_tcp_quickack(stream.as_raw_fd());
                resp.extend_from_slice(&buf[..n]);
                // Return immediately once HTTP response headers finish (never stall waiting for EOF).
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let first_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("(empty)")
        .trim()
        .to_string();
    Ok(first_line)
}

fn send_connect_invite_classified(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, InviteErr> {
    let stream =
        TcpStream::connect_timeout(&addr, CTRL_CONNECT_TIMEOUT).map_err(|e| InviteErr {
            message: format!("connect {addr}: {e}"),
            unreachable: is_unreachable_io_err(&e),
            refused: is_refused_io_err(&e),
        })?;
    send_invite_on_stream(stream, addr, port, receiver_mac)
}

/// Performs one synchronous `GET /ctrl-int/1/connect` HTTP invite to `addr` (`CTRL_CONNECT_TIMEOUT`
/// connect, 1.5 s read timeout, returning immediately once `\r\n\r\n` arrives without waiting for EOF).
/// Returns the first HTTP status line on success.
pub fn send_connect_invite(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, String> {
    send_connect_invite_classified(addr, port, receiver_mac).map_err(|e| e.message)
}
