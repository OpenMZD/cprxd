// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack Screen TCP listener/tuning, Linux `TCP_INFO` telemetry, VPU Unix stream sink,
//! monotonic clock, and stoppable exact-read helper.

use super::VPU_SOCK_SNDBUF;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(super) struct VpuSink(UnixStream);

impl VpuSink {
    pub(super) fn open(sock_path: &Path) -> io::Result<Self> {
        let sock = UnixStream::connect(sock_path)?;
        let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));
        let snd = VPU_SOCK_SNDBUF;
        // SAFETY: `sock` is a valid open Unix stream fd and `&snd` points to a valid `c_int`
        // matching `size_of::<libc::c_int>()`.
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const snd).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(Self(sock))
    }

    pub(super) fn write_frame(&mut self, framed: &[u8]) -> io::Result<()> {
        self.0.write_all(framed)
    }
}

/// Linux `TCP_INFO` snapshot sampled from the active Screen H.264 TCP socket for `SCREEN_CADENCE`.
///
/// Note: on a receive-only video socket, `rtt_us`/`rttvar_us` reflect the initial SYN-ACK handshake
/// estimate and `retrans` counts outbound retransmits, whereas `rcv_rtt_us` and `rcv_ooopack` track
/// live receiver-side RTT and inbound out-of-order / lost-and-retransmitted video segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenTcpMetrics {
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub rcv_rtt_us: u32,
    pub rcv_space: u32,
    pub retrans: u32,
    pub rcv_ooopack: Option<u32>,
}

#[cfg(target_os = "linux")]
pub(super) fn query_screen_tcp_metrics(fd: RawFd) -> Option<ScreenTcpMetrics> {
    // SAFETY: `libc::tcp_info` is a plain-old-data C struct where all-zero bits are valid.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `fd` is a valid TCP socket fd, `&mut info` has exact capacity `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let min_len = (std::mem::offset_of!(libc::tcp_info, tcpi_rtt) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rttvar) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rcv_rtt) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rcv_space) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + std::mem::size_of::<u32>());
    if rc == 0 && (len as usize) >= min_len {
        #[cfg(target_env = "gnu")]
        let rcv_ooopack = {
            let ooo_end =
                std::mem::offset_of!(libc::tcp_info, tcpi_rcv_ooopack) + std::mem::size_of::<u32>();
            ((len as usize) >= ooo_end).then_some(info.tcpi_rcv_ooopack)
        };
        #[cfg(not(target_env = "gnu"))]
        let rcv_ooopack = None;
        Some(ScreenTcpMetrics {
            rtt_us: info.tcpi_rtt,
            rttvar_us: info.tcpi_rttvar,
            rcv_rtt_us: info.tcpi_rcv_rtt,
            rcv_space: info.tcpi_rcv_space,
            retrans: info.tcpi_total_retrans,
            rcv_ooopack,
        })
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn query_screen_tcp_metrics(_fd: RawFd) -> Option<ScreenTcpMetrics> {
    None
}

fn create_cloexec_stream_v6() -> io::Result<RawFd> {
    // SAFETY: `libc::socket` allocates a fresh unbound TCP/IPv6 socket fd.
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    // SAFETY: `libc::socket` allocates a fresh unbound TCP/IPv6 socket fd.
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    // SAFETY: `fd` is a valid open socket fd exclusively owned by this function.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    Ok(fd)
}

fn set_ac_vi_qos(fd: RawFd) {
    let tos_vi: libc::c_int = 0x80; // WMM AC_VI (DSCP CS4)
    // SAFETY: `fd` is an open IPv6 socket fd and option pointers point to valid `c_int` values.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            (&raw const tos_vi).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            (&raw const tos_vi).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            // Map outbound Screen TCP SYN-ACK & ACKs into WMM AC_VI (UP 5, below AC_VO=6 and
            // above AC_BE=0) on both IPv4 and IPv6 (`fe80::`) wireless queues.
            let prio_vi: libc::c_int = 5;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                (&raw const prio_vi).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub(super) fn bind_screen_listener() -> io::Result<TcpListener> {
    let fd = create_cloexec_stream_v6()?;
    let one: libc::c_int = 1;
    let zero: libc::c_int = 0;
    // SAFETY: `fd` is a freshly created open IPv6 TCP socket fd owned exclusively here;
    // option pointers point to valid stack `c_int` values of exact size.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&raw const zero).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Set TCP_NODELAY + WMM AC_VI QoS strictly BEFORE listen() so kernel-generated
        // SYN-ACK packets inherit AC_VI priority & SO_PRIORITY=5 on Frame 0!
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    set_ac_vi_qos(fd);
    // SAFETY: `libc::sockaddr_in6` is a plain-old-data C struct where all-zero bits are valid.
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = 0;
    // SAFETY: `fd` is an open IPv6 socket fd and `&addr` points to a valid `sockaddr_in6`.
    if unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        // SAFETY: `bind` failed while `fd` is still exclusively owned here.
        unsafe { libc::close(fd) };
        return Err(err);
    }
    // SAFETY: `fd` is a valid bound stream socket fd.
    if unsafe { libc::listen(fd, 2) } < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `listen` failed while `fd` is still exclusively owned here.
        unsafe { libc::close(fd) };
        return Err(err);
    }
    // SAFETY: `fd` is a valid listening IPv6 TCP socket whose ownership transfers to `TcpListener`.
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

pub(super) fn tune_screen_socket(fd: RawFd, rcvbuf: u32) {
    set_ac_vi_qos(fd);
    let one: libc::c_int = 1;
    // SAFETY: `fd` is a valid open accepted TCP socket fd and all option pointers point to valid
    // stack integers with matching `socklen_t` sizes.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let idle: libc::c_int = 10;
            let intvl: libc::c_int = 3;
            let cnt: libc::c_int = 5;
            let user_to_ms: libc::c_uint = 20_000;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&raw const idle).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&raw const intvl).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&raw const cnt).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&raw const user_to_ms).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
        // Leave SO_RCVBUF unlocked (Linux TCP DRS) unless explicitly overridden via CPRX_SCREEN_RCVBUF > 0
        if rcvbuf > 0 {
            let sz = rcvbuf as libc::c_int;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const sz).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    quickack(fd);
}

/// Performs a one-shot Linux trailing-ACK flush on the Screen TCP socket: `TCP_QUICKACK = 1`
/// immediately flushes any pending odd-segment delayed ACK at end-of-frame (preventing 40 ms
/// `TCP_DELACK_MIN` stalls against peer TLP), then `TCP_QUICKACK = 0` immediately restores
/// kernel pingpong mode so multi-segment bulk video frames keep standard 1:2 ACK decimation
/// instead of flooding half-duplex wireless links with 1:1 standalone ACKs.
#[inline]
pub(super) fn quickack(fd: RawFd) {
    #[cfg(target_os = "linux")]
    {
        let one: libc::c_int = 1;
        let zero: libc::c_int = 0;
        // SAFETY: `fd` is a valid open TCP socket fd and `&one`/`&zero` point to valid `c_int`
        // values matching `size_of::<libc::c_int>()`.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const zero).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = fd;
}

pub(super) fn mono_us() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack-allocated `libc::timespec` writable by `clock_gettime`.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 && ts.tv_sec >= 0 {
        return (ts.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000);
    }
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadExactOutcome {
    Complete,
    Stopped,
    CleanEof,
}

pub(super) fn read_exact_stoppable(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
) -> io::Result<ReadExactOutcome> {
    let mut off = 0usize;
    let mut stalled_ticks = 0u8;
    while off < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Ok(ReadExactOutcome::Stopped);
        }
        match stream.read(&mut buf[off..]) {
            Ok(0) => {
                if off == 0 {
                    return Ok(ReadExactOutcome::CleanEof);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "screen TCP peer closed mid-read ({off}/{} bytes)",
                        buf.len()
                    ),
                ));
            }
            Ok(n) => {
                off += n;
                stalled_ticks = 0;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.raw_os_error() != Some(libc::ETIMEDOUT)
                    && matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                if off > 0 {
                    stalled_ticks = stalled_ticks.saturating_add(1);
                    if stalled_ticks >= 40 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "screen mid-frame read stalled",
                        ));
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(ReadExactOutcome::Complete)
}
