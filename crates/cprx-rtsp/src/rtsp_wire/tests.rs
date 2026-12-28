// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for RTSP wire liveness tracking, stop signals, IP normalization, and socket QoS.

use super::*;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

#[test]
fn tcp_keepalive_user_timeout_exceeds_probe_window() {
    let probe_window_ms = (TCP_KEEPINTVL_SECS as u32) * (TCP_KEEPCNT_PROBES as u32) * 1000;
    assert!(
        TCP_USER_TIMEOUT_MS >= probe_window_ms,
        "TCP_USER_TIMEOUT must not cut short the keepalive probe sequence"
    );
}

#[test]
fn normalize_ip_maps_ipv4_mapped_v6_to_v4() {
    let v4 = Ipv4Addr::new(192, 168, 100, 10);
    let mapped = IpAddr::V6(v4.to_ipv6_mapped());
    assert_eq!(normalize_ip(mapped), IpAddr::V4(v4));
    assert_eq!(normalize_ip(IpAddr::V4(v4)), IpAddr::V4(v4));
    let ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4));
    assert_eq!(normalize_ip(ll), ll);
}

#[test]
fn stop_signal_is_first_writer_wins() {
    let sig = SessionStopSignal::new();
    assert!(!sig.is_stopped());
    assert_eq!(sig.reason(), StopReason::None);

    sig.trigger(StopReason::EventReadTimeout);
    sig.trigger(StopReason::IpcDisconnect);
    assert!(sig.is_stopped());
    assert_eq!(sig.reason(), StopReason::EventReadTimeout);
    assert_eq!(sig.reason().as_str(), "event_read_timeout");
}

#[test]
fn session_liveness_tracks_multichannel_heartbeats_and_detects_total_silence() {
    let t0 = Instant::now();
    let live = SessionLiveness::new(t0);

    // At t0 + 18 s with ONLY keepAlivePort UDP heartbeat at t0 + 16 s:
    // RTSP is quiet >15 s, yet multi-channel idle is only 2 s and other channel is fresh!
    live.record_keepalive(t0 + Duration::from_secs(16));
    let t18 = t0 + Duration::from_secs(18);
    assert_eq!(live.rtsp_idle(t18), Duration::from_secs(18));
    assert_eq!(live.idle_since_any(t18), Duration::from_secs(2));
    assert!(live.is_other_channel_fresh(t18, Duration::from_secs(25)));

    // Screen TCP activity at t0 + 28 s keeps session alive even if RTSP & kplv pause
    live.record_screen(t0 + Duration::from_secs(28));
    let t35 = t0 + Duration::from_secs(35);
    assert_eq!(live.idle_since_any(t35), Duration::from_secs(7));
    assert!(live.is_other_channel_fresh(t35, Duration::from_secs(25)));

    // TimeSync alone does NOT count as "other_channel_fresh"
    live.record_timesync(t0 + Duration::from_secs(55));
    let t60 = t0 + Duration::from_secs(60);
    assert_eq!(live.idle_since_any(t60), Duration::from_secs(5));
    assert!(!live.is_other_channel_fresh(t60, Duration::from_secs(25)));

    // Total silence across all channels after t0 + 55 s exceeds 30 s at t0 + 86 s
    let t86 = t0 + Duration::from_secs(86);
    assert_eq!(live.idle_since_any(t86), Duration::from_secs(31));
    assert!(!live.is_other_channel_fresh(t86, Duration::from_secs(25)));

    let snap = live.snapshot(t86);
    assert_eq!(snap.keepalive_rx, 1);
    assert_eq!(snap.timesync_rx, 1);
    assert_eq!(snap.rtsp_rx, 0);
    assert_eq!(snap.ts_rtt_us, None);

    // TimeSync RTT window tracks avg/max and resets cleanly on drain
    assert_eq!(live.take_timesync_rtt_window(), None);
    live.record_timesync_rtt_us(2_000);
    live.record_timesync_rtt_us(6_000);
    live.record_timesync_rtt_us(160_000);
    assert_eq!(live.snapshot(t86).ts_rtt_us, Some(160_000));
    assert_eq!(live.take_timesync_rtt_window(), Some((56_000, 160_000)));
    assert_eq!(live.take_timesync_rtt_window(), None);
}

#[cfg(target_os = "linux")]
#[test]
fn event_tcp_info_reads_live_loopback_socket_metrics() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.set_nodelay(true).unwrap();
    client.write_all(b"ping-event-tcp!").unwrap();
    let mut buf = [0u8; 15];
    server.read_exact(&mut buf).unwrap();

    let info = query_event_tcp_info(client.as_raw_fd())
        .expect("query_event_tcp_info must succeed on live Linux TCP socket");
    assert!(
        info.snd_cwnd > 0,
        "expected positive snd_cwnd, got {info:?}"
    );
    assert_eq!(info.total_retrans, 0);
    assert_eq!(query_event_tcp_info(-1), None);
}

fn read_sockopt_int(fd: std::os::unix::io::RawFd, level: libc::c_int, opt: libc::c_int) -> i32 {
    let mut val: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open listener socket owned by the caller, and `&mut val` points to valid
    // writable `c_int` storage matching `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt(level={level}, opt={opt}) must succeed");
    val
}

#[test]
fn bind_dual_stack_tcp_qos_sets_nodelay_and_wmm_before_listen() {
    for (tos, expected_prio) in [(0xC0, 6), (0x80, 5)] {
        let listener = bind_dual_stack_tcp_qos(0, Some(tos)).unwrap();
        let fd = listener.as_raw_fd();

        let nodelay = read_sockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY);
        assert_ne!(nodelay, 0, "TCP_NODELAY must be set before listen()");

        let tclass = read_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS);
        assert_eq!(tclass, tos, "IPV6_TCLASS must be set before listen()");

        #[cfg(target_os = "linux")]
        {
            let ip_tos = read_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_TOS);
            assert_eq!(ip_tos, tos, "IP_TOS must be set before listen()");

            let prio = read_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_PRIORITY);
            assert_eq!(
                prio, expected_prio,
                "SO_PRIORITY must be set before listen()"
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = expected_prio;
    }
}
