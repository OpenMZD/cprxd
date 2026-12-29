// SPDX-License-Identifier: GPL-3.0-or-later

use super::avcc::ANNEX_B_SC;
use super::socket::bind_screen_listener;
#[cfg(target_os = "linux")]
use super::socket::{query_screen_tcp_metrics, quickack, tune_screen_socket};
use super::*;
use cprx_hap::aead::{self, TAG_LEN, hap_counter_nonce};
use cprx_hap::hkdf::derive_data_stream_keys;
use std::io::Write;
use std::net::TcpStream;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[test]
fn vector_6_screen_header_decrypt_and_avcc_to_annex_b_with_sps_pps() {
    // Minimal AVCC config record with 4-byte NAL length, 1 SPS (4 B), 1 PPS (4 B)
    let sps = [0x67, 0x42, 0xC0, 0x1F];
    let pps = [0x68, 0xCE, 0x3C, 0x80];
    let mut avcc_rec = vec![
        1, 0x42, 0xC0, 0x1F, 0xFF, // lengthSizeMinusOne = 3 -> 4 bytes
        0xE1, // 1 SPS
        0x00, 0x04,
    ];
    avcc_rec.extend_from_slice(&sps);
    avcc_rec.push(1); // 1 PPS
    avcc_rec.extend_from_slice(&[0x00, 0x04]);
    avcc_rec.extend_from_slice(&pps);

    let cfg = parse_avcc_config(&avcc_rec).expect("parse avcc config");
    assert_eq!(cfg.nal_size_len, 4);

    // Vector 6 exact AVCC IDR frame: 00 00 00 06 65 88 84 01 02 03 (10 B + 16 B tag = 26 B)
    let mut pt = [0x00, 0x00, 0x00, 0x06, 0x65, 0x88, 0x84, 0x01, 0x02, 0x03];
    let mut hdr = [0u8; 128];
    hdr[0..4].copy_from_slice(&((pt.len() + TAG_LEN) as u32).to_le_bytes());
    hdr[4] = OPCODE_VIDEO_FRAME;
    hdr[5] = 0x04;

    let shared = [0x42u8; 32];
    let ds_key = derive_data_stream_keys(&shared, 12345).server_read_key;
    let nonce = hap_counter_nonce(0);
    let tag = aead::seal_in_place(&ds_key, &nonce, &hdr, &mut pt);
    aead::open_in_place(&ds_key, &nonce, &hdr, &mut pt, &tag).expect("decrypt Vector 6");

    let mut vpu_out = Vec::new();
    let is_idr = encode_avcc_to_vpu_frame(&pt, Some(&cfg), false, &mut vpu_out).unwrap();
    assert!(is_idr);

    let body_len = u32::from_le_bytes(vpu_out[0..4].try_into().unwrap()) as usize;
    assert_eq!(body_len, vpu_out.len() - 4);
    let mut expected = Vec::new();
    expected.extend_from_slice(&ANNEX_B_SC);
    expected.extend_from_slice(&sps);
    expected.extend_from_slice(&ANNEX_B_SC);
    expected.extend_from_slice(&pps);
    expected.extend_from_slice(&ANNEX_B_SC);
    expected.extend_from_slice(&[0x65, 0x88, 0x84, 0x01, 0x02, 0x03]);
    assert_eq!(&vpu_out[4..], expected.as_slice());
}

#[test]
fn avcc_rejects_u32_max_nal_len_without_wraparound_panic() {
    // 4-byte NAL length 0xFFFF_FFFF would wrap `off + nal_len` on 32-bit ARMv7 usize!
    let crafted = [0xFF, 0xFF, 0xFF, 0xFF, 0x65, 0x88];
    let mut out = Vec::new();
    assert!(encode_avcc_to_vpu_frame(&crafted, None, false, &mut out).is_none());

    let crafted2 = [0xFF, 0xFF, 0xFF, 0xFC, 0x65, 0x88];
    assert!(encode_avcc_to_vpu_frame(&crafted2, None, false, &mut out).is_none());
}

#[test]
fn format_cadence_summary_reports_exact_bitrate_frame_sizes_and_tcp_info() {
    // 60 fps over 1 s: 60 frames @ 16,667 us each, 20,000 B avg (1,200,000 B total -> 9600 kbps)
    let mut dts = vec![16_667u32; 60];
    let mut pts = vec![16_667u32; 60];
    let line = format_cadence_summary(
        &mut dts,
        &mut pts,
        &CadenceWindowMetrics {
            gt25: 0,
            gt35: 0,
            gt50: 0,
            clump_lt4: 0,
            active_us: 1_000_000,
            active_bytes: 1_200_000,
            max_bytes: 48_500,
            vpu_max_us: 420,
            tcp: Some(ScreenTcpMetrics {
                rtt_us: 12_340,
                rttvar_us: 3_450,
                rcv_rtt_us: 8_910,
                rcv_space: 65_536,
                retrans: 2,
                rcv_ooopack: Some(3),
            }),
        },
    );
    assert!(line.contains("frames=60 "), "got: {line}");
    assert!(line.contains("effective_fps=60.0 "), "got: {line}");
    assert!(line.contains("stutter25_pct=0.0 "), "got: {line}");
    assert!(line.contains("stutter50_pct=0.0 "), "got: {line}");
    assert!(line.contains("dt_p50_ms=16.6 "), "got: {line}");
    assert!(line.contains("gt50=0 clump4=0 "), "got: {line}");
    assert!(
        line.contains("pts_p50_ms=16.6 pts_p95_ms=16.6 "),
        "got: {line}"
    );
    assert!(line.contains("kbps=9600 "), "got: {line}");
    assert!(line.contains("avg_bytes=20000 "), "got: {line}");
    assert!(line.contains("max_bytes=48500 "), "got: {line}");
    assert!(line.contains("vpu_max_ms=0.4 "), "got: {line}");
    assert!(
        line.ends_with("rtt_ms=12.3 rttvar_ms=3.4 rcv_rtt_ms=8.9 rcv_space=65536 retrans=2 ooo=3"),
        "got: {line}"
    );

    // Stuttery session with median 16.5 ms MUST expose honest lower effective_fps & stutter %!
    let mut stutter = Vec::with_capacity(100);
    stutter.resize(85, 16_500);
    stutter.extend(std::iter::repeat_n(40_000, 10));
    stutter.extend(std::iter::repeat_n(150_000, 5));
    let active_us: u64 = stutter.iter().map(|&d| u64::from(d)).sum();
    let line_stut = format_cadence_summary(
        &mut stutter,
        &mut [],
        &CadenceWindowMetrics {
            gt25: 15,
            gt35: 15,
            gt50: 5,
            clump_lt4: 0,
            active_us,
            active_bytes: 1_000_000,
            max_bytes: 25_000,
            vpu_max_us: 1_250,
            tcp: None,
        },
    );
    assert!(
        line_stut.contains("effective_fps=39.1 "),
        "got: {line_stut}"
    );
    assert!(
        line_stut.contains("stutter25_pct=15.0 "),
        "got: {line_stut}"
    );
    assert!(line_stut.contains("stutter50_pct=5.0 "), "got: {line_stut}");
    assert!(line_stut.contains("dt_p50_ms=16.5 "), "got: {line_stut}");
    assert!(line_stut.contains("clump4=0 "), "got: {line_stut}");
    assert!(!line_stut.contains("pts_p50_ms=") && !line_stut.contains("pts_p95_ms="));
    assert!(line_stut.ends_with("vpu_max_ms=1.2"), "got: {line_stut}");

    // Tiny sub-frame burst duration (500 us) is clamped to 16,667 us so kbps does not explode
    let mut tiny = vec![500u32];
    let line2 = format_cadence_summary(
        &mut tiny,
        &mut [],
        &CadenceWindowMetrics {
            clump_lt4: 1,
            active_us: 500,
            active_bytes: 10_000,
            max_bytes: 10_000,
            ..CadenceWindowMetrics::default()
        },
    );
    assert!(line2.contains("clump4=1 "), "got: {line2}");
    assert!(line2.contains("kbps=4799 "), "got: {line2}");
    assert!(!line2.contains("rtt_ms="), "got: {line2}");
}

#[test]
fn screen_pts_ntp_decoding_and_burst_clump_vs_30fps_cadence_xray() {
    let step_60fps_ntp: u64 = ((1u64 << 32) + 30) / 60;
    let step_30fps_ntp: u64 = ((1u64 << 32) + 15) / 30;

    // 1) Exact NTP 32.32 delta conversion, 128 B header extraction, rollover, and rejection rules
    let base_ntp: u64 = (3_980_000_000u64 << 32) | 0x1000_0000;
    let mut hdr = [0u8; SCREEN_HDR_LEN];
    hdr[8..16].copy_from_slice(&base_ntp.to_le_bytes());
    assert_eq!(screen_hdr_pts_ntp(&hdr), base_ntp);
    assert_eq!(
        ntp_pts_delta_us(base_ntp, base_ntp.wrapping_add(step_60fps_ntp)),
        Some(16_667)
    );
    assert_eq!(
        ntp_pts_delta_us(base_ntp, base_ntp.wrapping_add(step_30fps_ntp)),
        Some(33_333)
    );
    let pre_wrap: u64 = (u64::from(u32::MAX) << 32) | 0xFD00_0000;
    let post_wrap = pre_wrap.wrapping_add(step_60fps_ntp);
    assert_eq!(post_wrap >> 32, 0);
    assert_eq!(ntp_pts_delta_us(pre_wrap, post_wrap), Some(16_667));
    assert_eq!(ntp_pts_delta_us(0, base_ntp), None);
    assert_eq!(ntp_pts_delta_us(base_ntp, 0), None);
    assert_eq!(ntp_pts_delta_us(base_ntp, base_ntp), None);
    assert_eq!(
        ntp_pts_delta_us(base_ntp, base_ntp.wrapping_sub(step_60fps_ntp)),
        None
    );
    assert_eq!(
        ntp_pts_delta_us(base_ntp, base_ntp + (1u64 << 30)),
        Some(250_000)
    );
    assert_eq!(
        ntp_pts_delta_us(base_ntp, base_ntp + (1u64 << 30) + 4_295),
        None
    );
    assert_eq!(ntp_pts_delta_us(base_ntp, base_ntp + (1u64 << 32)), None);

    // 2) Burst-clumped 60 fps peer: encoder PTS stays smooth 16.6 ms while TCP dumps 5-frame clumps
    let mut rx_clumped = Vec::with_capacity(60);
    let mut pts_smooth = Vec::with_capacity(60);
    let mut clump_lt4 = 0u32;
    let mut gt50 = 0u32;
    let mut cur_ntp = base_ntp;
    for i in 0..60 {
        let rx_dt = if i % 5 == 0 { 83_333u32 } else { 500u32 };
        if u64::from(rx_dt) < SCREEN_CLUMP_US {
            clump_lt4 += 1;
        }
        if rx_dt > 50_000 {
            gt50 += 1;
        }
        rx_clumped.push(rx_dt);
        let next_ntp = cur_ntp.wrapping_add(step_60fps_ntp);
        pts_smooth.push(ntp_pts_delta_us(cur_ntp, next_ntp).unwrap());
        cur_ntp = next_ntp;
    }
    let active_us: u64 = rx_clumped.iter().map(|&d| u64::from(d)).sum();
    let line_clump = format_cadence_summary(
        &mut rx_clumped,
        &mut pts_smooth,
        &CadenceWindowMetrics {
            gt25: gt50,
            gt35: gt50,
            gt50,
            clump_lt4,
            active_us,
            active_bytes: 600_000,
            max_bytes: 20_000,
            vpu_max_us: 500,
            tcp: None,
        },
    );
    assert!(line_clump.contains("dt_p95_ms=83.3 ") && line_clump.contains("clump4=48 "));
    assert!(line_clump.contains("pts_p50_ms=16.6 pts_p95_ms=16.6 "));

    // 3) True 30 fps peer: both arrival and PTS cadence show 33.3 ms with clump4=0
    let mut rx_30 = vec![33_333u32; 30];
    let mut pts_30 = vec![33_333u32; 30];
    let line_30 = format_cadence_summary(
        &mut rx_30,
        &mut pts_30,
        &CadenceWindowMetrics {
            gt25: 30,
            active_us: 1_000_000,
            active_bytes: 500_000,
            max_bytes: 22_000,
            vpu_max_us: 400,
            ..CadenceWindowMetrics::default()
        },
    );
    assert!(
        line_30.contains("dt_p50_ms=33.3 ")
            && line_30.contains("clump4=0 pts_p50_ms=33.3 pts_p95_ms=33.3 ")
    );
}

struct RecordingScreenCb {
    accepted: Arc<Mutex<Vec<String>>>,
    closed: Arc<Mutex<Vec<String>>>,
    errors: Arc<Mutex<Vec<String>>>,
}

impl ScreenCallbacks for RecordingScreenCb {
    fn on_accepted(&self, acc: String) {
        self.accepted.lock().unwrap().push(acc);
    }
    fn on_closed(&self, reason: &str) {
        self.closed.lock().unwrap().push(reason.to_string());
    }
    fn on_error(&self, err: String) {
        self.errors.lock().unwrap().push(err);
    }
}

#[test]
fn screen_frame_boundary_eof_reports_clean_close_while_mid_frame_truncation_errors() {
    let dir = std::env::temp_dir().join(format!("cprx-scr-eof-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let vpu_path = dir.join("vpu.sock");
    let _vpu_srv = UnixListener::bind(&vpu_path).unwrap();

    // 1) Clean frame-boundary EOF right before RTSP TEARDOWN -> on_closed("teardown"), 0 errors
    let accepted_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let closed_reasons: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (port, handle) = spawn_screen_receiver(
        ScreenStreamConfig {
            shared_secret: [0x11u8; 32],
            stream_connection_id: 7,
            vpu_stream_sock: vpu_path.clone(),
            screen_rcvbuf: 0,
        },
        RecordingScreenCb {
            accepted: Arc::clone(&accepted_lines),
            closed: Arc::clone(&closed_reasons),
            errors: Arc::clone(&errors),
        },
    )
    .unwrap();

    let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    drop(peer); // Clean EOF on frame boundary
    thread::sleep(Duration::from_millis(20));
    handle.mark_expect_teardown();
    for _ in 0..40 {
        if !closed_reasons.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(closed_reasons.lock().unwrap().as_slice(), &["teardown"]);
    assert!(
        accepted_lines
            .lock()
            .unwrap()
            .first()
            .is_some_and(|l| l.starts_with("accept_ms="))
    );
    assert!(errors.lock().unwrap().is_empty());

    // 2) Truncated mid-header EOF (12 bytes instead of 128 B) -> MUST emit SCREEN_ERROR!
    let closed2: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let errors2: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (port2, _handle2) = spawn_screen_receiver(
        ScreenStreamConfig {
            shared_secret: [0x22u8; 32],
            stream_connection_id: 8,
            vpu_stream_sock: vpu_path,
            screen_rcvbuf: 0,
        },
        RecordingScreenCb {
            accepted: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::clone(&closed2),
            errors: Arc::clone(&errors2),
        },
    )
    .unwrap();

    let mut peer2 = TcpStream::connect(("127.0.0.1", port2)).unwrap();
    peer2.write_all(&[0u8; 12]).unwrap();
    drop(peer2);
    for _ in 0..50 {
        if !errors2.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!errors2.lock().unwrap().is_empty());
    assert!(closed2.lock().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

fn getsockopt_c_int(
    fd: std::os::unix::io::RawFd,
    level: libc::c_int,
    opt: libc::c_int,
) -> libc::c_int {
    let mut val: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open test socket fd and `&mut val` holds a valid `c_int` of size `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            (&raw mut val).cast::<libc::c_void>(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt(level={level}, opt={opt}) failed");
    val
}

#[cfg(target_os = "linux")]
#[test]
fn screen_socket_tuning_sets_ac_vi_priority_and_reads_live_tcp_info() {
    let listener = bind_screen_listener().expect("bind dual-stack screen listener");
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
    let (server, _) = listener.accept().expect("accept loopback");
    tune_screen_socket(server.as_raw_fd(), 0);

    assert_eq!(
        getsockopt_c_int(server.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PRIORITY),
        5,
        "Screen TCP socket must set SO_PRIORITY=5 (WMM AC_VI)"
    );
    assert_eq!(
        getsockopt_c_int(server.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        0x80,
        "Screen TCP socket must set IPV6_TCLASS=0x80 (AC_VI)"
    );

    let metrics = query_screen_tcp_metrics(server.as_raw_fd())
        .expect("TCP_INFO must succeed on live Linux TCP socket");
    assert!(metrics.rcv_space > 0);
    drop(client);
}

#[cfg(target_os = "linux")]
#[test]
fn screen_quickack_flushes_trailing_ack_and_restores_pingpong_decimation() {
    use std::io::Read;
    use std::time::Instant;

    fn query_unacked(fd: std::os::unix::io::RawFd) -> u32 {
        // SAFETY: `libc::tcp_info` is a C POD struct where all-zero bits are valid.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        // SAFETY: `fd` is a valid connected TCP socket fd and `&mut info` has exact capacity `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut info).cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt(TCP_INFO) failed on client socket");
        info.tcpi_unacked
    }

    let listener = bind_screen_listener().expect("bind dual-stack screen listener");
    let port = listener.local_addr().unwrap().port();
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
    client.set_nodelay(true).expect("disable Nagle on client");
    let (mut server, _) = listener.accept().expect("accept loopback");
    server.set_nodelay(true).expect("disable Nagle on server");
    let server_fd = server.as_raw_fd();
    let client_fd = client.as_raw_fd();

    // Enter kernel pingpong (delayed-ACK) mode BEFORE sending the odd trailing payload so
    // Linux arms TCP_DELACK_MIN (40 ms) instead of immediate-ACKing on arrival.
    let zero: libc::c_int = 0;
    // SAFETY: `server_fd` is a valid connected TCP socket fd and `&zero` is a stack `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            server_fd,
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            (&raw const zero).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt(TCP_QUICKACK, 0) must succeed on Linux");
    assert_eq!(
        getsockopt_c_int(server_fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK),
        0,
        "expected server pingpong mode (TCP_QUICKACK=0) before payload write"
    );

    client.write_all(&[0x5Au8; 128]).expect("write odd payload");
    let mut buf = [0u8; 128];
    server.read_exact(&mut buf).expect("read odd payload");

    let unacked_before = query_unacked(client_fd);
    assert!(
        unacked_before > 0,
        "delayed ACK must be pending on server before quickack() (client tcpi_unacked={unacked_before})"
    );

    // One-shot trailing-ACK flush: val=1 must immediately flush the pending delayed ACK
    // (well below 40 ms TCP_DELACK_MIN), then val=0 must restore pingpong decimation.
    let t0 = Instant::now();
    quickack(server_fd);
    while query_unacked(client_fd) > 0 && t0.elapsed() < Duration::from_millis(15) {
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        query_unacked(client_fd),
        0,
        "quickack() must flush pending delayed ACK promptly (elapsed {:?})",
        t0.elapsed()
    );
    assert_eq!(
        getsockopt_c_int(server_fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK),
        0,
        "screen quickack() must restore pingpong (TCP_QUICKACK=0) after flushing"
    );
    drop(client);
}

#[test]
fn screen_listener_sets_ac_vi_qos_and_nodelay_before_listen_and_early_cadence_window_rules() {
    let listener = bind_screen_listener().expect("bind screen listener");
    let fd = listener.as_raw_fd();

    assert_ne!(
        getsockopt_c_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY),
        0,
        "TCP_NODELAY must be set before listen()"
    );
    assert_eq!(
        getsockopt_c_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        0x80,
        "IPV6_TCLASS must be 0x80 before listen()"
    );

    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            getsockopt_c_int(fd, libc::IPPROTO_IP, libc::IP_TOS),
            0x80,
            "IP_TOS must be 0x80 before listen()"
        );
        assert_eq!(
            getsockopt_c_int(fd, libc::SOL_SOCKET, libc::SO_PRIORITY),
            5,
            "SO_PRIORITY must be 5 before listen()"
        );
    }

    assert_eq!(format_screen_accepted(12, None), "accept_ms=12");
    assert_eq!(
        format_screen_accepted(
            18,
            Some(ScreenTcpMetrics {
                rtt_us: 7_700,
                rttvar_us: 1_900,
                rcv_rtt_us: 0,
                rcv_space: 14_600,
                retrans: 0,
                rcv_ooopack: Some(0),
            })
        ),
        "accept_ms=18 rtt_ms=7.7 rttvar_ms=1.9 rcv_space=14600"
    );

    assert_eq!(
        should_flush_cadence_window(4_999_999, 0, Some(0), false, 300),
        None
    );
    assert_eq!(
        should_flush_cadence_window(5_000_000, 0, Some(0), false, 9),
        None
    );
    assert_eq!(
        should_flush_cadence_window(5_000_000, 0, Some(0), false, 10),
        Some(true)
    );
    assert_eq!(
        should_flush_cadence_window(34_999_999, 5_000_000, Some(0), true, 1800),
        None
    );
    assert_eq!(
        should_flush_cadence_window(35_000_000, 5_000_000, Some(0), true, 1800),
        Some(false)
    );
}

#[test]
fn screen_cadence_tracker_emits_early_window_when_started_post_accept() {
    // Simulate a peer that connected 30 s after listener bind: constructing the cadence tracker
    // strictly post-accept must still emit SCREEN_CADENCE_EARLY (`is_early == true`) at +5 s
    // rather than tripping the 30 s steady window on the first frames.
    let accept_us = 30_000_000u64;
    let mut tracker = super::cadence::ScreenCadenceTracker::new(accept_us);
    tracker.note_first_idr(accept_us + 20_000);
    for i in 0..12u64 {
        let t = accept_us + 20_000 + i * 16_667;
        tracker.observe_frame(t, t << 12, 8_000);
        assert!(
            tracker.maybe_flush(t, || None).is_none(),
            "must not flush before +5 s early cadence window"
        );
    }
    let early_t = accept_us + 5_020_000;
    tracker.observe_frame(early_t, early_t << 12, 8_000);
    let (is_early, summary) = tracker
        .maybe_flush(early_t, || None)
        .expect("early cadence window must fire at +5 s post-IDR");
    assert!(is_early, "first cadence flush must be SCREEN_CADENCE_EARLY");
    assert!(summary.contains("frames=11 "));
}

#[test]
fn screen_receiver_stop_before_accept_exits_cleanly_without_callbacks() {
    let accepted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let closed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (_port, handle) = spawn_screen_receiver(
        ScreenStreamConfig {
            shared_secret: [0x33u8; 32],
            stream_connection_id: 9,
            vpu_stream_sock: std::env::temp_dir()
                .join(format!("cprx-scr-no-vpu-{}.sock", std::process::id())),
            screen_rcvbuf: 0,
        },
        RecordingScreenCb {
            accepted: Arc::clone(&accepted),
            closed: Arc::clone(&closed),
            errors: Arc::clone(&errors),
        },
    )
    .unwrap();

    handle.stop();
    thread::sleep(Duration::from_millis(80));
    assert!(accepted.lock().unwrap().is_empty());
    assert!(closed.lock().unwrap().is_empty());
    assert!(errors.lock().unwrap().is_empty());
}
