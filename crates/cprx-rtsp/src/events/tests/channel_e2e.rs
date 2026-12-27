// SPDX-License-Identifier: GPL-3.0-or-later
//! Live loopback integration tests for encrypted pipelined and stop-and-wait event channels.

use super::super::{
    EVENT_PIPELINE_MAX_INFLIGHT, EventTelemetryCallback, ReverseEventSender, event_max_inflight,
    spawn_reverse_event_channel,
};
use crate::bplist::{self, Plist};
use crate::rtsp_wire::{RtspConn, SessionLiveness, SessionStopSignal, StopReason};
use cprx_hap::HapError;
use cprx_hap::hkdf::{ChannelKeys, derive_event_keys};
use cprx_hap::stream::HapStreamCipher;
use cprx_hid::wake::WakeNotifier;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn connect_encrypted_peer(port: u16, tx: &ReverseEventSender, secret: &[u8; 32]) -> RtspConn {
    let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for _ in 0..40 {
        if tx.is_connected() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(tx.is_connected());

    // Peer uses swapped Event HAP keys (peer reads with server_write_key, writes with server_read_key).
    let acc_keys = derive_event_keys(secret);
    let peer_keys = ChannelKeys {
        server_read_key: acc_keys.server_write_key,
        server_write_key: acc_keys.server_read_key,
    };
    let mut peer_conn = RtspConn::new(peer);
    peer_conn.upgrade_hap(HapStreamCipher::new(peer_keys));
    peer_conn
}

fn write_ok(conn: &mut RtspConn, cseq: &str) {
    let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n");
    conn.write_all_rtsp(resp.as_bytes()).unwrap();
}

#[test]
fn event_channel_peer_eof_records_classified_event_eof_reason() {
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let (port, tx) = spawn_reverse_event_channel(
        [0x42u8; 32],
        false,
        true,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
        None,
    )
    .unwrap();

    let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    for _ in 0..40 {
        if tx.is_connected() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(tx.is_connected());

    // Drop peer TCP socket, then send a command -> must record classified event drop reason.
    drop(peer);
    assert!(tx.send_night_mode(true));
    for _ in 0..50 {
        if stop.is_stopped() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(stop.is_stopped());
    assert!(
        matches!(
            stop.reason(),
            StopReason::EventEof | StopReason::EventWriteError | StopReason::EventReadError
        ),
        "unexpected event drop reason: {:?}",
        stop.reason()
    );
}

#[test]
fn event_channel_signals_wake_notifier_immediately_on_hid_ack() {
    let secret = [0x5au8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        true,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(Arc::clone(&wake)),
        None,
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || {
        let req = peer_conn
            .read_request()
            .expect("read encrypted POST /command")
            .expect("expected request");
        assert_eq!(req.method, "POST");
        assert_eq!(req.uri, "/command");
        write_ok(&mut peer_conn, req.cseq());
        thread::sleep(Duration::from_millis(50));
    });

    assert!(tx.send_hid_report("knob-uuid", &[0, 0, 0, 1]));

    let mut pfd = libc::pollfd {
        fd: wake.read_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let t0 = Instant::now();
    // SAFETY: `pfd` is a valid stack `pollfd` referencing `wake`'s open pipe/eventfd descriptor.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, 1000) };
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(rc, 1, "expected WakeNotifier fd to become readable on ACK");
    assert_ne!(pfd.revents & libc::POLLIN, 0);
    assert!(
        elapsed_ms < 250,
        "expected immediate wake on HID 200 OK, got {elapsed_ms} ms"
    );
    assert_eq!(tx.hid_ack_count(), 1);
    wake.drain();

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
}

#[test]
fn pipelined_event_channel_enforces_inflight_bound_fifo_order_and_splits_knob_acks() {
    assert_eq!(event_max_inflight(false), EVENT_PIPELINE_MAX_INFLIGHT);
    assert_eq!(event_max_inflight(true), 1);

    let secret = [0x6bu8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        false, // pipelined (`max_inflight = EVENT_PIPELINE_MAX_INFLIGHT`)
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
        None,
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || {
        // 1) Read the first 6 pipelined requests WITHOUT sending any 200 OK yet.
        let mut first_batch_wheels = Vec::new();
        for expected_cseq in 1..=(EVENT_PIPELINE_MAX_INFLIGHT as u32) {
            let req = peer_conn.read_request().unwrap().unwrap();
            assert_eq!(req.cseq(), expected_cseq.to_string());
            let pl = bplist::decode(&req.body).expect("decode bplist");
            let rep = pl.get("hidReport").and_then(Plist::as_data).unwrap();
            first_batch_wheels.push(rep[3]);
        }
        assert_eq!(first_batch_wheels, vec![1, 2, 3, 4, 5, 6]);

        // 2) Confirm inflight bound: 7th request MUST NOT arrive before at least one 200 OK.
        peer_conn
            .stream()
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let blocked = peer_conn.read_request();
        assert!(
            matches!(
                blocked,
                Err(HapError::Io(ref e))
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ),
            "expected 7th request to wait at inflight bound, got: {blocked:?}"
        );
        peer_conn
            .stream()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // 3) ACK first 6 -> remaining 4 knob reports (7..=10) + 1 touch report arrive in FIFO order.
        for cseq in 1..=(EVENT_PIPELINE_MAX_INFLIGHT as u32) {
            write_ok(&mut peer_conn, &cseq.to_string());
        }
        let mut rest_wheels = Vec::new();
        for expected_cseq in (EVENT_PIPELINE_MAX_INFLIGHT as u32 + 1)..=11 {
            let req = peer_conn.read_request().unwrap().unwrap();
            assert_eq!(req.cseq(), expected_cseq.to_string());
            let pl = bplist::decode(&req.body).expect("decode tail bplist");
            let rep = pl.get("hidReport").and_then(Plist::as_data).unwrap();
            if expected_cseq <= 10 {
                rest_wheels.push(rep[3]);
            } else {
                assert_eq!(rep, &[1, 20, 0, 30, 0]);
            }
            write_ok(&mut peer_conn, &expected_cseq.to_string());
        }
        assert_eq!(rest_wheels, vec![7, 8, 9, 10]);
        thread::sleep(Duration::from_millis(30));
    });

    for i in 1u8..=10 {
        assert!(tx.send_knob_hid_report("knob-uuid", &[0, 0, 0, i]));
    }
    assert!(tx.send_touch_hid_report("touch-uuid", &[1, 20, 0, 30, 0], false));

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < 11 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), 11);
    // Touch ACK MUST NOT increment `knob_ack_count()`.
    assert_eq!(tx.knob_ack_count(), 10);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
}

#[test]
fn stop_and_wait_fallback_strictly_bounds_inflight_to_one() {
    let secret = [0x7cu8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        true, // strict stop-and-wait fallback (`CPRX_EV_STOP_WAIT=1`)
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
        None,
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || {
        let req1 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(req1.cseq(), "1");

        // Request 2 MUST NOT arrive until Request 1 is ACKed.
        peer_conn
            .stream()
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let blocked = peer_conn.read_request();
        assert!(matches!(
            blocked,
            Err(HapError::Io(ref e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ));
        peer_conn
            .stream()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        for cseq in 1u32..=3 {
            if cseq > 1 {
                let req = peer_conn.read_request().unwrap().unwrap();
                assert_eq!(req.cseq(), cseq.to_string());
            }
            write_ok(&mut peer_conn, &cseq.to_string());
        }
        thread::sleep(Duration::from_millis(30));
    });

    for i in 1u8..=3 {
        assert!(tx.send_knob_hid_report("knob-uuid", &[0, 0, 0, i]));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.knob_ack_count() < 3 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.knob_ack_count(), 3);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
}

#[test]
fn event_channel_emits_slow_ack_and_teardown_cadence_with_coalesced_and_backpressure() {
    let secret = [0x8du8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |tag, detail| {
        logs_cb
            .lock()
            .unwrap()
            .push((tag.to_string(), detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        true, // stop-and-wait (max_inflight=1) to exercise backpressure deterministically
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
        Some(on_event_log),
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || {
        // Delay first knob ACK by 95 ms -> triggers HID_SLOW_ACK AND causes touch drags to coalesce.
        let req1 = peer_conn.read_request().unwrap().unwrap();
        thread::sleep(Duration::from_millis(95));
        write_ok(&mut peer_conn, req1.cseq());

        let req2 = peer_conn.read_request().unwrap().unwrap();
        write_ok(&mut peer_conn, req2.cseq());
        thread::sleep(Duration::from_millis(30));
    });

    assert!(tx.send_knob_hid_report("knob-uuid", &[0, 0, 0, 1]));
    thread::sleep(Duration::from_millis(15));
    assert!(tx.send_touch_hid_report("touch-uuid", &[1, 10, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("touch-uuid", &[1, 30, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("touch-uuid", &[1, 50, 0, 20, 0], true));

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), 2);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
    for _ in 0..40 {
        if logs
            .lock()
            .unwrap()
            .iter()
            .any(|(t, _)| t == "HID_EVENT_CADENCE")
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let captured = logs.lock().unwrap();
    assert!(
        captured
            .iter()
            .any(|(t, d)| t == "HID_SLOW_ACK" && d.contains("kind=knob")),
        "expected HID_SLOW_ACK for delayed knob report, got: {captured:?}"
    );
    let cadence = captured
        .iter()
        .find(|(t, _)| t == "HID_EVENT_CADENCE")
        .map(|(_, d)| d.as_str())
        .expect("expected teardown HID_EVENT_CADENCE");
    assert!(
        cadence.contains("touch=1 knob=1 other=0 ctrl=0 coalesced=2 max_inflight=1")
            && cadence.contains("backpressure=1")
            && cadence.contains("gt50="),
        "unexpected teardown HID_EVENT_CADENCE: {cadence}"
    );
}
