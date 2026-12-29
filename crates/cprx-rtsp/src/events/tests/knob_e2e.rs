// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted loopback integration tests for rotary knob 1-in-flight pacing and delta coalescing.

use super::super::{
    EventTelemetryCallback, EventTelemetryKind, ReverseEventSender, spawn_reverse_event_channel,
};
use crate::bplist::{self, Plist};
use crate::rtsp_wire::{RtspConn, RtspRequest, SessionLiveness, SessionStopSignal, StopReason};
use cprx_hap::HapError;
use cprx_hap::hkdf::{ChannelKeys, derive_event_keys};
use cprx_hap::stream::HapStreamCipher;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type FlagBarrier = Arc<(Mutex<bool>, Condvar)>;

fn new_flag() -> FlagBarrier {
    Arc::new((Mutex::new(false), Condvar::new()))
}

fn signal_flag(flag: &FlagBarrier) {
    *flag.0.lock().unwrap() = true;
    flag.1.notify_all();
}

fn wait_flag(flag: &FlagBarrier) {
    let mut g = flag.0.lock().unwrap();
    while !*g {
        g = flag.1.wait(g).unwrap();
    }
}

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

fn decode_hid_req(req: &RtspRequest) -> (String, Vec<u8>) {
    let pl = bplist::decode(&req.body).expect("decode bplist");
    let uuid = pl.get("uuid").and_then(Plist::as_str).unwrap().to_string();
    let rep = pl
        .get("hidReport")
        .and_then(Plist::as_data)
        .unwrap()
        .to_vec();
    (uuid, rep)
}

fn assert_no_request_within(conn: &mut RtspConn, dur: Duration, msg: &str) {
    conn.stream().set_read_timeout(Some(dur)).unwrap();
    let blocked = conn.read_request();
    assert!(
        matches!(
            blocked,
            Err(HapError::Io(ref e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ),
        "{msg}, got: {blocked:?}"
    );
    conn.stream()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
}

fn wait_for_cadence_log(logs: &Mutex<Vec<(EventTelemetryKind, String)>>) -> String {
    for _ in 0..40 {
        if let Some(line) = logs
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
            .map(|(_, d)| d.clone())
        {
            return line;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("expected teardown HidEventCadence log");
}

#[test]
fn rotary_knob_e2e_caps_inflight_to_one_coalesces_burst_and_avoids_backpressure() {
    let secret = [0xb1u8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(EventTelemetryKind, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |kind, detail| {
        logs_cb.lock().unwrap().push((kind, detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(on_event_log),
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let first_rx = new_flag();
    let burst_queued = new_flag();
    let first_rx_p = Arc::clone(&first_rx);
    let burst_queued_p = Arc::clone(&burst_queued);

    let peer_handle = thread::spawn(move || {
        // 1) Receive first rotary tick (+1) and hold its ACK.
        let r1 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(decode_hid_req(&r1), ("knob-uuid".into(), vec![0, 0, 0, 1]));
        signal_flag(&first_rx_p);

        // 2) Wait until 15 more +1 ticks AND a non-rotary control command are queued.
        //    Control command MUST bypass immediately while the 15 rotary ticks stay gated at 1.
        wait_flag(&burst_queued_p);
        let r_ctrl = peer_conn.read_request().unwrap().unwrap();
        let pl = bplist::decode(&r_ctrl.body).expect("decode night mode");
        assert_eq!(pl.get("type").and_then(Plist::as_str), Some("setNightMode"));
        assert_no_request_within(
            &mut peer_conn,
            Duration::from_millis(60),
            "coalesced rotary burst must wait while 1st rotary tick is unacked",
        );

        // 3) ACK 1st rotary tick + control -> single coalesced +15 rotary report arrives!
        write_ok(&mut peer_conn, r1.cseq());
        write_ok(&mut peer_conn, r_ctrl.cseq());
        let r2 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(decode_hid_req(&r2), ("knob-uuid".into(), vec![0, 0, 0, 15]));
        write_ok(&mut peer_conn, r2.cseq());
        thread::sleep(Duration::from_millis(20));
    });

    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    wait_flag(&first_rx);

    for _ in 0..15 {
        assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    }
    assert!(tx.send_night_mode(true));
    signal_flag(&burst_queued);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.knob_ack_count() < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.knob_ack_count(), 2);
    assert_eq!(tx.hid_ack_count(), 2);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
    let cadence = wait_for_cadence_log(&logs);
    assert!(
        cadence.contains("touch=0 knob=2 other=0 ctrl=1 coalesced=0 coalesced_knob=14")
            && cadence.contains("backpressure=0"),
        "unexpected rotary cadence summary: {cadence}"
    );
}

#[test]
fn rotary_knob_e2e_button_edge_unlocks_coalesced_rotation_in_strict_fifo_order() {
    let secret = [0xb2u8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let first_rx = new_flag();
    let select_queued = new_flag();
    let first_rx_p = Arc::clone(&first_rx);
    let select_queued_p = Arc::clone(&select_queued);

    let peer_handle = thread::spawn(move || {
        // Hold ACK on 1st rotary tick (+1).
        let r1 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(decode_hid_req(&r1), ("knob-uuid".into(), vec![0, 0, 0, 1]));
        signal_flag(&first_rx_p);

        // Once 4 more ticks + Select down + Select up are queued, ALL THREE MUST flush
        // immediately in strict FIFO order WITHOUT waiting for r1's ACK!
        wait_flag(&select_queued_p);
        let r2 = peer_conn.read_request().unwrap().unwrap();
        let r3 = peer_conn.read_request().unwrap().unwrap();
        let r4 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(decode_hid_req(&r2), ("knob-uuid".into(), vec![0, 0, 0, 4]));
        assert_eq!(decode_hid_req(&r3), ("knob-uuid".into(), vec![1, 0, 0, 0]));
        assert_eq!(decode_hid_req(&r4), ("knob-uuid".into(), vec![0, 0, 0, 0]));

        for req in [r1, r2, r3, r4] {
            write_ok(&mut peer_conn, req.cseq());
        }
        thread::sleep(Duration::from_millis(20));
    });

    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    wait_flag(&first_rx);

    for _ in 0..4 {
        assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    }
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[1, 0, 0, 0]));
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 0]));
    signal_flag(&select_queued);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.knob_ack_count() < 4 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.knob_ack_count(), 4);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
}

#[test]
fn rotary_knob_e2e_opposite_turns_cancel_to_zero_without_wire_traffic() {
    let secret = [0xb3u8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(EventTelemetryKind, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |kind, detail| {
        logs_cb.lock().unwrap().push((kind, detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(on_event_log),
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let first_rx = new_flag();
    let cancel_queued = new_flag();
    let final_queued = new_flag();
    let first_rx_p = Arc::clone(&first_rx);
    let cancel_queued_p = Arc::clone(&cancel_queued);
    let final_queued_p = Arc::clone(&final_queued);

    let peer_handle = thread::spawn(move || {
        let r1 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(decode_hid_req(&r1), ("knob-uuid".into(), vec![0, 0, 0, 1]));
        signal_flag(&first_rx_p);

        // Wait for +1, +1, -2 cancellation, then ACK r1 and prove ZERO wire report follows!
        wait_flag(&cancel_queued_p);
        write_ok(&mut peer_conn, r1.cseq());
        assert_no_request_within(
            &mut peer_conn,
            Duration::from_millis(60),
            "zero-sum opposite turns must drop cleanly with no wire report",
        );

        // Subsequent fresh turn arrives normally.
        signal_flag(&final_queued_p);
        let r2 = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(
            decode_hid_req(&r2),
            ("knob-uuid".into(), vec![0, 0, 0, (-1i8) as u8])
        );
        write_ok(&mut peer_conn, r2.cseq());
        thread::sleep(Duration::from_millis(20));
    });

    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    wait_flag(&first_rx);

    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 1]));
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, (-2i8) as u8]));
    signal_flag(&cancel_queued);

    wait_flag(&final_queued);
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, (-1i8) as u8]));

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.knob_ack_count() < 2 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.knob_ack_count(), 2);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
    let cadence = wait_for_cadence_log(&logs);
    assert!(
        cadence.contains("touch=0 knob=2 other=0 ctrl=0 coalesced=0 coalesced_knob=3")
            && cadence.contains("max_inflight=1 backpressure=0"),
        "unexpected cancellation cadence summary: {cadence}"
    );
}
