// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for pairing-mode TCP suppression, session replacement eviction, and
//! RTSP `SETUP` stream_type=102 `controlPort` / malformed-request warning diagnostics.

use crate::harness::{
    MockCallbacks, SuppressibleCallbacks, WarnRecorderCallbacks, decode_bplist, encode_bplist,
    free_tcp_port, init_paired_store, pair_verify_and_record, send_rtsp_and_read, wait_for_flag,
};
use cprx_rtsp::bplist::Plist;
use cprx_rtsp::server::{ActiveSessionControl, spawn_rtsp_server};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn pairing_mode_disconnects_active_session_and_refuses_tcp_reconnect_until_cleared() {
    let ctrl_id = "22222222-3333-4444-8555-666666666666";
    let (tmp, store, ctrl_sk) = init_paired_store("pairhold", ctrl_id, 0x66).unwrap();

    let inner = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let suppress = Arc::new(AtomicBool::new(false));
    let cb = Arc::new(SuppressibleCallbacks {
        inner: Arc::clone(&inner),
        suppress: Arc::clone(&suppress),
        accepted: AtomicU32::new(0),
        suppressed: AtomicU32::new(0),
    });

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb.clone(),
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    // 1. Phone A connects normally -> session_live == true
    let _phone_a_conn = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x31).unwrap();
    assert!(wait_for_flag(
        &inner.session_live,
        40,
        Duration::from_millis(5)
    ));
    assert_eq!(cb.accepted.load(Ordering::SeqCst), 1);

    // 2. Enter SetPairingMode(true): enable suppression + disconnect active session
    suppress.store(true, Ordering::SeqCst);
    session_ctl.disconnect_active();
    assert!(wait_for_flag(
        &inner.session_ended,
        50,
        Duration::from_millis(20)
    ));
    inner.session_live.store(false, Ordering::SeqCst);

    // 3. Phone A attempts Wi-Fi/TCP auto-reconnect while pairing_mode=true -> MUST be refused!
    assert!(
        pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x32).is_err(),
        "Phone A TCP/RTSP auto-reconnect MUST be rejected during pairing_mode=true"
    );
    assert!(cb.suppressed.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        cb.accepted.load(Ordering::SeqCst),
        1,
        "on_rtsp_accepted must NOT fire while pairing_mode=true"
    );
    assert!(
        !inner.session_live.load(Ordering::SeqCst),
        "session_live must remain false while pairing_mode=true"
    );

    // 4. Exit SetPairingMode(false) -> reconnect succeeds cleanly again!
    suppress.store(false, Ordering::SeqCst);
    let _phone_a_after = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x33).unwrap();
    assert!(wait_for_flag(
        &inner.session_live,
        40,
        Duration::from_millis(5)
    ));
    assert_eq!(cb.accepted.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn session_replacement_evicts_stale_streams_without_tearing_down_new_session() {
    let ctrl_id = "33333333-4444-4555-8666-777777777777";
    let (tmp, store, ctrl_sk) = init_paired_store("replace", ctrl_id, 0x77).unwrap();

    let cb = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb.clone(),
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    // Session 1 connects and goes live
    let _sess1 = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x41).unwrap();
    assert!(wait_for_flag(
        &cb.session_live,
        40,
        Duration::from_millis(5)
    ));
    assert!(session_ctl.is_active());

    // Session 2 authenticates and replaces Session 1: stale streams are torn down once on install,
    // Session 1's exiting thread MUST NOT emit session_ended or tear down Session 2!
    let mut sess2 = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x42).unwrap();
    std::thread::sleep(Duration::from_millis(320));
    assert!(session_ctl.is_active());
    assert!(!cb.session_ended.load(Ordering::SeqCst));
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 1);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 3);

    // Session 2 remains fully responsive and tears down cleanly with reason="teardown"
    assert_eq!(
        send_rtsp_and_read(&mut sess2, "POST", "/feedback", 10, None, &[])
            .unwrap()
            .status_code,
        200
    );
    assert_eq!(
        send_rtsp_and_read(&mut sess2, "TEARDOWN", "rtsp://127.0.0.1/1", 11, None, &[])
            .unwrap()
            .status_code,
        200
    );

    assert!(wait_for_flag(
        &cb.session_ended,
        50,
        Duration::from_millis(20)
    ));
    assert_eq!(
        cb.last_end_reason.lock().unwrap().as_deref(),
        Some("teardown")
    );
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 2);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 6);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn rtsp_setup_102_returns_control_port_and_malformed_setup_and_501_log_warnings() {
    let ctrl_id = "44444444-5555-4666-8777-888888888888";
    let (tmp, store, ctrl_sk) = init_paired_store("warn", ctrl_id, 0x66).unwrap();

    let inner = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let warns = Arc::new(Mutex::new(Vec::new()));
    let cb = Arc::new(WarnRecorderCallbacks {
        inner: Arc::clone(&inner),
        warns: Arc::clone(&warns),
    });

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb,
        ActiveSessionControl::new(),
        Arc::clone(&stop),
    )
    .unwrap();

    let mut sess = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x51).unwrap();

    // 1) MainHighAudio stream_type=102 SETUP must return both dataPort and controlPort
    let setup_102 = encode_bplist(&Plist::dict(vec![(
        "streams",
        Plist::Array(vec![Plist::dict(vec![
            ("type", Plist::UInt(102)),
            ("streamConnectionID", Plist::UInt(10202)),
            ("audioFormat", Plist::UInt(1 << 22)),
            ("audioType", Plist::String("media".into())),
            ("spf", Plist::UInt(1024)),
            ("controlPort", Plist::UInt(57249)),
        ])]),
    )]))
    .unwrap();
    let resp_102 = send_rtsp_and_read(
        &mut sess,
        "SETUP",
        "rtsp://127.0.0.1/1",
        10,
        Some("application/x-apple-binary-plist"),
        &setup_102,
    )
    .unwrap();
    assert_eq!(resp_102.status_code, 200);
    let pl_102 = decode_bplist(&resp_102.body).unwrap();
    let st0 = &pl_102.get("streams").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(st0.get("type").and_then(Plist::as_u64), Some(102));
    assert_eq!(st0.get("dataPort").and_then(Plist::as_u64), Some(51002));
    assert_eq!(st0.get("controlPort").and_then(Plist::as_u64), Some(51003));

    // 2) Corrupt SETUP body -> 400 Bad Request + loud RTSP_SETUP_DECODE_ERR warning
    assert_eq!(
        send_rtsp_and_read(
            &mut sess,
            "SETUP",
            "rtsp://127.0.0.1/1",
            11,
            Some("application/x-apple-binary-plist"),
            b"not-a-bplist",
        )
        .unwrap()
        .status_code,
        400
    );

    // 3) Unknown RTSP method -> 501 Not Implemented + loud RTSP_METHOD_UNSUPPORTED warning
    assert_eq!(
        send_rtsp_and_read(&mut sess, "BOGUS", "/mystery", 12, None, &[])
            .unwrap()
            .status_code,
        501
    );

    let got_warns = warns.lock().unwrap();
    assert!(
        got_warns
            .iter()
            .any(|w| w.contains("RTSP_SETUP_DECODE_ERR:") && w.contains("body_len=12")),
        "expected RTSP_SETUP_DECODE_ERR warning, got: {got_warns:?}"
    );
    assert!(
        got_warns
            .iter()
            .any(|w| w.contains("RTSP_METHOD_UNSUPPORTED: method=BOGUS uri=/mystery")),
        "expected RTSP_METHOD_UNSUPPORTED warning, got: {got_warns:?}"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}
