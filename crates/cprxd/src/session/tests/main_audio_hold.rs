// SPDX-License-Identifier: GPL-3.0-or-later
//! Session-level tests for `SetAudioOutputReady` `/info` cache invalidation, `ActiveSessionControl`
//! synchronization, `DaemonRtspCallbacks` wiring, and `ChangeModes` continuity dispatch.

use super::make_test_state_with;
use crate::ipc::{
    ContinuityCommand, Entity, ModeChangeRequest, ModeTransferType, ResourceConstraint,
    ResourceTransfer,
};
use crate::log;
use crate::session::DaemonRtspCallbacks;
use cprx_rtsp::bplist::{self, Plist};
use cprx_rtsp::info::InitialMainAudioPolicy;
use cprx_rtsp::server::RtspCallbacks;
use std::sync::Arc;
use std::sync::atomic::Ordering;

fn decode_info_main_audio(bytes: &[u8]) -> (u64, u64, Option<u64>, Option<u64>, Option<u64>, u64) {
    let info = bplist::decode(bytes).expect("decode cached /info bplist");
    let modes = info.get("modes").expect("modes dict");
    let res = modes
        .get("resources")
        .and_then(Plist::as_array)
        .unwrap()
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        .expect("MainAudio resource");
    let perm = modes
        .get("initialPermanentEntity")
        .and_then(Plist::as_array)
        .unwrap()
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        .and_then(|r| r.get("permanentEntity"))
        .and_then(Plist::as_u64)
        .unwrap();
    (
        res.get("transferType").and_then(Plist::as_u64).unwrap(),
        res.get("transferPriority").and_then(Plist::as_u64).unwrap(),
        res.get("takeConstraint").and_then(Plist::as_u64),
        res.get("borrowConstraint").and_then(Plist::as_u64),
        res.get("unborrowConstraint").and_then(Plist::as_u64),
        perm,
    )
}

#[test]
fn audio_output_ready_invalidates_info_cache_and_syncs_session_control_and_callbacks() {
    let (dir, st, stop) = make_test_state_with("info-audio-unready", |_, cfg, _| {
        cfg.audio.start_audio_output_unready = true;
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    assert!(!st.is_audio_output_ready());
    assert!(!st.session_ctl.is_audio_output_ready());

    // Initial /info while unready advertises MainAudio Borrow(unborrowConstraint=Never, perm=1).
    let (raw_unready, policy_unready) = cb.info_bplist_snapshot();
    assert!(st.info.has_cached_bplist());
    assert_eq!(policy_unready, InitialMainAudioPolicy::AccessoryBorrowNever);
    assert_eq!(
        decode_info_main_audio(&raw_unready),
        (3, 500, None, None, Some(1000), 1)
    );

    // Flipping ready=true invalidates cached /info and flips MainAudio to Anytime/Controller.
    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: true });
    assert!(!st.info.has_cached_bplist());
    assert!(st.is_audio_output_ready());
    assert!(st.session_ctl.is_audio_output_ready());
    let (raw_ready, policy_ready) = cb.info_bplist_snapshot();
    assert_eq!(policy_ready, InitialMainAudioPolicy::ControllerAnytime);
    assert_eq!(
        decode_info_main_audio(&raw_ready),
        (1, 100, Some(100), Some(100), None, 1)
    );

    // Redundant SetAudioOutputReady(true) preserves the cached /info entry (no needless churn).
    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: true });
    assert!(st.info.has_cached_bplist());

    // Flipping ready=false invalidates cached /info and restores Borrow(Never).
    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: false });
    assert!(!st.info.has_cached_bplist());
    assert!(!st.is_audio_output_ready());
    assert!(!st.session_ctl.is_audio_output_ready());
    let (raw_unready2, policy_unready2) = cb.info_bplist_snapshot();
    assert_eq!(
        policy_unready2,
        InitialMainAudioPolicy::AccessoryBorrowNever
    );
    assert_eq!(
        decode_info_main_audio(&raw_unready2),
        (3, 500, None, None, Some(1000), 1)
    );

    // Idle manual ChangeModes is safely ignored without panicking or mutating audio_output_ready.
    st.handle_continuity_command(ContinuityCommand::ChangeModes {
        request: ModeChangeRequest {
            main_audio: Some(ResourceTransfer {
                transfer: ModeTransferType::Take,
                entity: Entity::Controller,
                reason: None,
                take_constraint: Some(ResourceConstraint::Anytime),
                borrow_constraint: Some(ResourceConstraint::Anytime),
            }),
            ..ModeChangeRequest::default()
        },
    });
    assert!(!st.is_audio_output_ready());

    // MainAudio hold callback emits structured LIFE telemetry into the flight recorder.
    let marker = format!("test_hold_marker_{}", log::mono_us());
    cb.on_main_audio_hold(&marker);
    let snap = log::snapshot_diag(0, 0);
    assert!(
        snap.lines
            .iter()
            .any(|l| l.contains("MAIN_AUDIO_HOLD") && l.contains(&marker)),
        "MAIN_AUDIO_HOLD callback must log to always-on flight recorder"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cached_info_bplist_key_and_payload_stay_consistent_under_concurrent_ready_toggles() {
    let (dir, st, stop) = make_test_state_with("info-cache-race", |_, cfg, _| {
        cfg.audio.start_audio_output_unready = true;
    });

    let writer_st = Arc::clone(&st);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_done = Arc::clone(&done);
    let writer = std::thread::spawn(move || {
        for i in 0..200 {
            let ready = (i % 2) == 0;
            writer_st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready });
            writer_st.night_mode.store(ready, Ordering::Relaxed);
        }
        writer_done.store(true, Ordering::Release);
    });

    let unready_expected = (3, 500, None, None, Some(1000), 1);
    let ready_expected = (1, 100, Some(100), Some(100), None, 1);
    while !done.load(Ordering::Acquire) {
        let (raw, policy) = st.cached_info_bplist_snapshot();
        let tup = decode_info_main_audio(&raw);
        let expected = match policy {
            InitialMainAudioPolicy::AccessoryBorrowNever => unready_expected,
            InitialMainAudioPolicy::ControllerAnytime => ready_expected,
        };
        assert_eq!(
            tup, expected,
            "cached_info_bplist_snapshot bytes must match its paired InitialMainAudioPolicy atomically"
        );
    }
    writer.join().unwrap();

    // After concurrent churn completes, BOTH steady states must serve exact matching bytes
    // (proving no cross-key cache poisoning occurred).
    for (ready, expected) in [
        (false, unready_expected),
        (true, ready_expected),
        (false, unready_expected),
    ] {
        st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready });
        let first = st.cached_info_bplist_bytes();
        let second = st.cached_info_bplist_bytes();
        assert_eq!(decode_info_main_audio(&first), expected);
        assert_eq!(decode_info_main_audio(&second), expected);
    }

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}
