// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for RTSP `SETUP` stream metadata/diagnostics and `/command` TimeSync boost triggers.

use super::super::callbacks::RtspCallbacks;
use super::super::command::{CommandContext, handle_command};
use super::super::setup::{SetupContext, handle_setup};
use super::super::{ActiveSessionControl, WireModesState};
use super::MockRtspCallbacks;
use crate::bplist::{self, Plist};
use crate::rtsp_wire::{RtspRequest, SessionLiveness, SessionStopSignal};
use crate::timesync::TimeSyncBoostHandle;
use cprx_iap2::link::LinkStreamParser;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[test]
fn handle_setup_screen_and_audio_extract_diagnostic_keys_and_buffer_metadata() {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let req = Plist::dict(vec![(
        "streams",
        Plist::Array(vec![
            Plist::dict(vec![
                ("type", Plist::UInt(110)),
                ("streamConnectionID", Plist::UInt(99)),
                ("latencyMs", Plist::UInt(90)),
                ("timestampRawNs", Plist::Bool(true)),
            ]),
            Plist::dict(vec![
                ("type", Plist::UInt(102)),
                ("streamConnectionID", Plist::UInt(77)),
                ("audioFormat", Plist::UInt(0x40_0000)),
                ("audioType", Plist::String("media".into())),
                ("spf", Plist::UInt(1024)),
                ("ct", Plist::UInt(4)),
                ("audioBufferSize", Plist::UInt(131_072)),
                ("latencyMs", Plist::UInt(80)),
                ("dataPort", Plist::UInt(6000)),
                ("controlPort", Plist::UInt(6001)),
            ]),
        ]),
    )]);
    let mut dev_name = None;
    let mut event_tx = None;
    let mut ts_boost = Some(TimeSyncBoostHandle::new());
    let ctl = ActiveSessionControl::new();
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));

    let mut ctx = SetupContext {
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_scope: 0,
        secret: [0x11; 32],
        device_name: &mut dev_name,
        event_tx: &mut event_tx,
        timesync_boost: &mut ts_boost,
        session_ctl: &ctl,
        sess_stop: &stop,
        liveness: &liveness,
        cb: &cb,
    };
    let resp = handle_setup(&req, &mut ctx);
    assert!(
        ts_boost.as_ref().unwrap().is_boosted(Instant::now()),
        "SETUP type=110 must boost TimeSync keep-awake cadence"
    );
    let resp_streams = resp.get("streams").and_then(Plist::as_array).unwrap();
    assert_eq!(resp_streams.len(), 2);
    assert_eq!(
        resp_streams[1].get("dataPort").and_then(Plist::as_u64),
        Some(50102)
    );
    assert_eq!(
        resp_streams[1].get("controlPort").and_then(Plist::as_u64),
        Some(50103),
        "MainHighAudio stream_type=102 SETUP response must include controlPort"
    );
    let got_scr = cap
        .captured_screen
        .lock()
        .unwrap()
        .clone()
        .expect("captured screen setup");
    assert_eq!(got_scr.stream_connection_id, 99);
    assert_eq!(got_scr.latency_ms, Some(90));
    assert_eq!(
        got_scr.raw_keys,
        vec!["latencyMs", "streamConnectionID", "timestampRawNs", "type"]
    );

    let got = cap
        .captured_audio
        .lock()
        .unwrap()
        .clone()
        .expect("captured audio setup");
    assert_eq!(got.stream_type, 102);
    assert_eq!(got.ct, Some(4));
    assert_eq!(got.audio_buffer_size, Some(131_072));
    assert_eq!(got.audio_latency_ms, 80);
    assert_eq!(got.peer_data_port, Some(6000));
    assert_eq!(got.peer_control_port, Some(6001));
    assert_eq!(
        got.raw_keys,
        vec![
            "audioBufferSize",
            "audioFormat",
            "audioType",
            "controlPort",
            "ct",
            "dataPort",
            "latencyMs",
            "spf",
            "streamConnectionID",
            "type",
        ]
    );
}

#[test]
fn handle_setup_logs_audio_failure_and_unknown_stream_type_via_warn_callback() {
    let cap = Arc::new(MockRtspCallbacks::new(true));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let req = Plist::dict(vec![(
        "streams",
        Plist::Array(vec![
            Plist::dict(vec![
                ("type", Plist::UInt(100)),
                ("streamConnectionID", Plist::UInt(11)),
                ("audioFormat", Plist::UInt(0)),
                ("audioType", Plist::String("media".into())),
                ("ct", Plist::UInt(2)),
            ]),
            Plist::dict(vec![
                ("type", Plist::UInt(96)),
                ("streamConnectionID", Plist::UInt(12)),
                ("audioFormat", Plist::UInt(0x8000)),
                ("ct", Plist::UInt(1)),
            ]),
        ]),
    )]);

    let mut dev_name = None;
    let mut event_tx = None;
    let mut ts_boost = None;
    let ctl = ActiveSessionControl::new();
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));

    let mut ctx = SetupContext {
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_scope: 0,
        secret: [0x22; 32],
        device_name: &mut dev_name,
        event_tx: &mut event_tx,
        timesync_boost: &mut ts_boost,
        session_ctl: &ctl,
        sess_stop: &stop,
        liveness: &liveness,
        cb: &cb,
    };
    let resp = handle_setup(&req, &mut ctx);
    assert!(
        resp.get("streams")
            .and_then(Plist::as_array)
            .unwrap()
            .is_empty()
    );
    assert!(
        cap.infos.lock().unwrap().is_empty(),
        "SETUP audio failures must NOT be hidden in suppressed INFO"
    );
    let warns = cap.warns.lock().unwrap();
    assert!(
        warns.iter().any(|w| {
            w.contains("SETUP_AUDIO_FAILED:")
                && w.contains("stream_type=100")
                && w.contains("format=0x0")
                && w.contains("ct=Some(2)")
                && w.contains("all_keys=audioFormat,audioType,ct,streamConnectionID,type")
        }),
        "expected SETUP_AUDIO_FAILED warn with full metadata, got: {warns:?}"
    );
    assert!(
        warns.iter().any(|w| {
            w.contains("SETUP_STREAM_UNKNOWN:")
                && w.contains("stream_type=96")
                && w.contains("format=0x8000")
                && w.contains("ct=Some(1)")
                && w.contains("all_keys=audioFormat,ct,streamConnectionID,type")
        }),
        "expected SETUP_STREAM_UNKNOWN warn with full metadata, got: {warns:?}"
    );
}

#[test]
fn handle_command_and_speech_setup_drive_timesync_boost_and_speech_state() {
    let cb: Arc<dyn RtspCallbacks> = Arc::new(MockRtspCallbacks::new(false));
    let boost = TimeSyncBoostHandle::new();
    let mut modes = WireModesState::initial();
    let event_tx = None;
    let wifi_link = Arc::new(Mutex::new(None));
    let mut parser = LinkStreamParser::default();
    let mut ctrl = None;

    // 1) modesChanged speech_entity 0 -> 1 sets speech_active=true AND boosts TimeSync.
    let siri_on = Plist::dict(vec![
        ("type", Plist::String("modesChanged".into())),
        (
            "params",
            Plist::dict(vec![(
                "appStates",
                Plist::Array(vec![Plist::dict(vec![
                    ("appStateID", Plist::UInt(1)),
                    ("entity", Plist::UInt(1)),
                    ("speechMode", Plist::Int(1)),
                ])]),
            )]),
        ),
    ]);
    let req_on = RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), "1".into())],
        body: bplist::encode(&siri_on).unwrap(),
    };
    let mut cmd_ctx = CommandContext {
        modes: &mut modes,
        event_tx: &event_tx,
        timesync_boost: Some(&boost),
        wifi_iap2_link: &wifi_link,
        wifi_iap2_parser: &mut parser,
        wifi_iap2_ctrl: &mut ctrl,
        mfi: None,
        cb: cb.as_ref(),
    };
    let _ = handle_command(&req_on, &mut cmd_ctx);
    assert!(boost.is_speech_active());
    assert!(boost.is_boosted(Instant::now()));

    // 2) modesChanged speech_entity 1 -> 0 clears speech_active cleanly.
    let siri_off = Plist::dict(vec![
        ("type", Plist::String("modesChanged".into())),
        (
            "params",
            Plist::dict(vec![(
                "appStates",
                Plist::Array(vec![Plist::dict(vec![
                    ("appStateID", Plist::UInt(1)),
                    ("entity", Plist::UInt(0)),
                    ("speechMode", Plist::Int(-1)),
                ])]),
            )]),
        ),
    ]);
    let req_off = RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), "2".into())],
        body: bplist::encode(&siri_off).unwrap(),
    };
    let _ = handle_command(&req_off, &mut cmd_ctx);
    assert!(!boost.is_speech_active());

    // 3) SETUP type=100 audioType=speechRecognition (duplex) boosts a fresh TimeSync handle.
    let mut ts_boost2 = Some(TimeSyncBoostHandle::new());
    let speech_setup = Plist::dict(vec![(
        "streams",
        Plist::Array(vec![Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("streamConnectionID", Plist::UInt(77)),
            ("audioType", Plist::String("speechRecognition".into())),
            ("audioFormat", Plist::UInt(0x2000_0000)),
            ("input", Plist::Bool(true)),
        ])]),
    )]);
    let mut dev_name = None;
    let mut ev_tx = None;
    let ctl = ActiveSessionControl::new();
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let mut setup_ctx = SetupContext {
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_scope: 0,
        secret: [0x33; 32],
        device_name: &mut dev_name,
        event_tx: &mut ev_tx,
        timesync_boost: &mut ts_boost2,
        session_ctl: &ctl,
        sess_stop: &stop,
        liveness: &liveness,
        cb: &cb,
    };
    let _ = handle_setup(&speech_setup, &mut setup_ctx);
    assert!(
        ts_boost2.as_ref().unwrap().is_boosted(Instant::now()),
        "duplex speechRecognition SETUP type=100 must trigger TimeSync boost"
    );
}
