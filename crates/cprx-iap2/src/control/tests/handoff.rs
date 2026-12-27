// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for `BtHandoffPhase` active-call deferral, probe timeout, late `0x4155`, and multi-call UUIDs.

use super::super::*;
use cprx_mfi::MockMfiProvider;
use std::time::{Duration, Instant};

fn bt_cfg(enable_call_state: bool) -> Iap2SessionConfig {
    Iap2SessionConfig {
        mode: Iap2TransportMode::BluetoothBootstrap,
        name: "CarPlay".into(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial: "CP00112233".into(),
        firmware_version: "0.3.0".into(),
        hardware_version: "1.0".into(),
        bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        wifi_ssid: "CarPlay-AP".into(),
        wifi_passphrase: "test-passphrase-123".into(),
        wifi_channel: 6,
        enable_location: false,
        enable_route_guidance: false,
        enable_call_state,
    }
}

fn call_msg(status: u8) -> Vec<u8> {
    let mut m = CsmMessage::new(MSG_CALL_STATE_UPDATE);
    m.push_u8(0x0002, status);
    m.encode()
}

fn call_uuid_msg(uuid: &str, status: u8) -> Vec<u8> {
    let mut m = CsmMessage::new(MSG_CALL_STATE_UPDATE);
    m.push_u8(0x0002, status);
    m.push_cstr(0x0004, uuid);
    m.encode()
}

#[test]
fn bt_handoff_ready_fast_path_sends_wifi_immediately_without_call_probe() {
    let mfi = MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]);
    let t0 = Instant::now();

    assert!(!is_call_state_active(0));
    for active in 1..=5 {
        assert!(is_call_state_active(active));
    }
    assert!(!is_call_state_active(6));

    // audio_output_ready=true -> 0 ms immediate 0x5703, zero 0x4154/0x4155/0x4156 overhead.
    let mut sess_ready = Iap2ControlSession::new(bt_cfg(false));
    let (id_out, _) = sess_ready
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_START_IDENTIFICATION).encode(),
            &mfi,
            true,
            t0,
        )
        .unwrap();
    let id_csm = CsmMessage::decode(&id_out[0]).unwrap();
    assert_eq!(
        id_csm.find(0x0006).unwrap(),
        &MSG_WIFI_CONFIG_INFO.to_be_bytes()
    );
    assert_eq!(
        id_csm.find(0x0007).unwrap(),
        &MSG_REQUEST_WIFI_CONFIG.to_be_bytes()
    );
    let (acc_out, _) = sess_ready
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
            &mfi,
            true,
            t0,
        )
        .unwrap();
    assert!(acc_out.is_empty());
    assert_eq!(sess_ready.bt_handoff_phase(), &BtHandoffPhase::Inactive);
    let (wifi_out, wifi_evs) = sess_ready
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            true,
            t0,
        )
        .unwrap();
    assert_eq!(wifi_evs, vec![Iap2Event::WifiCredentialsSent]);
    assert_eq!(wifi_out.len(), 1);
    assert_eq!(
        CsmMessage::decode(&wifi_out[0]).unwrap().msg_id,
        MSG_WIFI_CONFIG_INFO
    );
    assert!(!sess_ready.has_deferred_wifi_handoff());
}

#[test]
fn bt_handoff_active_call_defers_and_releases_on_audio_ready() {
    let mfi = MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]);
    let t0 = Instant::now();

    // audio_output_ready=false + 0x4155 Active -> 0x5703 deferred;
    // audio_output_ready=true releases deferred 0x5703 + 0x4156 immediately.
    let mut sess_call = Iap2ControlSession::new(bt_cfg(true));
    let (id_out2, _) = sess_call
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_START_IDENTIFICATION).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    let id_csm2 = CsmMessage::decode(&id_out2[0]).unwrap();
    let sent_ids: Vec<u16> = id_csm2
        .find(0x0006)
        .unwrap()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    let recv_ids: Vec<u16> = id_csm2
        .find(0x0007)
        .unwrap()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    assert_eq!(
        sent_ids,
        vec![
            MSG_WIFI_CONFIG_INFO,
            MSG_START_CALL_STATE,
            MSG_STOP_CALL_STATE
        ]
    );
    assert_eq!(
        recv_ids,
        vec![MSG_REQUEST_WIFI_CONFIG, MSG_CALL_STATE_UPDATE]
    );

    let (acc_out2, _) = sess_call
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    assert_eq!(acc_out2.len(), 1);
    assert_eq!(
        CsmMessage::decode(&acc_out2[0]).unwrap().msg_id,
        MSG_START_CALL_STATE
    );
    assert!(matches!(
        sess_call.bt_handoff_phase(),
        BtHandoffPhase::Monitoring {
            seen_snapshot: false,
            ..
        }
    ));

    let (call_out, call_evs) = sess_call
        .handle_message_with_readiness(&call_msg(4), &mfi, false, t0)
        .unwrap();
    assert!(call_out.is_empty());
    assert!(matches!(call_evs[0], Iap2Event::CallState(ref c) if c.status == 4));

    let (def_out, def_evs) = sess_call
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    assert!(def_out.is_empty());
    assert_eq!(
        def_evs,
        vec![Iap2Event::WifiCredentialsDeferred { call_active: true }]
    );
    assert!(matches!(
        sess_call.bt_handoff_phase(),
        BtHandoffPhase::DeferredActiveCall { .. }
    ));

    // Must remain deferred well past 250 ms while call is active & audio not ready.
    let (still_out, still_evs) =
        sess_call.poll_deferred_handoff(false, t0 + Duration::from_secs(60));
    assert!(still_out.is_empty());
    assert!(still_evs.is_empty());

    // Flipping audio_output_ready=true flushes 0x5703 + 0x4156 immediately.
    let (rel_out, rel_evs) = sess_call.poll_deferred_handoff(true, t0 + Duration::from_secs(61));
    assert_eq!(rel_evs, vec![Iap2Event::WifiCredentialsSent]);
    assert_eq!(rel_out.len(), 2);
    assert_eq!(
        CsmMessage::decode(&rel_out[0]).unwrap().msg_id,
        MSG_WIFI_CONFIG_INFO
    );
    assert_eq!(
        CsmMessage::decode(&rel_out[1]).unwrap().msg_id,
        MSG_STOP_CALL_STATE
    );
    assert_eq!(sess_call.bt_handoff_phase(), &BtHandoffPhase::Inactive);

    // Late in-flight 0x4155 after audio_output_ready release MUST be ignored completely.
    let (late_rel_out, late_rel_evs) = sess_call
        .handle_message_with_readiness(
            &call_uuid_msg("uuid-late-ready", 4),
            &mfi,
            false,
            t0 + Duration::from_secs(62),
        )
        .unwrap();
    assert!(late_rel_out.is_empty());
    assert!(late_rel_evs.is_empty());
    assert!(!sess_call.is_bt_call_active());
}

#[test]
fn bt_handoff_probe_upgrade_hangup_timeout_and_late_frame_rejection() {
    let mfi = MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]);
    let t0 = Instant::now();

    // (a) 0x5702 arrives BEFORE 0x4155 -> DeferredProbe upgraded to DeferredActiveCall ->
    //     released immediately on 0x4155 Disconnected even while audio_output_ready stays false.
    let mut sess_hangup = Iap2ControlSession::new(bt_cfg(true));
    let _ = sess_hangup
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    let (p_out, p_evs) = sess_hangup
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    assert!(p_out.is_empty());
    assert_eq!(
        p_evs,
        vec![Iap2Event::WifiCredentialsDeferred { call_active: false }]
    );
    assert!(matches!(
        sess_hangup.bt_handoff_phase(),
        BtHandoffPhase::DeferredProbe { .. }
    ));

    let (a_out, a_evs) = sess_hangup
        .handle_message_with_readiness(&call_msg(2), &mfi, false, t0 + Duration::from_millis(40))
        .unwrap();
    assert!(a_out.is_empty());
    assert!(a_evs.contains(&Iap2Event::WifiCredentialsDeferred { call_active: true }));
    assert!(matches!(
        sess_hangup.bt_handoff_phase(),
        BtHandoffPhase::DeferredActiveCall { .. }
    ));
    let (hold_out, _) = sess_hangup.poll_deferred_handoff(false, t0 + Duration::from_secs(5));
    assert!(hold_out.is_empty());

    let (h_out, h_evs) = sess_hangup
        .handle_message_with_readiness(&call_msg(0), &mfi, false, t0 + Duration::from_secs(6))
        .unwrap();
    assert!(h_evs.contains(&Iap2Event::WifiCredentialsSent));
    assert_eq!(h_out.len(), 2);
    assert_eq!(
        CsmMessage::decode(&h_out[0]).unwrap().msg_id,
        MSG_WIFI_CONFIG_INFO
    );
    assert_eq!(
        CsmMessage::decode(&h_out[1]).unwrap().msg_id,
        MSG_STOP_CALL_STATE
    );
    assert_eq!(sess_hangup.bt_handoff_phase(), &BtHandoffPhase::Inactive);

    // (b) Bounded 250 ms probe releases 0x5703 automatically when no 0x4155 arrives.
    let mut sess_probe = Iap2ControlSession::new(bt_cfg(true));
    let _ = sess_probe
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    let (w_out, _) = sess_probe
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    assert!(w_out.is_empty());
    let (early_out, _) = sess_probe.poll_deferred_handoff(false, t0 + Duration::from_millis(200));
    assert!(early_out.is_empty());
    let (tm_out, tm_evs) = sess_probe.poll_deferred_handoff(false, t0 + BT_CALL_PROBE_TIMEOUT);
    assert_eq!(tm_evs, vec![Iap2Event::WifiCredentialsSent]);
    assert_eq!(tm_out.len(), 2);
    assert_eq!(
        CsmMessage::decode(&tm_out[0]).unwrap().msg_id,
        MSG_WIFI_CONFIG_INFO
    );
    assert_eq!(
        CsmMessage::decode(&tm_out[1]).unwrap().msg_id,
        MSG_STOP_CALL_STATE
    );

    // Late in-flight 0x4155 after probe timeout + 0x4156 MUST be ignored completely.
    let (late_tm_out, late_tm_evs) = sess_probe
        .handle_message_with_readiness(
            &call_uuid_msg("uuid-late-probe", 4),
            &mfi,
            false,
            t0 + BT_CALL_PROBE_TIMEOUT + Duration::from_millis(20),
        )
        .unwrap();
    assert!(late_tm_out.is_empty());
    assert!(late_tm_evs.is_empty());
    assert!(!sess_probe.is_bt_call_active());
}

#[test]
fn bt_handoff_multi_call_uuids_and_phase_invariants() {
    let mfi = MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]);
    let t0 = Instant::now();

    let mut sess_multi = Iap2ControlSession::new(bt_cfg(true));
    let _ = sess_multi
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    let (_, m1_evs) = sess_multi
        .handle_message_with_readiness(&call_uuid_msg("uuid-1", 4), &mfi, false, t0)
        .unwrap();
    assert!(m1_evs.contains(&Iap2Event::BtCallActivity { active: true }));
    let (mdef_out, mdef_evs) = sess_multi
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            false,
            t0,
        )
        .unwrap();
    assert!(mdef_out.is_empty());
    assert_eq!(
        mdef_evs,
        vec![Iap2Event::WifiCredentialsDeferred { call_active: true }]
    );

    // Duplicate 0x5702 while already DeferredActiveCall is a no-op (no duplicate deferral event).
    let (dup_out, dup_evs) = sess_multi
        .handle_message_with_readiness(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            false,
            t0 + Duration::from_millis(50),
        )
        .unwrap();
    assert!(dup_out.is_empty());
    assert!(dup_evs.is_empty());

    // Second call (call-waiting) rings then disconnects -> Call 1 stays protected.
    let (m2_ring_out, m2_ring_evs) = sess_multi
        .handle_message_with_readiness(
            &call_uuid_msg("uuid-2", 2),
            &mfi,
            false,
            t0 + Duration::from_secs(1),
        )
        .unwrap();
    assert!(m2_ring_out.is_empty());
    assert!(m2_ring_evs.contains(&Iap2Event::BtCallActivity { active: true }));
    let (m2_end_out, m2_end_evs) = sess_multi
        .handle_message_with_readiness(
            &call_uuid_msg("uuid-2", 0),
            &mfi,
            false,
            t0 + Duration::from_secs(2),
        )
        .unwrap();
    assert!(m2_end_out.is_empty());
    assert!(m2_end_evs.contains(&Iap2Event::BtCallActivity { active: true }));
    assert!(!m2_end_evs.contains(&Iap2Event::WifiCredentialsSent));
    assert!(sess_multi.has_deferred_wifi_handoff());

    // Ending Call 1 (uuid-1 Disconnected) flushes 0x5703 + 0x4156 immediately.
    let (m1_end_out, m1_end_evs) = sess_multi
        .handle_message_with_readiness(
            &call_uuid_msg("uuid-1", 0),
            &mfi,
            false,
            t0 + Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(m1_end_out.len(), 2);
    assert_eq!(
        CsmMessage::decode(&m1_end_out[0]).unwrap().msg_id,
        MSG_WIFI_CONFIG_INFO
    );
    assert_eq!(
        CsmMessage::decode(&m1_end_out[1]).unwrap().msg_id,
        MSG_STOP_CALL_STATE
    );
    assert!(m1_end_evs.contains(&Iap2Event::BtCallActivity { active: false }));
    assert!(m1_end_evs.contains(&Iap2Event::WifiCredentialsSent));
    assert!(!sess_multi.has_deferred_wifi_handoff());
    assert_eq!(sess_multi.bt_handoff_phase(), &BtHandoffPhase::Inactive);

    // Direct BtCallTracker cap test: tracking > MAX_TRACKED_BT_CALLS evicts oldest FIFO.
    let mut tracker = BtCallTracker::default();
    for i in 0..=MAX_TRACKED_BT_CALLS {
        assert!(tracker.update(Some(&format!("call-{i}")), 4));
    }
    assert_eq!(tracker.active_uuids().len(), MAX_TRACKED_BT_CALLS);
    assert!(!tracker.active_uuids().iter().any(|u| u == "call-0"));
}
