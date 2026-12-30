// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `MainAudio` withholding (`!audio_output_ready`), inbound `changeModes`
//! Accessory hold, bounded `modesChanged` reactive re-take loop guard, `RECORD` proactive
//! `Take(Never)`, `ready` toggle `Untake`/`Take`, and host `ChangeModes` clamping.

use super::super::callbacks::RtspCallbacks;
use super::super::command::{CommandContext, WifiIap2Channel, handle_command_at};
use super::super::control::{ActiveSessionControl, AudioReadyWireAction};
use super::super::modes::{MAIN_AUDIO_RETAKE_COOLDOWN, MAIN_AUDIO_TAKE_NEVER, WireModesState};
use super::MockRtspCallbacks;
use crate::bplist::{self, Plist};
use crate::events::ReverseEventSender;
use crate::rtsp_wire::{RtspRequest, SessionLiveness, SessionStopSignal};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn make_change_modes_req(cseq: &str, resources: Vec<Plist>) -> RtspRequest {
    RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), cseq.into())],
        body: bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("changeModes".into())),
            (
                "params",
                Plist::dict(vec![("resources", Plist::Array(resources))]),
            ),
        ]))
        .unwrap(),
    }
}

fn make_modes_changed_audio_req(cseq: &str, entity: u64) -> RtspRequest {
    RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), cseq.into())],
        body: bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("modesChanged".into())),
            (
                "params",
                Plist::dict(vec![(
                    "resources",
                    Plist::Array(vec![Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(entity)),
                        ("permanentEntity", Plist::UInt(entity)),
                    ])]),
                )]),
            ),
        ]))
        .unwrap(),
    }
}

fn install_live_session(
    ctl: &ActiveSessionControl,
) -> (
    Arc<SessionStopSignal>,
    Arc<Mutex<WireModesState>>,
    ReverseEventSender,
) {
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let link = Arc::new(Mutex::new(None));
    let modes = Arc::new(Mutex::new(WireModesState::initial()));
    let tx = ReverseEventSender::new();
    let _ = ctl.install_new_session(Arc::clone(&stop), liveness, link, Arc::clone(&modes));
    ctl.set_event_tx(tx.clone());
    (stop, modes, tx)
}

#[test]
fn inbound_change_modes_holds_main_audio_accessory_while_applying_screen_when_unready() {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    assert!(ctl.is_audio_output_ready());
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };

    // Peer requests BOTH MainScreen Take and MainAudio Take while unready.
    let req = make_change_modes_req(
        "1",
        vec![
            Plist::dict(vec![
                ("resourceID", Plist::UInt(1)),
                ("transferType", Plist::UInt(1)),
            ]),
            Plist::dict(vec![
                ("resourceID", Plist::UInt(2)),
                ("transferType", Plist::UInt(1)),
            ]),
        ],
    );
    let resp = handle_command_at(&req, &mut ctx, Instant::now());
    assert_eq!(resp.get("status").and_then(Plist::as_i64), Some(0));
    let res = resp
        .get("params")
        .and_then(|p| p.get("resources"))
        .and_then(Plist::as_array)
        .unwrap();
    let scr = res
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(1))
        .unwrap();
    let aud = res
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        .unwrap();
    assert_eq!(scr.get("entity").and_then(Plist::as_u64), Some(1));
    assert_eq!(aud.get("entity").and_then(Plist::as_u64), Some(2));
    assert_eq!(aud.get("permanentEntity").and_then(Plist::as_u64), Some(2));
    assert!(
        cap.hold_logs
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("inbound_change_modes"))
    );

    // Borrow MainAudio while unready is also held at Accessory 2/2.
    let borrow_req = make_change_modes_req(
        "2",
        vec![Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(3)),
        ])],
    );
    let _ = handle_command_at(&borrow_req, &mut ctx, Instant::now());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);

    // Flipping audio_output_ready=true allows subsequent inbound changeModes to grant Controller.
    let _ = ctl.sync_audio_output_ready(true);
    let _ = handle_command_at(&req, &mut ctx, Instant::now());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);
}

#[test]
fn inbound_modes_changed_retake_guard_caps_at_three_with_cooldown_and_resets_on_toggle_or_new_session()
 {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    let (live_action, _) = ctl.on_session_record_live(&stop, &modes, true);
    assert_eq!(live_action, Some(AudioReadyWireAction::TakeNeverSent));

    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };

    let t0 = Instant::now();
    // Attempt 1 fires immediately.
    let _ = handle_command_at(&make_modes_changed_audio_req("1", 1), &mut ctx, t0);
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    // Within 250 ms cooldown -> suppressed, still holds 2/2.
    let _ = handle_command_at(
        &make_modes_changed_audio_req("2", 1),
        &mut ctx,
        t0 + Duration::from_millis(100),
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    // Attempts 2 and 3 after cooldown spacing.
    let _ = handle_command_at(
        &make_modes_changed_audio_req("3", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN,
    );
    let _ = handle_command_at(
        &make_modes_changed_audio_req("4", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 2,
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    // 4th attempt after cooldown -> budget exhausted, exposes peer truth (1/1).
    let _ = handle_command_at(
        &make_modes_changed_audio_req("5", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 3,
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);

    let logs = cap.hold_logs.lock().unwrap().clone();
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("action=retake_take_never "))
            .count(),
        3
    );
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("action=retake_cooldown"))
            .count(),
        1
    );
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("action=retake_budget_exhausted"))
            .count(),
        1
    );

    // Ready toggle true -> Untake without forcing Controller; false -> fresh budget & clamps to 2/2.
    let to_ready = ctl.sync_audio_output_ready(true);
    assert_eq!(
        to_ready.wire_action,
        AudioReadyWireAction::UntakeAnytimeSent
    );
    assert!(to_ready.updated_modes.is_none());

    let to_unready = ctl.sync_audio_output_ready(false);
    assert_eq!(to_unready.wire_action, AudioReadyWireAction::TakeNeverSent);
    assert_eq!(
        to_unready
            .updated_modes
            .as_ref()
            .map(|m| m.main_audio_entity),
        Some(2)
    );
    let _ = handle_command_at(
        &make_modes_changed_audio_req("6", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 4,
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);

    // Installing a fresh session resets the budget while preserving audio_output_ready == false.
    let (stop2, modes2, tx2) = install_live_session(&ctl);
    assert!(!ctl.is_audio_output_ready());
    let (live2, _) = ctl.on_session_record_live(&stop2, &modes2, true);
    assert_eq!(live2, Some(AudioReadyWireAction::TakeNeverSent));
    let event_tx2 = Some(tx2);
    let mut reject_reason2 = None;
    let mut ctx2 = CommandContext {
        session_id: 2,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes2,
        session_ctl: &ctl,
        sess_stop: &stop2,
        event_tx: &event_tx2,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason2,
    };
    let _ = handle_command_at(
        &make_modes_changed_audio_req("7", 1),
        &mut ctx2,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 5,
    );
    assert_eq!(modes2.lock().unwrap().main_audio_entity, 2);
}

#[test]
fn host_change_modes_clamps_main_audio_to_accessory_never_while_unready() {
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, _tx) = install_live_session(&ctl);
    let _ = ctl.on_session_record_live(&stop, &modes, true);

    // Untake / Anytime attempt is clamped while unready.
    let clamped = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert!(clamped.has_session && clamped.sent && clamped.main_audio_clamped);

    // Exact Accessory Never/Never is preserved without reporting a clamp override.
    let exact = ctl.send_host_change_modes(None, Some(MAIN_AUDIO_TAKE_NEVER), None, None, None);
    assert!(exact.has_session && exact.sent && !exact.main_audio_clamped);

    // Screen-only transfer leaves MainAudio untouched and unclamped.
    let screen_only = ctl.send_host_change_modes(Some((1, 100, 100)), None, None, None, None);
    assert!(screen_only.has_session && screen_only.sent && !screen_only.main_audio_clamped);

    // Once audio_output_ready becomes true, host Untake passes through unclamped.
    let _ = ctl.sync_audio_output_ready(true);
    let ready_out = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert!(ready_out.has_session && ready_out.sent && !ready_out.main_audio_clamped);
}

#[test]
fn record_live_emits_untake_only_when_info_advertised_unready_before_ready_flip() {
    // Case 1: GET /info advertised AccessoryNever, then ready flipped true BEFORE RECORD.
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, _tx) = install_live_session(&ctl);
    let pre_record = ctl.sync_audio_output_ready(true);
    assert_eq!(pre_record.wire_action, AudioReadyWireAction::None);

    let (live_action, _) = ctl.on_session_record_live(&stop, &modes, true);
    assert_eq!(live_action, Some(AudioReadyWireAction::UntakeAnytimeSent));

    // Case 2: Normal always-ready session (info_advertised_audio_unready == false) emits nothing.
    let (stop2, modes2, _tx2) = install_live_session(&ctl);
    let (normal_action, _) = ctl.on_session_record_live(&stop2, &modes2, false);
    assert_eq!(normal_action, None);
}

#[test]
fn dropped_reverse_command_never_mutates_local_modes_or_arms_never_lock() {
    let ctl = ActiveSessionControl::new();
    let (stop, modes, tx) = install_live_session(&ctl);
    let _ = ctl.on_session_record_live(&stop, &modes, false);
    {
        let mut m = modes.lock().unwrap();
        m.main_audio_entity = 1;
        m.main_audio_permanent = 1;
    }

    // Close the reverse event channel so send_command returns false.
    tx.close();

    // sync_audio_output_ready(false) must NOT clamp local modes, emit updated_modes, or arm lock.
    let dropped_tr = ctl.sync_audio_output_ready(false);
    assert_eq!(
        dropped_tr.wire_action,
        AudioReadyWireAction::TakeNeverDropped
    );
    assert!(dropped_tr.updated_modes.is_none());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);

    // send_host_change_modes() on a closed channel must also preserve local modes untouched.
    let host_drop = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert!(host_drop.has_session && !host_drop.sent && host_drop.main_audio_clamped);
    assert!(host_drop.updated_modes.is_none());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);

    // Once a live ReverseEventSender is available, re-syncing false succeeds because never_lock
    // was NOT falsely armed when the prior send dropped.
    let fresh_tx = ReverseEventSender::new();
    ctl.set_event_tx(fresh_tx);
    let retry_tr = ctl.sync_audio_output_ready(false);
    assert_eq!(retry_tr.wire_action, AudioReadyWireAction::TakeNeverSent);
    assert_eq!(
        retry_tr.updated_modes.as_ref().map(|m| m.main_audio_entity),
        Some(2)
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
}

#[test]
fn inbound_modes_changed_permanent_controller_triggers_retake_while_unready() {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    let _ = ctl.on_session_record_live(&stop, &modes, true);

    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };
    let req = RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), "1".into())],
        body: bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("modesChanged".into())),
            (
                "params",
                Plist::dict(vec![(
                    "resources",
                    Plist::Array(vec![Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(2)),
                        ("permanentEntity", Plist::UInt(1)),
                    ])]),
                )]),
            ),
        ]))
        .unwrap(),
    };
    let _ = handle_command_at(&req, &mut ctx, Instant::now());
    let snap = modes.lock().unwrap().clone();
    assert_eq!(snap.main_audio_entity, 2);
    assert_eq!(snap.main_audio_permanent, 2);
    assert!(
        cap.hold_logs
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("action=retake_take_never attempt=1"))
    );
}
