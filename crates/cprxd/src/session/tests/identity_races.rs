// SPDX-License-Identifier: GPL-3.0-or-later
//! Targeted regression tests for concurrent Pair-Verify monotonic ordering, Pair-Setup M5
//! pre-commit authorization / LTPK rollback / M6 abort recovery, lagging teardown vs new handoff
//! isolation, and same-peer post-ACK 0x5702 during Pair-Setup -> Pair-Verify.

use super::make_test_state_with;
use crate::ipc::ContinuityCommand;
use crate::log;
use crate::session::{DaemonRtspCallbacks, PostCredsHandoffOutcome};
use cprx_hap::store::PairingStore;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::server::{DisableBluetoothAction, RtspCallbacks};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const MAC_SE: &str = "58:E2:8F:45:90:A9";
const MAC_P17: &str = "E4:53:41:B8:C2:05";
const CID_SE: &str = "00000000-0000-0000-0000-58e28f4590aa";
const CID_P17: &str = "510daff8-c835-484e-98e6-ef6f3bf89479";
const CID_UNMAPPED: &str = "aaaaaaaa-1111-4111-8111-111111111111";

#[test]
fn stale_lower_session_id_callbacks_cannot_clobber_newer_session_and_emit_stale_diagnostics() {
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let (dir, st, stop) = make_test_state_with("stale-sid-mono", |dir, _cfg, store| {
        let pk_se = PairingStore::generate_fresh(dir.join("kse.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_SE.into(), pk_se).unwrap();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store.bind_unmapped_controller_mac(MAC_SE, CID_SE).unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // Newer Session 2 verifies and goes live before lagging callbacks from Session 1 run.
    cb.on_verified_session_peer(2, CID_P17, ip_p17);
    cb.on_pair_verify_ok(2, CID_P17, ip_p17);
    cb.on_session_live(2, Some("Phone 17".into()), ReverseEventSender::new());
    st.touch_carplay_incoming();
    let live2 = st.continuity_out.drain_all();
    assert!(live2.iter().any(|e| matches!(
        e,
        crate::ipc::ContinuityEvent::SessionState {
            connected: true,
            session_id: 2,
            ..
        }
    )));
    let replay2 = st.initial_control_events_inner(Some(2));
    assert!(replay2.iter().any(|e| matches!(
        e,
        crate::ipc::ContinuityEvent::SessionState {
            connected: true,
            session_id: 2,
            ..
        }
    )));

    // Lagging Session 1 callbacks (session_id=1 < latest_session_id=2) MUST all be no-ops
    // across ActiveSessionTracker AND ConnectionPolicy, emitting explicit *_STALE markers.
    cb.on_verified_session_peer(1, CID_SE, ip_se);
    cb.on_pair_verify_ok(1, CID_SE, ip_se);
    cb.on_session_live(1, Some("Stale SE".into()), ReverseEventSender::new());
    assert_eq!(
        cb.on_disable_bluetooth(1, Some(CID_SE), ip_se, MAC_SE),
        DisableBluetoothAction::Continue
    );
    cb.on_session_ended(1, "session_replaced");

    assert_eq!(
        st.active_session_peer()
            .map(|p| (p.session_id, p.controller_id, p.bt_mac)),
        Some((2, CID_P17.to_string(), Some(MAC_P17.to_string())))
    );
    assert!(st.policy.is_wifi_priority());
    assert!(st.cfg.run_dir.join("carplay-incoming").exists());
    assert!(st.continuity_out.drain_all().is_empty());

    // Matching teardown for Session 2 emits SessionState(connected=false, session_id=2).
    cb.on_session_ended(2, "teardown");
    let ended2 = st.continuity_out.drain_all();
    assert!(ended2.iter().any(|e| matches!(
        e,
        crate::ipc::ContinuityEvent::SessionState {
            connected: false,
            session_id: 2,
            ..
        }
    )));

    let snap = log::snapshot_diag(0, 0);
    for tag in [
        "PAIR_VERIFY_OK_STALE",
        "SESSION_LIVE_STALE",
        "DISABLE_BLUETOOTH_STALE",
        "SESSION_DISCONNECTED_STALE",
    ] {
        assert!(
            snap.lines.iter().any(|l| l.contains(tag)),
            "expected {tag} in flight recorder"
        );
    }

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

fn gen_pk(dir: &std::path::Path, name: &str) -> [u8; 32] {
    PairingStore::generate_fresh(dir.join(name))
        .unwrap()
        .public_key_bytes()
}

#[test]
fn pair_setup_authorize_blocks_existing_mapped_controller_restores_unmapped_ltpk_and_reopens_on_abort()
 {
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let ip_imp = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 199));
    let mut orig_pk_p17 = [0u8; 32];
    let mut orig_pk_unmapped = [0u8; 32];
    let (dir, st, stop) = make_test_state_with("ps-auth-rollback", |dir, _cfg, store| {
        orig_pk_p17 = gen_pk(dir, "k17.bin");
        orig_pk_unmapped = gen_pk(dir, "kunmap.bin");
        store
            .upsert_controller(CID_P17.into(), orig_pk_p17)
            .unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
        store
            .upsert_controller(CID_UNMAPPED.into(), orig_pk_unmapped)
            .unwrap();
    });
    let imp_pk = gen_pk(&dir, "kimp.bin");
    let se_pk = gen_pk(&dir, "kse.bin");
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Arm PendingFirstPair for SE.
    assert_eq!(
        st.on_bt_wifi_credentials_sent(MAC_SE),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(st.is_pair_setup_allowed());

    // 2) Imposter claiming existing mapped Phone 17's controller_id (MAC_P17 != MAC_SE) MUST be
    //    rejected BEFORE store mutation and MUST NOT burn PendingFirstPair(MAC_SE)!
    assert!(!cb.on_pair_setup_authorize(CID_P17, Some(MAC_P17), Some(orig_pk_p17), ip_imp));
    assert!(st.is_pair_setup_allowed());
    assert_eq!(
        st.store
            .lock()
            .unwrap()
            .find_controller(CID_P17)
            .map(|k| k.to_bytes()),
        Some(orig_pk_p17)
    );

    // 3) Imposter claiming an UNMAPPED existing controller_id overwrites LTPK during M6, then gets
    //    caught at disableBluetooth(MAC_P17) -> MUST restore orig_pk_unmapped instead of deleting!
    assert!(cb.on_pair_setup_authorize(CID_UNMAPPED, None, Some(orig_pk_unmapped), ip_imp));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_UNMAPPED.into(), imp_pk)
        .unwrap();
    cb.on_verified_session_peer(1, CID_UNMAPPED, ip_imp);
    assert_eq!(
        cb.on_disable_bluetooth(1, Some(CID_UNMAPPED), ip_imp, MAC_P17),
        DisableBluetoothAction::RejectImposter
    );
    let after_restore = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(
        after_restore
            .find_controller(CID_UNMAPPED)
            .map(|k| k.to_bytes()),
        Some(orig_pk_unmapped)
    );
    assert!(st.is_pair_setup_allowed());

    // 4) Winning concurrent /pair-setup consumes PendingFirstPair; a losing concurrent /pair-setup
    //    claiming existing CID_UNMAPPED is denied before commit, leaving orig_pk_unmapped intact.
    assert!(cb.on_pair_setup_authorize(CID_SE, None, None, ip_se));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_SE.into(), se_pk)
        .unwrap();
    assert!(!st.is_pair_setup_allowed());
    assert!(!cb.on_pair_setup_authorize(CID_UNMAPPED, None, Some(orig_pk_unmapped), ip_imp));
    assert_eq!(
        st.store
            .lock()
            .unwrap()
            .find_controller(CID_UNMAPPED)
            .map(|k| k.to_bytes()),
        Some(orig_pk_unmapped)
    );

    // 5) M6 socket write failure (`on_pair_setup_aborted`) rolls back newly added CID_SE and
    //    immediately reopens PendingFirstPair(MAC_SE) so real SE can retry without 120 s lockout!
    cb.on_pair_setup_aborted(CID_SE, None);
    let after_abort = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert!(after_abort.find_controller(CID_SE).is_none());
    assert!(st.is_pair_setup_allowed());

    // 6) M6 commit/write failure for an existing unmapped CID restores orig_pk_unmapped and reopens.
    assert!(cb.on_pair_setup_authorize(CID_UNMAPPED, None, Some(orig_pk_unmapped), ip_se));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_UNMAPPED.into(), imp_pk)
        .unwrap();
    cb.on_pair_setup_aborted(CID_UNMAPPED, Some(orig_pk_unmapped));
    let after_rekey_abort = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(
        after_rekey_abort
            .find_controller(CID_UNMAPPED)
            .map(|k| k.to_bytes()),
        Some(orig_pk_unmapped)
    );
    assert!(st.is_pair_setup_allowed());

    // 7) ClearPairings while an existing CID is provisionally rekeyed MUST NOT resurrect it!
    assert!(cb.on_pair_setup_authorize(CID_UNMAPPED, None, Some(orig_pk_unmapped), ip_se));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_UNMAPPED.into(), imp_pk)
        .unwrap();
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    let after_clear = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(after_clear.paired_count(), 0);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lagging_session_ended_preserves_new_post_creds_handoff_and_provisional_drop_keeps_incoming() {
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let ip_imp = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 199));
    let (dir, st, stop) = make_test_state_with("lagging-end-handoff", |dir, _cfg, store| {
        let pk_se = PairingStore::generate_fresh(dir.join("kse.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_SE.into(), pk_se).unwrap();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store.bind_unmapped_controller_mac(MAC_SE, CID_SE).unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let incoming_path = st.cfg.run_dir.join("carplay-incoming");

    // 1) Session 1 (Phone 17) active -> SetPairingMode(true) -> paired Phone SE finishes BT
    //    0x5703 (`on_bt_wifi_credentials_sent`) arming pending_bootstrap_gen + carplay-incoming
    //    BEFORE Session 1's lagging on_session_ended(1) runs!
    cb.on_verified_session_peer(1, CID_P17, ip_p17);
    cb.on_session_live(1, Some("Phone 17".into()), ReverseEventSender::new());
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
    assert!(st.on_bt_wifi_credentials_sent(MAC_SE).is_paired());
    assert!(st.is_bt_bootstrap_in_flight());
    assert!(incoming_path.exists());

    // Lagging on_session_ended(1) MUST NOT wipe Phone SE's pending_bootstrap_gen or carplay-incoming!
    cb.on_session_ended(1, "ipc_disconnect");
    assert!(st.is_bt_bootstrap_in_flight());
    assert!(incoming_path.exists());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_SE));

    // BtBootstrapComplete still transitions wifi_priority=true cleanly!
    st.on_bt_bootstrap_complete(true);
    assert!(st.policy.is_wifi_priority());

    // 2) Unconfirmed provisional session ending restores balanced BT coex while preserving
    //    carplay-incoming for the still-active PendingFirstPair target phone!
    let mac_new = "02:AA:BB:CC:DD:77";
    let cid_new = "77777777-7777-4777-8777-777777777777";
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_new.into()),
    });
    assert_eq!(
        st.on_bt_wifi_credentials_sent(mac_new),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(incoming_path.exists());
    assert!(cb.on_pair_setup_authorize(cid_new, None, None, ip_imp));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(cid_new.into(), [0x77; 32])
        .unwrap();
    cb.on_verified_session_peer(2, cid_new, ip_imp);
    cb.on_session_live(2, Some("Provisional".into()), ReverseEventSender::new());
    assert!(st.policy.is_wifi_priority());

    cb.on_session_ended(2, "eof");
    assert!(!st.policy.is_wifi_priority());
    assert!(incoming_path.exists());
    assert!(st.is_pair_setup_allowed());
    assert!(st.store.lock().unwrap().find_controller(cid_new).is_none());

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn same_phone_post_ack_wifi_creds_between_pair_setup_m6_and_pair_verify_does_not_revoke_self() {
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let (dir, st, stop) = make_test_state_with("same-phone-recreds", |_, _cfg, _| {});
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Unpaired SE gets 0x5703 #1 -> completes /pair-setup M6 (provisional_cid = Some(CID_SE),
    //    provisional_session_id = None, Pair-Verify not yet started!).
    assert_eq!(
        st.on_bt_wifi_credentials_sent(MAC_SE),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(cb.on_pair_setup_authorize(CID_SE, None, None, ip_se));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_SE.into(), [0x55; 32])
        .unwrap();

    // 2) Before Pair-Verify M1 arrives, a 2nd post-ACK 0x5702 -> 0x5703 fires for the SAME MAC_SE.
    //    MUST preserve CID_SE in PairingStore instead of revoking its own newly paired key!
    assert_eq!(
        st.on_bt_wifi_credentials_sent(MAC_SE),
        PostCredsHandoffOutcome::UnpairedHold
    );
    let disk_mid = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert!(
        disk_mid.find_controller(CID_SE).is_some(),
        "same-MAC post-ACK 0x5703 between M6 and Pair-Verify must not revoke own provisional_cid"
    );

    // 3) SE proceeds through Pair-Verify + RECORD + disableBluetooth(MAC_SE) cleanly!
    assert!(cb.should_allow_verified_controller(CID_SE, ip_se));
    cb.on_verified_session_peer(1, CID_SE, ip_se);
    cb.on_pair_verify_ok(1, CID_SE, ip_se);
    cb.on_session_live(1, Some("Phone SE".into()), ReverseEventSender::new());
    assert_eq!(
        cb.on_disable_bluetooth(1, Some(CID_SE), ip_se, MAC_SE),
        DisableBluetoothAction::Continue
    );
    let disk_final = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(disk_final.controller_for_mac(MAC_SE), Some(CID_SE));
    assert!(disk_final.is_controller_mac_verified(CID_SE));

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn initial_control_events_never_emits_zero_prerecord_or_mismatched_session_id() {
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let (dir, st, stop) = make_test_state_with("init-replay-guard", |dir, _cfg, store| {
        let pk_se = gen_pk(dir, "kse.bin");
        let pk_17 = gen_pk(dir, "k17.bin");
        store.upsert_controller(CID_SE.into(), pk_se).unwrap();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store.bind_unmapped_controller_mac(MAC_SE, CID_SE).unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) No active_peer yet: idle, session_id=0, and even live_session_id=Some(1) MUST NEVER
    //    emit SessionState { connected: true, session_id: 0 }.
    for candidate in [None, Some(0), Some(1)] {
        let evs = st.initial_control_events_inner(candidate);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            evs[0],
            crate::ipc::ContinuityEvent::RadioPriority { .. }
        ));
    }

    // 2) Pre-RECORD window (Pair-Verify completed, active_peer.live == false): MUST omit live replay.
    cb.on_verified_session_peer(1, CID_SE, ip_se);
    cb.on_pair_verify_ok(1, CID_SE, ip_se);
    let pre_record = st.initial_control_events_inner(Some(1));
    assert_eq!(pre_record.len(), 1);
    assert!(matches!(
        pre_record[0],
        crate::ipc::ContinuityEvent::RadioPriority { .. }
    ));

    // 3) Live Session 1 replays exact session_id=1 + device_name + peer_ip + bt_mac;
    //    mismatched live_session_id=Some(2) (replacement window before on_verified_session_peer(2))
    //    MUST NOT leak stale Session 1 identity!
    cb.on_session_live(1, Some("Phone SE".into()), ReverseEventSender::new());
    let live1 = st.initial_control_events_inner(Some(1));
    assert!(live1.iter().any(|e| matches!(
        e,
        crate::ipc::ContinuityEvent::SessionState {
            connected: true,
            device_name: Some(name),
            peer_ip: Some(ip),
            bt_mac: Some(mac),
            session_id: 1,
            ..
        } if name == "Phone SE" && ip == "198.51.100.103" && mac == MAC_SE
    )));
    let mismatch = st.initial_control_events_inner(Some(2));
    assert_eq!(mismatch.len(), 1);
    assert!(matches!(
        mismatch[0],
        crate::ipc::ContinuityEvent::RadioPriority { .. }
    ));

    // 4) Session 2 replaces Session 1: pre-RECORD hides replay, RECORD publishes exact Session 2.
    cb.on_verified_session_peer(2, CID_P17, ip_p17);
    cb.on_pair_verify_ok(2, CID_P17, ip_p17);
    assert_eq!(st.initial_control_events_inner(Some(2)).len(), 1);
    cb.on_session_live(2, Some("Phone 17".into()), ReverseEventSender::new());
    let live2 = st.initial_control_events_inner(Some(2));
    assert!(live2.iter().any(|e| matches!(
        e,
        crate::ipc::ContinuityEvent::SessionState {
            connected: true,
            device_name: Some(name),
            peer_ip: Some(ip),
            bt_mac: Some(mac),
            session_id: 2,
            ..
        } if name == "Phone 17" && ip == "198.51.100.128" && mac == MAC_P17
    )));

    // 5) Real initial_control_events() with idle session_ctl omits live replay.
    assert_eq!(st.initial_control_events().len(), 1);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}
