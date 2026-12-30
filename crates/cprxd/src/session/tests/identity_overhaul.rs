// SPDX-License-Identifier: GPL-3.0-or-later
//! Exhaustive adversarial tests for Pillars 1, 1B, and 3:
//! - Bug #2: zero cross-phone `bt_peers` corruption when switching across failed BT handoffs
//! - Pre-corrupted `homekit.bin` automatic self-heal + live `SessionState` push on `disableBluetooth`
//! - Bug #4: `ClearPairings` + lagging BlueZ `Discoverable` + imposter `Pair-Setup` rejection & recovery
//! - Unconfirmed wireless provisional controller revocation on session drop, abandon, and supersession
//! - Pillar 3: stale `on_session_ended` / `on_disable_bluetooth` guards across rapid phone switches

use super::make_test_state_with;
use crate::ipc::{ContinuityCommand, ContinuityEvent};
use crate::session::{DaemonRtspCallbacks, PostCredsHandoffOutcome};
use cprx_hap::store::PairingStore;
use cprx_iap2::bluez::BtTransportPolicy;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::server::{DisableBluetoothAction, RtspCallbacks};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const MAC_SE: &str = "58:E2:8F:45:90:A9";
const MAC_P17: &str = "E4:53:41:B8:C2:05";
const CID_SE: &str = "00000000-0000-0000-0000-58e28f4590aa";
const CID_P17: &str = "510daff8-c835-484e-98e6-ef6f3bf89479";
const CID_IMPOSTER: &str = "deadbeef-1111-4111-8111-111111111111";

fn mk_peer(instance: &str, bt_id: Option<&str>, ip: IpAddr) -> CarPlayCtrlPeer {
    CarPlayCtrlPeer {
        instance: instance.into(),
        bt_id: bt_id.map(str::to_string),
        port: 51325,
        addrs: vec![ip],
    }
}

#[test]
fn bug2_failed_bt_switch_then_direct_wifi_other_phone_never_corrupts_bt_peers() {
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let (dir, st, stop) = make_test_state_with("bug2-no-corrupt", |dir, _cfg, store| {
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

    // 1) User tries to connect SE over BT (SE connects BT ACL, Wi-Fi stalls and never connects).
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(MAC_SE.into()),
    });
    st.on_bt_acl_connected(MAC_SE);
    assert!(st.begin_post_creds_handoff(Some(MAC_SE.into())).is_paired());
    st.on_bt_bootstrap_complete(true);

    // 2) User switches to Phone 17, which is ALREADY on Wi-Fi and connects directly without BT!
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(MAC_P17.into()),
    });
    assert!(cb.should_allow_verified_controller(CID_P17, ip_p17));
    cb.on_verified_session_peer(1, CID_P17, ip_p17);
    cb.on_pair_verify_ok(1, CID_P17, ip_p17);
    let _ = st.continuity_out.drain_all();
    cb.on_session_live(1, Some("Phone 17".into()), ReverseEventSender::new());

    // Store MUST preserve exact 1:1 mappings AND SessionState MUST report MAC_P17 (never MAC_SE)!
    assert_eq!(
        st.lookup_controller_for_mac(MAC_SE).as_deref(),
        Some(CID_SE)
    );
    assert_eq!(
        st.lookup_controller_for_mac(MAC_P17).as_deref(),
        Some(CID_P17)
    );
    let live_evs = st.continuity_out.drain_all();
    assert!(live_evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: true,
            bt_mac: Some(mac),
            ..
        } if mac == MAC_P17
    )));

    // Authoritative disableBluetooth verifies MAC_P17 -> CID_P17 on disk while leaving SE intact.
    assert_eq!(
        cb.on_disable_bluetooth(1, Some(CID_P17), ip_p17, MAC_P17),
        DisableBluetoothAction::Continue
    );
    let reloaded = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(reloaded.controller_for_mac(MAC_SE), Some(CID_SE));
    assert_eq!(reloaded.controller_for_mac(MAC_P17), Some(CID_P17));
    assert!(reloaded.is_controller_mac_verified(CID_P17));

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn precorrupted_homekit_store_self_heals_on_disable_bluetooth_and_pushes_updated_session_state() {
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let (dir, st, stop) = make_test_state_with("self-heal-live", |dir, _cfg, store| {
        let pk_se = PairingStore::generate_fresh(dir.join("kse.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_SE.into(), pk_se).unwrap();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        // Pre-corrupted legacy store: MAC_SE wrongly points to CID_P17, MAC_P17 & CID_SE unmapped.
        store.bind_unmapped_controller_mac(MAC_SE, CID_P17).unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Phone 17 connects live (initially inheriting corrupted MAC_SE from disk), then sends
    //    authoritative disableBluetooth(MAC_P17) -> heals disk AND pushes updated SessionState!
    cb.on_verified_session_peer(1, CID_P17, ip_p17);
    cb.on_pair_verify_ok(1, CID_P17, ip_p17);
    let _ = st.continuity_out.drain_all();
    cb.on_session_live(1, Some("Phone 17".into()), ReverseEventSender::new());
    let _ = st.continuity_out.drain_all();

    assert_eq!(
        cb.on_disable_bluetooth(1, Some(CID_P17), ip_p17, MAC_P17),
        DisableBluetoothAction::Continue
    );
    let healed_evs = st.continuity_out.drain_all();
    assert!(healed_evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: true,
            device_name: Some(name),
            bt_mac: Some(mac),
            ..
        } if name == "Phone 17" && mac == MAC_P17
    )));
    let disk_after_17 = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(disk_after_17.controller_for_mac(MAC_P17), Some(CID_P17));
    assert_eq!(disk_after_17.controller_for_mac(MAC_SE), None);
    assert!(disk_after_17.is_controller_mac_verified(CID_P17));

    // 2) Reverse self-heal direction: if MAC_SE was still stolen by CID_P17 and user runs
    //    ConnectSession(MAC_SE), unmapped CID_SE is STILL allowed through Pair-Verify so its
    //    disableBluetooth(MAC_SE) heals MAC_SE -> CID_SE and displaces CID_P17!
    let (dir2, st2, stop2) = make_test_state_with("self-heal-rev", |dir, _cfg, store| {
        let pk_se = PairingStore::generate_fresh(dir.join("kse.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_SE.into(), pk_se).unwrap();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store.bind_unmapped_controller_mac(MAC_SE, CID_P17).unwrap();
    });
    let cb2 = DaemonRtspCallbacks {
        state: Arc::clone(&st2),
    };
    st2.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(MAC_SE.into()),
    });
    assert!(cb2.should_allow_verified_controller(CID_SE, ip_se));
    cb2.on_verified_session_peer(1, CID_SE, ip_se);
    cb2.on_pair_verify_ok(1, CID_SE, ip_se);
    cb2.on_session_live(1, Some("Phone SE".into()), ReverseEventSender::new());
    assert_eq!(
        cb2.on_disable_bluetooth(1, Some(CID_SE), ip_se, MAC_SE),
        DisableBluetoothAction::Continue
    );
    let disk_after_se = PairingStore::load_existing(&st2.cfg.homekit_path).unwrap();
    assert_eq!(disk_after_se.controller_for_mac(MAC_SE), Some(CID_SE));
    assert_eq!(disk_after_se.mac_for_controller(CID_P17), None);
    assert!(disk_after_se.is_controller_mac_verified(CID_SE));

    stop.store(true, Ordering::SeqCst);
    stop2.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

fn assert_imposter_rejected_then_real_se_recovers(
    st: &Arc<crate::session::SharedRuntimeState>,
    cb: &DaemonRtspCallbacks,
    ip_p17: IpAddr,
    ip_se: IpAddr,
    peer_p17: &CarPlayCtrlPeer,
) {
    let ip_imposter = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 199));
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_IMPOSTER.into(), [0xEE; 32])
        .unwrap();
    assert!(cb.on_pair_setup_authorize(CID_IMPOSTER, None, None, ip_imposter));
    assert!(!cb.allow_pair_setup());
    assert!(!cb.on_pair_setup_authorize("another-cid", None, None, ip_se));

    cb.on_verified_session_peer(2, CID_IMPOSTER, ip_imposter);
    cb.on_pair_verify_ok(2, CID_IMPOSTER, ip_imposter);
    cb.on_session_live(2, Some("Imposter".into()), ReverseEventSender::new());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_SE));
    assert!(st.bt_acl_disconnect_calls.lock().unwrap().is_empty());

    assert_eq!(
        cb.on_disable_bluetooth(2, Some(CID_IMPOSTER), ip_imposter, MAC_P17),
        DisableBluetoothAction::RejectImposter
    );
    cb.on_session_ended(2, "imposter_bt_mismatch");

    let disk_after_reject = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(disk_after_reject.paired_count(), 0);
    assert!(disk_after_reject.find_controller(CID_IMPOSTER).is_none());
    assert!(st.is_peer_ip_suppressed(ip_imposter));
    assert!(st.is_pair_setup_allowed());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_SE));

    // Real SE completes Pair-Setup -> Pair-Verify -> RECORD -> disableBluetooth(MAC_SE).
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_SE.into(), [0x55; 32])
        .unwrap();
    assert!(cb.on_pair_setup_authorize(CID_SE, None, None, ip_se));
    cb.on_verified_session_peer(3, CID_SE, ip_se);
    cb.on_pair_verify_ok(3, CID_SE, ip_se);
    let _ = st.continuity_out.drain_all();
    cb.on_session_live(3, Some("Phone SE".into()), ReverseEventSender::new());
    assert_eq!(
        cb.on_disable_bluetooth(3, Some(CID_SE), ip_se, MAC_SE),
        DisableBluetoothAction::Continue
    );
    let disk_final = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(disk_final.paired_count(), 1);
    assert_eq!(disk_final.controller_for_mac(MAC_SE), Some(CID_SE));
    assert!(disk_final.is_controller_mac_verified(CID_SE));
    assert_eq!(st.active_connect_target_bt_mac(), None);

    // Cleared/Forgotten Phone 17 MUST STILL remain suppressed even after SE went live!
    assert!(st.is_peer_ip_suppressed(ip_p17));
    assert!(st.is_peer_ip_suppressed(ip_imposter));
    assert!(!st.should_invite_mdns_peer(peer_p17));
    assert!(
        !st.policy
            .on_device_connected(Some(MAC_P17), Instant::now(), false)
    );
}

#[test]
fn bug4_clear_pairings_lagging_discoverable_and_imposter_pair_setup_hijack_rejected_and_recovered()
{
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let (dir, st, stop) = make_test_state_with("bug4-imposter", |dir, cfg, store| {
        cfg.options.bt_disable_on_iap2 = true;
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Phone 17 was active before ClearPairings.
    st.mock_session_active.store(true, Ordering::Release);
    cb.on_verified_session_peer(1, CID_P17, ip_p17);
    cb.on_session_live(1, Some("Phone 17".into()), ReverseEventSender::new());
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    st.mock_session_active.store(false, Ordering::Release);
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);

    // 2) Phone 17 is now suppressed as Cleared across mDNS, RTSP IP, and background BT paging.
    let peer_p17 = mk_peer("Phone17._carplay-ctrl._tcp.local", Some(MAC_P17), ip_p17);
    assert!(st.is_peer_ip_suppressed(ip_p17));
    assert!(!st.should_invite_mdns_peer(&peer_p17));
    assert!(
        !st.policy
            .on_device_connected(Some(MAC_P17), Instant::now(), false)
    );

    // 3) User enters SetPairingMode, bonds SE, exits pairing, sends ConnectSession(SE).
    //    Lagging BlueZ Discoverable=true during inbound Profile1.NewConnection(SE) MUST NOT wipe
    //    HoldMode::TargetedConnect(SE) back to Open!
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(MAC_SE.into()),
    });
    assert!(
        st.policy
            .on_inbound_profile_connection(Some(MAC_SE), Instant::now(), true)
    );
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_SE));
    assert!(
        !st.policy
            .on_inbound_profile_connection(Some(MAC_P17), Instant::now(), true)
    );

    // 4) Bare AclConnected(SE) MUST NOT arm Pair-Setup! Only WifiCredentialsSent(SE) arms it.
    st.on_bt_acl_connected(MAC_SE);
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(
        st.on_bt_wifi_credentials_sent(MAC_SE),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(st.is_pair_setup_allowed());
    assert!(!st.should_invite_mdns_peer(&peer_p17));

    // 5-7) Imposter hijack rejected, purged, suppressed; real SE recovers cleanly!
    assert_imposter_rejected_then_real_se_recovers(&st, &cb, ip_p17, ip_se, &peer_p17);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unconfirmed_provisional_controller_is_revoked_on_session_end_abandon_and_supersession() {
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let (dir, st, stop) = make_test_state_with("provisional-revoke", |dir, _cfg, store| {
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // Case A: Provisional session terminates via on_session_ended BEFORE disableBluetooth ->
    //         CID_IMPOSTER revoked from disk and PendingFirstPair(SE) reopens cleanly!
    assert_eq!(
        st.on_bt_wifi_credentials_sent(MAC_SE),
        PostCredsHandoffOutcome::UnpairedHold
    );
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_IMPOSTER.into(), [0xAA; 32])
        .unwrap();
    assert!(cb.on_pair_setup_authorize(CID_IMPOSTER, None, None, ip_se));
    cb.on_verified_session_peer(1, CID_IMPOSTER, ip_se);
    cb.on_session_live(1, Some("Dropped".into()), ReverseEventSender::new());
    cb.on_session_ended(1, "eof");

    let disk_a = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert!(disk_a.find_controller(CID_IMPOSTER).is_none());
    assert!(disk_a.find_controller(CID_P17).is_some());
    assert!(st.is_pair_setup_allowed());

    // Case B: Abandoned /pair-setup M6 (peer never runs /pair-verify) -> DisconnectSession
    //         revokes abandoned provisional controller without touching existing CID_P17!
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_IMPOSTER.into(), [0xBB; 32])
        .unwrap();
    assert!(cb.on_pair_setup_authorize(CID_IMPOSTER, None, None, ip_se));
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    let disk_b = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert!(disk_b.find_controller(CID_IMPOSTER).is_none());
    assert!(disk_b.find_controller(CID_P17).is_some());

    // Case C: Provisional session is superseded at Pair-Verify M4 by already-paired Phone 17
    //         before disableBluetooth (even if Phone 17 drops before RECORD) -> revoked immediately!
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(MAC_P17.into()),
    });
    assert!(
        st.begin_post_creds_handoff(Some(MAC_P17.into()))
            .is_paired()
    );
    st.on_bt_bootstrap_complete(true);
    st.store
        .lock()
        .unwrap()
        .upsert_controller(CID_IMPOSTER.into(), [0xCC; 32])
        .unwrap();
    assert!(cb.on_pair_setup_authorize(CID_IMPOSTER, None, None, ip_se));
    cb.on_verified_session_peer(2, CID_IMPOSTER, ip_se);
    // Phone 17 supersedes session 2 right at Pair-Verify M4 (session 3):
    assert!(cb.should_allow_verified_controller(CID_P17, ip_p17));
    cb.on_verified_session_peer(3, CID_P17, ip_p17);
    let disk_c = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert!(disk_c.find_controller(CID_IMPOSTER).is_none());
    assert!(disk_c.find_controller(CID_P17).is_some());

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pillar3_stale_session_ended_and_disable_bt_never_clobber_newer_session_or_targeted_connect() {
    let ip_se = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let (dir, st, stop) = make_test_state_with("stale-session-race", |dir, _cfg, store| {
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

    // 1) Session 1 (Phone 17) goes live -> DisconnectSession -> ConnectSession(SE) ->
    //    late on_session_ended(1) arriving BEFORE Session 2 starts MUST preserve TargetedConnect(SE)
    //    coex and carplay-incoming!
    cb.on_verified_session_peer(1, CID_P17, ip_p17);
    cb.on_session_live(1, Some("Phone 17".into()), ReverseEventSender::new());
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(MAC_SE.into()),
    });
    st.enter_wifi_coex_off("targeted_connect_prewarm");
    st.touch_carplay_incoming();
    assert!(st.policy.is_wifi_priority());
    assert!(incoming_path.exists());

    cb.on_session_ended(1, "ipc_disconnect");
    assert!(st.policy.is_wifi_priority());
    assert!(incoming_path.exists());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_SE));

    // 2) Session 2 (SE) connects and goes live -> Session 3 (Phone 17) supersedes it ->
    //    late on_session_ended(2) and late on_disable_bluetooth(2) MUST be completely ignored!
    cb.on_verified_session_peer(2, CID_SE, ip_se);
    cb.on_session_live(2, Some("Phone SE".into()), ReverseEventSender::new());
    cb.on_verified_session_peer(3, CID_P17, ip_p17);
    cb.on_session_live(3, Some("Phone 17".into()), ReverseEventSender::new());
    st.touch_carplay_incoming();
    let _ = st.continuity_out.drain_all();

    cb.on_session_ended(2, "session_replaced");
    assert_eq!(
        cb.on_disable_bluetooth(2, Some(CID_SE), ip_se, MAC_SE),
        DisableBluetoothAction::Continue
    );
    assert_eq!(
        st.active_session_peer().map(|p| (p.session_id, p.bt_mac)),
        Some((3, Some(MAC_P17.to_string())))
    );
    assert!(st.policy.is_wifi_priority());
    assert!(incoming_path.exists());
    let evs = st.continuity_out.drain_all();
    assert!(
        !evs.iter().any(|e| matches!(
            e,
            ContinuityEvent::SessionState {
                connected: false,
                ..
            }
        )),
        "stale on_session_ended(2) must not emit SessionState(connected=false)"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clear_pairings_cleared_peer_stays_suppressed_across_other_live_but_allows_explicit_rebond() {
    let ip_p17 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 128));
    let (dir, st, stop) = make_test_state_with("cleared-rebond", |dir, _cfg, store| {
        let pk_17 = PairingStore::generate_fresh(dir.join("k17.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_P17.into(), pk_17).unwrap();
        store
            .bind_unmapped_controller_mac(MAC_P17, CID_P17)
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    cb.on_verified_session_peer(1, CID_P17, ip_p17);
    st.handle_continuity_command(ContinuityCommand::ClearPairings);

    // Background Device1.Connected from cleared Phone 17 stays blocked.
    let now = Instant::now();
    assert!(!st.policy.on_device_connected(Some(MAC_P17), now, false));
    assert!(st.is_peer_ip_suppressed(ip_p17));

    // Fresh inbound Profile1.NewConnection after user re-bonds Phone 17 under HoldMode::Open
    // releases the Cleared peer cleanly!
    assert!(st.policy.on_inbound_profile_connection(
        Some(MAC_P17),
        now + Duration::from_secs(1),
        false
    ));
    assert!(!st.is_peer_ip_suppressed(ip_p17));
    assert!(
        st.policy
            .on_device_connected(Some(MAC_P17), now + Duration::from_secs(2), false)
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}
