// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for `BtHoldPolicy`, `PagingPause`, `AdapterPairingTracker`, and `AclDisconnectTracker`.

use super::super::*;
use std::time::{Duration, Instant};

#[test]
fn adapter_pairing_tracker_handles_ssp_grace_and_stock_bluez_defaults() {
    // Stock BlueZ boot (Discoverable=false, Pairable=true) MUST NOT trigger pairing window.
    let mut tr = AdapterPairingTracker::new(false, true);
    assert!(!tr.is_active());
    assert_eq!(tr.update(None, Some(true)), None);
    assert!(!tr.is_active());

    // Host supervisor *Pair Phone*: Discoverable=true enters pairing window.
    assert_eq!(tr.update(Some(true), Some(true)), Some(true));
    assert!(tr.is_active());

    // SSP Accept: Discoverable=false while Pairable stays true during post-SSP grace.
    assert_eq!(tr.update(Some(false), None), None);
    assert!(tr.is_active());

    // Grace ends / Pairable=false exits pairing window.
    assert_eq!(tr.update(None, Some(false)), Some(false));
    assert!(!tr.is_active());

    // Cancel sets both false in one signal -> exits immediately.
    assert_eq!(tr.update(Some(true), Some(true)), Some(true));
    assert_eq!(tr.update(Some(false), Some(false)), Some(false));
    assert!(!tr.is_active());
}

#[test]
fn adapter_pairing_state_transitions_cover_idle_discoverable_and_post_ssp_grace() {
    let mut tr = AdapterPairingTracker::new(false, true);
    assert_eq!(tr.state(), AdapterPairingState::Idle { pairable: true });

    assert_eq!(tr.update(Some(true), Some(true)), Some(true));
    assert_eq!(
        tr.state(),
        AdapterPairingState::Discoverable { pairable: true }
    );
    assert!(tr.is_discoverable());

    assert_eq!(tr.update(Some(false), None), None);
    assert_eq!(tr.state(), AdapterPairingState::PostSspGrace);
    assert!(tr.is_active());
    assert!(!tr.is_discoverable());

    // Fresh Discoverable=true edge during PostSspGrace re-notifies callers.
    assert_eq!(tr.update(Some(true), None), Some(true));
    assert_eq!(
        tr.state(),
        AdapterPairingState::Discoverable { pairable: true }
    );

    assert_eq!(tr.update(Some(false), None), None);
    assert_eq!(tr.update(None, Some(false)), Some(false));
    assert_eq!(tr.state(), AdapterPairingState::Idle { pairable: false });
}

#[test]
fn hold_bounded_pairing_and_pair_new_phone_window() {
    let mut hold = DisconnectHoldState::default();
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);

    // 1) Bounded pairing mode hold (`SetPairingMode { active: true }`):
    assert!(!hold.is_paging_suppressed(t0));
    hold.arm_pairing(Some("aa:bb:cc:dd:ee:01"), t0, pair_dur);
    assert!(hold.is_pairing_hold_active(t0 + Duration::from_secs(1)));
    assert!(!hold.is_user_disconnected());
    assert!(hold.is_paging_suppressed(t0 + Duration::from_secs(1)));

    // Disconnected Phone A bouncing Connected/ServicesResolved MUST be suppressed (case-insensitive).
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + Duration::from_secs(2), true));
    assert!(hold.is_paging_suppressed(t0 + Duration::from_secs(2)));

    // Newly paired Phone B connecting MUST immediately clear hold and return true.
    assert!(hold.on_device_connected("AA:BB:CC:DD:EE:02", t0 + Duration::from_secs(3), true));
    assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(3)));

    // After bounded pairing timeout expires, Phone A is allowed again.
    hold.arm_pairing(Some("AA:BB:CC:DD:EE:01"), t0, pair_dur);
    assert!(!hold.is_paging_suppressed(t0 + pair_dur));
    assert!(hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + pair_dur, false));

    // 2) Pair New Phone sequence (`SetPairingMode(true)` followed by `DisconnectSession(Phone A)`):
    //    MUST stay bounded by pairing timeout and clear cleanly on `clear_pairing()`.
    hold.arm_pairing(None, t0, pair_dur);
    hold.arm_user_disconnect(
        Some("AA:BB:CC:DD:EE:01"),
        t0 + Duration::from_millis(10),
        true,
        true,
    );
    assert!(!hold.is_user_disconnected());
    assert_eq!(hold.suppressed_mac(), Some("AA:BB:CC:DD:EE:01"));
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + Duration::from_secs(120), true));
    hold.clear_pairing();
    assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(121)));
}

#[test]
fn hold_indefinite_user_disconnect_and_clear_pairings() {
    let mut hold = DisconnectHoldState::default();
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let after_25s = t0 + Duration::from_secs(26);
    let after_1h = t0 + Duration::from_secs(3600);

    // 1) Standalone explicit user `DisconnectSession(Phone A)`:
    //    MUST NOT expire after 25 s (or even 1 hour!), suppressing both paging and Phone A
    //    re-triggers indefinitely while still allowing a distinct Phone B or explicit `clear()`.
    hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, true, true);
    assert!(hold.is_user_disconnected());
    assert!(hold.is_paging_suppressed(after_25s));
    assert!(hold.is_paging_suppressed(after_1h));
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", after_25s, false));
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", after_1h, false));

    // Opening and canceling pairing mode after an explicit user disconnect MUST NOT drop
    // Phone A's indefinite user-disconnect hold.
    hold.arm_pairing(None, after_25s, pair_dur);
    assert_eq!(hold.suppressed_mac(), Some("AA:BB:CC:DD:EE:01"));
    hold.clear_pairing();
    assert!(hold.is_user_disconnected());
    assert!(hold.is_paging_suppressed(after_1h));
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", after_1h, false));

    // Distinct Phone B connecting MUST immediately clear suppression and allow Phone B.
    assert!(hold.on_device_connected("AA:BB:CC:DD:EE:02", after_1h, false));
    assert!(!hold.is_user_disconnected());
    assert!(!hold.is_paging_suppressed(after_1h));

    // Explicit `clear()` (`ConnectSession`) re-allows Phone A immediately.
    hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, true, true);
    hold.clear();
    assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(1)));
    assert!(hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + Duration::from_secs(1), false));

    // 2) Zero-bond / `ClearPairings` (`suppressed_mac = None`):
    //    Outside pairing mode, unsolicited reconnects remain suppressed; inside a pairing
    //    window, a newly paired phone immediately clears the hold and connects.
    hold.arm_user_disconnect(None, t0, false, false);
    assert!(hold.is_paging_suppressed(after_25s));
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:03", after_25s, false));
    assert!(hold.on_device_connected("AA:BB:CC:DD:EE:03", after_25s, true));
    assert!(!hold.is_paging_suppressed(after_25s));
}

#[test]
fn bt_hold_policy_variants_are_mutually_exclusive_across_transitions() {
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    let mut policy = BtHoldPolicy::default();
    assert_eq!(
        policy,
        BtHoldPolicy::Open {
            displaced_mac: None
        }
    );

    // UserDisconnected -> PairingWindow preserves restore_user_disconnect, then clear_pairing restores it.
    policy.arm_user_disconnect(Some(phone_a), t0, true, true);
    assert_eq!(
        policy,
        BtHoldPolicy::UserDisconnected {
            suppressed_mac: Some(phone_a.to_string()),
        }
    );

    policy.arm_pairing(None, t0 + Duration::from_secs(5), Duration::from_secs(60));
    assert_eq!(
        policy,
        BtHoldPolicy::PairingWindow {
            until: t0 + Duration::from_secs(65),
            suppressed_mac: Some(phone_a.to_string()),
            restore_user_disconnect: true,
        }
    );
    policy.clear_pairing();
    assert_eq!(
        policy,
        BtHoldPolicy::UserDisconnected {
            suppressed_mac: Some(phone_a.to_string()),
        }
    );

    // TargetedConnect replaces UserDisconnected and carries Phone A as displaced_mac.
    let t1 = t0 + Duration::from_secs(10);
    policy.arm_connect_target(phone_b, t1, BT_CONNECT_TARGET_WINDOW);
    assert_eq!(
        policy,
        BtHoldPolicy::TargetedConnect {
            target_mac: phone_b.to_string(),
            inbound_guard_until: t1 + BT_CONNECT_TARGET_WINDOW,
            displaced_mac: Some(phone_a.to_string()),
        }
    );
    assert!(!policy.is_user_disconnected());
    assert!(!policy.is_pairing_hold_active(t1));

    // Invalid connect target clears target pinning cleanly into Open while preserving displaced_mac.
    policy.arm_connect_target("not-a-mac", t1, BT_CONNECT_TARGET_WINDOW);
    assert_eq!(
        policy,
        BtHoldPolicy::Open {
            displaced_mac: Some(phone_a.to_string()),
        }
    );
}

#[test]
fn inbound_profile_connection_allows_same_phone_repairing_and_post_clear_pairings() {
    let mut hold = DisconnectHoldState::default();
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);

    // 1) User previously disconnected/forgot Phone A, then enters pairing mode (`SetPairingMode(true)`):
    //    - Outbound paging trigger (`on_device_connected`) stays suppressed for Phone A.
    //    - Inbound `Profile1.NewConnection` during pairing MUST be accepted and clear the hold.
    hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, false, true);
    hold.arm_pairing(None, t0 + Duration::from_secs(1), pair_dur);
    assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + Duration::from_secs(2), true));
    assert!(hold.on_inbound_profile_connection(
        "aa:bb:cc:dd:ee:01",
        t0 + Duration::from_secs(3),
        true
    ));
    assert!(!hold.is_user_disconnected());
    assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(3)));

    // 2) Outside pairing mode, explicit user disconnect on Phone A STILL rejects Phone A
    //    inbound reconnects indefinitely, while accepting distinct Phone B.
    hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, false, true);
    assert!(!hold.on_inbound_profile_connection(
        "AA:BB:CC:DD:EE:01",
        t0 + Duration::from_secs(3600),
        false
    ));
    assert!(hold.on_inbound_profile_connection(
        "AA:BB:CC:DD:EE:02",
        t0 + Duration::from_secs(3600),
        false
    ));

    // 3) `ClearPairings` (`clear_all_pairings`) MUST NOT arm a blank rejection trap.
    hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, false, true);
    hold.clear_all_pairings();
    assert!(!hold.is_user_disconnected());
    assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(1)));
    assert!(hold.on_inbound_profile_connection(
        "AA:BB:CC:DD:EE:01",
        t0 + Duration::from_secs(2),
        false
    ));

    // Blank `suppressed_mac == None` on `UserDisconnected` never traps inbound connections.
    hold.arm_user_disconnect(None, t0, false, false);
    assert!(hold.on_inbound_profile_connection(
        "AA:BB:CC:DD:EE:03",
        t0 + Duration::from_secs(5),
        false
    ));
}

#[test]
fn connect_target_pins_bt_paging_and_rejects_displaced_peer_inbound_and_post_pairing_exit() {
    let mut hold = DisconnectHoldState::default();
    let t0 = Instant::now();
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";

    // 1) Disconnect Phone A -> ConnectSession(Phone B):
    //    Paging MUST be pinned strictly to [mac_b] and stray Phone A signals rejected.
    hold.arm_user_disconnect(Some(mac_a), t0, true, true);
    hold.arm_connect_target(mac_b, t0 + Duration::from_secs(1), BT_CONNECT_TARGET_WINDOW);
    let t1 = t0 + Duration::from_secs(2);
    assert_eq!(hold.active_connect_target(t1), Some(mac_b));
    let filtered = hold.filter_paging_candidates(vec![mac_b.into(), mac_a.into()], t1);
    assert_eq!(filtered, vec![mac_b.to_string()]);
    assert!(!hold.on_device_connected(mac_a, t1, false));
    assert!(!hold.on_inbound_profile_connection(mac_a, t1, false));
    assert!(hold.on_device_connected(mac_b, t1, false));
    assert!(hold.on_inbound_profile_connection(mac_b, t1, false));

    let after_30s = t0 + Duration::from_secs(32);
    assert_eq!(hold.active_connect_target(after_30s), Some(mac_b));
    let after_120s = t0 + Duration::from_secs(122);
    assert_eq!(hold.active_connect_target(after_120s), None);
    assert_eq!(
        hold.filter_paging_candidates(vec![mac_b.into(), mac_a.into()], after_120s),
        vec![mac_b.to_string()]
    );

    // 2) Pairing mode displaces Phone A -> premature exit_pairing_mode() (`clear_pairing`)
    //    keeps Phone A out of background paging & unsolicited reconnects while allowing Phone B.
    let mut hold2 = DisconnectHoldState::default();
    hold2.arm_pairing(Some(mac_a), t0, Duration::from_secs(180));
    hold2.clear_pairing();
    assert!(!hold2.is_paging_suppressed(t1));
    assert_eq!(
        hold2.filter_paging_candidates(vec![mac_a.into(), mac_b.into()], t1),
        vec![mac_b.to_string()]
    );
    assert!(!hold2.on_device_connected(mac_a, t1, false));
    assert!(!hold2.on_inbound_profile_connection(mac_a, t1, false));
    assert!(hold2.on_device_connected(mac_b, t1, false));
    assert!(!hold2.on_device_connected(mac_a, t1, false));
    assert_eq!(
        hold2.filter_paging_candidates(vec![mac_b.into(), mac_a.into()], t1),
        vec![mac_b.to_string()]
    );
    hold2.clear();
    assert!(hold2.on_device_connected(mac_a, t1, false));
}

#[test]
fn walkup8_pairing_hijack_regression_phone_a_never_paged_or_released() {
    let mut hold = DisconnectHoldState::default();
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    // 1) User taps Pair New Phone while Phone A is active -> pairing mode displaces Phone A.
    hold.arm_pairing(Some(phone_a), t0, Duration::from_secs(180));
    // 2) Phone B completes SSP at +47 s -> ConnectSession(Phone B).
    let t_conn = t0 + Duration::from_secs(47);
    hold.arm_connect_target(phone_b, t_conn, BT_CONNECT_TARGET_WINDOW);
    assert_eq!(hold.active_connect_target(t_conn), Some(phone_b));
    assert_eq!(hold.suppressed_mac(), Some(phone_a));

    // 3) Phone B receives WifiCredentialsSent at +13 s -> refreshes target pin and keeps Phone A held.
    let t_creds = t_conn + Duration::from_secs(13);
    hold.clear_for_handoff(Some(phone_b), t_creds, BT_CONNECT_TARGET_WINDOW);
    assert_eq!(
        hold.active_connect_target(t_creds + Duration::from_secs(119)),
        Some(phone_b)
    );
    assert_eq!(hold.suppressed_mac(), Some(phone_a));

    // 4) User pauses on iOS "Use CarPlay?" past 30 s and 120 s: Phone A MUST NEVER be paged.
    for dt_s in [45u64, 130u64] {
        let t_probe = t_creds + Duration::from_secs(dt_s);
        assert!(hold.on_device_connected(phone_b, t_probe, false));
        assert!(!hold.on_device_connected(phone_a, t_probe, false));
        assert!(!hold.on_inbound_profile_connection(phone_a, t_probe, false));

        let candidates =
            hold.filter_paging_candidates(vec![phone_b.into(), phone_a.into()], t_probe);
        assert_eq!(candidates, vec![phone_b.to_string()]);

        let mut pg = BtPagerState::new(t_probe);
        let mut now = t_probe;
        for _ in 0..PAGER_MAX_ATTEMPTS {
            let picked = pg.pick_candidate(&candidates).expect("target candidate");
            assert_eq!(
                picked, phone_b,
                "displaced Phone A MUST NEVER be paged while Phone B is targeted"
            );
            let g = pg.begin_attempt();
            let d = pg
                .record_outcome(g, now, PageAttemptOutcome::OtherError)
                .unwrap();
            now += d;
        }
    }

    // 5) Only when Wi-Fi CarPlay goes live (`clear()`) does Phone A become eligible again.
    hold.clear();
    let t_live = t_creds + Duration::from_secs(140);
    assert!(hold.on_device_connected(phone_a, t_live, false));
    assert!(hold.on_inbound_profile_connection(phone_a, t_live, false));
}

#[test]
fn real_hardware_pairing_device_connected_then_inbound_rfcomm_preserves_displaced_phone_and_pins_target()
 {
    let mut hold = DisconnectHoldState::default();
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    // 1) Pair New Phone while Phone A is active -> arm_pairing(Phone A).
    hold.arm_pairing(Some(phone_a), t0, Duration::from_secs(180));

    // 2) Phone B emits Device1.Connected while in_pairing_window == true.
    let t1 = t0 + Duration::from_secs(10);
    assert!(hold.on_device_connected(phone_b, t1, true));
    assert_eq!(hold.suppressed_mac(), Some(phone_a));

    // 3) Stray Device1.Connected from displaced Phone A while in_pairing_window is STILL true.
    assert!(!hold.on_device_connected(phone_a, t1 + Duration::from_millis(50), true));

    // 4) Phone B opens inbound RFCOMM ch 19 while in_pairing_window is STILL true.
    let t2 = t1 + Duration::from_millis(200);
    assert!(hold.on_inbound_profile_connection(phone_b, t2, true));
    assert_eq!(hold.suppressed_mac(), Some(phone_a));
    assert!(!hold.on_device_connected(phone_a, t2, false));
    assert!(!hold.on_inbound_profile_connection(phone_a, t2, false));

    // 5) Phone B finishes iAP2 WifiCredentialsSent -> keeps Phone A held and pins Phone B.
    let t3 = t2 + Duration::from_secs(1);
    hold.clear_for_handoff(Some(phone_b), t3, BT_CONNECT_TARGET_WINDOW);
    assert_eq!(hold.suppressed_mac(), Some(phone_a));
    assert_eq!(hold.pinned_paging_target(), Some(phone_b));
    assert_eq!(hold.active_connect_target(t3), Some(phone_b));
    assert_eq!(
        hold.filter_paging_candidates(vec![phone_a.into(), phone_b.into()], t3),
        vec![phone_b.to_string()]
    );

    // 6) Same-phone re-pairing inside pairing window STILL clears Phone A cleanly.
    let mut same_hold = DisconnectHoldState::default();
    same_hold.arm_pairing(Some(phone_a), t0, Duration::from_secs(180));
    same_hold.clear_pairing();
    assert_eq!(same_hold.suppressed_mac(), Some(phone_a));
    assert!(same_hold.on_inbound_profile_connection(phone_a, t1, true));
    assert_eq!(same_hold.suppressed_mac(), None);
}

#[test]
fn post_creds_paging_pause_survives_same_mac_device_connected_and_short_generic_pause() {
    let mut pause = PagingPauseState::default();
    let t0 = Instant::now();
    let phone_b = "02:AA:BB:CC:DD:02";
    let phone_c = "02:AA:BB:CC:DD:03";

    // 1) Unpaired first-time phone: 45 s post-creds pause protects iOS "Use CarPlay?" modal.
    pause.pause_for_post_creds(Some(phone_b), t0, Duration::from_secs(45));
    assert!(pause.is_paused(t0 + Duration::from_secs(44)));
    assert!(!pause.is_paused(t0 + Duration::from_secs(46)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(10)),
        Some(phone_b)
    );

    // 2) Shorter generic pause MUST NOT shorten the 45 s pause or strip handoff_mac.
    pause.pause_generic(t0 + Duration::from_secs(5), Duration::from_secs(12));
    assert!(pause.is_paused(t0 + Duration::from_secs(40)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(40)),
        Some(phone_b)
    );

    // 3) `clear_generic()` MUST preserve an active post-creds pause and return `false`.
    assert!(!pause.clear_generic(t0 + Duration::from_secs(8)));
    assert!(pause.is_paused(t0 + Duration::from_secs(44)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(44)),
        Some(phone_b)
    );

    // 4) Same-MAC or unparseable signal MUST NOT wipe the post-creds pause or wake pager.
    assert!(
        !pause.should_wake_on_device_connected(
            Some("02:aa:bb:cc:dd:02"),
            t0 + Duration::from_secs(10)
        )
    );
    assert!(!pause.should_wake_on_device_connected(None, t0 + Duration::from_secs(12)));
    assert!(pause.is_paused(t0 + Duration::from_secs(44)));

    // 5) Distinct allowed phone wakes cleanly and clears the pause.
    assert!(pause.should_wake_on_device_connected(Some(phone_c), t0 + Duration::from_secs(15)));
    assert!(!pause.is_paused(t0 + Duration::from_secs(15)));

    // 6) Generic non-handoff pause IS cleared by `clear_generic()`, returning `true`.
    let t_gen = t0 + Duration::from_secs(50);
    pause.pause_generic(t_gen, Duration::from_secs(12));
    assert!(pause.is_paused(t_gen + Duration::from_secs(5)));
    assert!(pause.clear_generic(t_gen + Duration::from_secs(5)));
    assert!(!pause.is_paused(t_gen + Duration::from_secs(5)));

    // 7) Paired 20 s pause: preserved across same-MAC signal & clear_generic until expiry.
    let t1 = t0 + Duration::from_secs(60);
    pause.pause_for_post_creds(Some(phone_b), t1, Duration::from_secs(20));
    assert!(!pause.clear_generic(t1 + Duration::from_secs(5)));
    assert!(!pause.should_wake_on_device_connected(Some(phone_b), t1 + Duration::from_secs(8)));
    assert!(pause.is_paused(t1 + Duration::from_secs(19)));
    assert!(pause.clear_generic(t1 + Duration::from_secs(20)));
    assert!(pause.should_wake_on_device_connected(Some(phone_b), t1 + Duration::from_secs(20)));
    pause.pause_for_post_creds(Some(phone_b), t1, Duration::from_secs(20));
    pause.clear();
    assert!(!pause.is_paused(t1 + Duration::from_secs(1)));
}

#[test]
fn paging_pause_variants_separate_generic_and_peer_bound_handoff() {
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    let mut pause = PagingPause::default();
    assert_eq!(pause, PagingPause::Active);

    // Invalid/missing peer MAC falls back cleanly to Generic rather than invalid PostCredsHandoff.
    pause.pause_for_post_creds(None, t0, Duration::from_secs(10));
    assert_eq!(
        pause,
        PagingPause::Generic {
            until: t0 + Duration::from_secs(10)
        }
    );
    pause.pause_for_post_creds(Some("not-a-mac"), t0, Duration::from_secs(15));
    assert_eq!(
        pause,
        PagingPause::Generic {
            until: t0 + Duration::from_secs(15)
        }
    );

    // Valid peer enters PostCredsHandoff and extends monotonically for same peer.
    pause.pause_for_post_creds(Some("02:aa:bb:cc:dd:01"), t0, Duration::from_secs(20));
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(20),
            peer_mac: phone_a.to_string(),
        }
    );
    pause.pause_for_post_creds(
        Some(phone_a),
        t0 + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(20),
            peer_mac: phone_a.to_string(),
        }
    );

    // Different peer replaces PostCredsHandoff cleanly.
    pause.pause_for_post_creds(
        Some(phone_b),
        t0 + Duration::from_secs(6),
        Duration::from_secs(45),
    );
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(51),
            peer_mac: phone_b.to_string(),
        }
    );
}

#[test]
fn acl_disconnect_tracker_skips_redundant_disconnect_case_insensitively_until_reconnected() {
    let mut tracker = AclDisconnectTracker::default();
    assert!(tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));
    // Unconfirmed or errored disconnects must NOT latch.
    tracker.record_disconnect_result("58:E2:8F:45:90:A9", false, false);
    tracker.record_disconnect_result("58:E2:8F:45:90:A9", true, true);
    assert!(tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));

    // Confirmed clean disconnect latches the MAC (case-insensitively).
    tracker.record_disconnect_result("58:E2:8F:45:90:A9", true, false);
    assert!(!tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));
    assert!(!tracker.should_execute_disconnect("58:e2:8f:45:90:a9"));
    assert!(tracker.should_execute_disconnect("AA:BB:CC:DD:EE:01"));

    // Fresh AclConnected clears the latch so subsequent disconnect executes.
    tracker.on_acl_connected("58:e2:8f:45:90:a9");
    assert!(tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));
}

#[test]
fn arm_user_disconnect_with_preserve_false_preserves_active_pairing_window_and_restores_on_exit() {
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let phone_a = "02:AA:BB:CC:DD:01";

    let mut policy = BtHoldPolicy::default();
    policy.arm_pairing(None, t0, pair_dur);

    // ForgetDevice (preserve_pairing_bound = false) during an active pairing window MUST keep
    // the active pairing deadline alive while arming restore_user_disconnect = true.
    let t1 = t0 + Duration::from_secs(5);
    policy.arm_user_disconnect(Some(phone_a), t1, false, true);
    assert_eq!(
        policy,
        BtHoldPolicy::PairingWindow {
            until: t0 + pair_dur,
            suppressed_mac: Some(phone_a.to_string()),
            restore_user_disconnect: true,
        }
    );
    assert!(policy.is_pairing_hold_active(t1));
    assert!(policy.is_user_disconnected());

    // Inside the preserved pairing window, same-phone inbound re-pairing MUST still be accepted.
    let mut re_pair = policy.clone();
    assert!(re_pair.on_inbound_profile_connection(phone_a, t1 + Duration::from_secs(1), false));
    assert_eq!(
        re_pair,
        BtHoldPolicy::Open {
            displaced_mac: None
        }
    );

    // Natural expiry of the pairing deadline MUST preserve the underlying UserDisconnected hold.
    let mut expired = policy.clone();
    let after_expiry = t0 + pair_dur;
    assert!(!expired.is_pairing_hold_active(after_expiry));
    assert!(expired.is_user_disconnected());
    assert!(expired.is_paging_suppressed(after_expiry));
    assert!(!expired.on_device_connected(phone_a, after_expiry, false));
    assert!(!expired.on_inbound_profile_connection(phone_a, after_expiry, false));

    // Exiting pairing mode restores the underlying indefinite UserDisconnected hold.
    policy.clear_pairing();
    assert_eq!(
        policy,
        BtHoldPolicy::UserDisconnected {
            suppressed_mac: Some(phone_a.to_string()),
        }
    );
    assert!(!policy.is_pairing_hold_active(t1 + Duration::from_secs(2)));
    assert!(policy.is_user_disconnected());
    assert!(!policy.on_inbound_profile_connection(phone_a, t0 + Duration::from_secs(3600), false));
}

#[test]
fn hold_state_keeps_explicit_pairing_until_alive_across_device_and_profile_signals() {
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    let mut state = BtHoldState::default();
    state.enter_pairing_mode(Some(phone_a), t0, pair_dur);
    let t1 = t0 + Duration::from_secs(10);
    assert!(state.is_explicit_pairing_active(t1));
    assert!(state.is_direct_rfcomm_held(t1));

    // Unrelated Phone B emitting Device1.Connected moves `policy` to Open { displaced_mac: A },
    // but MUST NOT extinguish `explicit_pairing_until` before explicit exit/handoff/connect/live.
    let in_pairing = state.is_explicit_pairing_active(t1);
    assert!(state.policy.on_device_connected(phone_b, t1, in_pairing));
    assert_eq!(
        state.policy,
        BtHoldPolicy::Open {
            displaced_mac: Some(phone_a.to_string()),
        }
    );
    assert!(state.is_explicit_pairing_active(t1 + Duration::from_secs(1)));
    assert!(state.is_direct_rfcomm_held(t1 + Duration::from_secs(1)));

    // Because explicit pairing is still live, same-phone inbound re-pairing of Phone A MUST still
    // be accepted inside the 180 s window even when external Adapter1 tracking is absent.
    let t2 = t1 + Duration::from_secs(5);
    let in_pairing_2 = state.is_explicit_pairing_active(t2);
    assert!(in_pairing_2);
    assert!(
        state
            .policy
            .on_inbound_profile_connection(phone_a, t2, in_pairing_2)
    );
    assert!(state.is_explicit_pairing_active(t2));

    // Explicit transitions clear `explicit_pairing_until` atomically alongside `policy`.
    let mut s_exit = state.clone();
    assert!(!s_exit.exit_pairing_mode());
    assert!(!s_exit.is_explicit_pairing_active(t2));

    let mut s_handoff = state.clone();
    s_handoff.clear_for_handoff(Some(phone_b), t2, BT_CONNECT_TARGET_WINDOW);
    assert!(!s_handoff.is_explicit_pairing_active(t2));

    let mut s_resume = state.clone();
    s_resume.resume_connect(Some(phone_b), t2, BT_CONNECT_TARGET_WINDOW);
    assert!(!s_resume.is_explicit_pairing_active(t2));

    let mut s_clear = state.clone();
    s_clear.clear();
    assert!(!s_clear.is_explicit_pairing_active(t2));

    let mut s_all = state.clone();
    s_all.clear_all_pairings();
    assert!(!s_all.is_explicit_pairing_active(t2));

    // Natural deadline expiry also deactivates `explicit_pairing_until`.
    assert!(!state.is_explicit_pairing_active(t0 + pair_dur));
}
