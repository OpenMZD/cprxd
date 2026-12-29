// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for pure BlueZ transport state (`AdapterPairingTracker`, `PagingPause`,
//! `AclDisconnectTracker`, `AllowAllBtPolicy`, and `LegacyFileBtPeerCache`).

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
fn post_creds_paging_pause_survives_same_mac_device_connected_and_short_generic_pause() {
    let mut pause = PagingPause::default();
    let t0 = Instant::now();
    let phone_b = "02:AA:BB:CC:DD:02";
    let phone_c = "02:AA:BB:CC:DD:03";

    // 1) Unpaired first-time phone: 30 s post-creds pause protects iOS "Use CarPlay?" modal.
    pause.pause_for_post_creds(Some(phone_b), t0, Duration::from_secs(30));
    assert!(pause.is_paused(t0 + Duration::from_secs(29)));
    assert!(!pause.is_paused(t0 + Duration::from_secs(31)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(10)),
        Some(phone_b)
    );

    // 2) Shorter generic pause MUST NOT shorten the 30 s pause or strip handoff_mac.
    pause.pause_generic(t0 + Duration::from_secs(5), Duration::from_secs(12));
    assert!(pause.is_paused(t0 + Duration::from_secs(28)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(28)),
        Some(phone_b)
    );

    // 3) `clear_generic()` MUST preserve an active post-creds pause and return `false`.
    assert!(!pause.clear_generic(t0 + Duration::from_secs(8)));
    assert!(pause.is_paused(t0 + Duration::from_secs(29)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(29)),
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
    assert!(pause.is_paused(t0 + Duration::from_secs(29)));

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
        Duration::from_secs(30),
    );
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(36),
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
fn transport_defaults_allow_all_policy_and_legacy_file_cache_roundtrip() {
    let now = Instant::now();
    let policy = AllowAllBtPolicy;
    assert!(!policy.is_explicit_pairing_active(now));
    assert!(!policy.is_paging_suppressed(now));
    assert_eq!(
        policy.filter_paging_candidates(vec!["AA:BB:CC:DD:EE:01".into()], now),
        vec!["AA:BB:CC:DD:EE:01".to_string()]
    );
    assert!(policy.on_device_connected(Some("AA:BB:CC:DD:EE:01"), now, false));
    assert!(policy.on_inbound_profile_connection(Some("AA:BB:CC:DD:EE:01"), now, false));

    let dir = std::env::temp_dir().join(format!("cprx-iap2-peer-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cache = LegacyFileBtPeerCache::new(dir.join("bt-last.txt"));
    assert_eq!(cache.last_bt_mac(), None);
    cache.set_last_bt_mac("aa:bb:cc:dd:ee:01").unwrap();
    assert_eq!(cache.last_bt_mac().as_deref(), Some("AA:BB:CC:DD:EE:01"));
    cache.set_rfcomm_channel("aa:bb:cc:dd:ee:01", 19).unwrap();
    assert_eq!(cache.rfcomm_channel("AA:BB:CC:DD:EE:01"), Some(19));
    cache.remove_rfcomm_channel("AA:BB:CC:DD:EE:01").unwrap();
    assert_eq!(cache.rfcomm_channel("AA:BB:CC:DD:EE:01"), None);
    cache.clear_last_bt_mac();
    assert_eq!(cache.last_bt_mac(), None);
    let _ = std::fs::remove_dir_all(&dir);
}
