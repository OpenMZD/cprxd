// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for self-induced `Connected=true` auth-failure storms, echo-window settlement,
//! pairing-start boundary resets, D-Bus error name+message classification, and spawn aborts.

use super::super::*;
use std::time::{Duration, Instant};

#[test]
fn self_induced_connected_flaps_during_auth_failure_cannot_reset_pager_or_storm() {
    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let phone_a = "AA:BB:CC:DD:EE:01";
    let peers = vec![phone_a.to_string()];

    // Simulate 6 failing outbound pages to a mismatched-LinkKey peer where EVERY attempt triggers
    // both a mid-flight Connected=true ACL flap and a delayed post-failure Connected=true echo.
    let expected_backoffs = [15u64, 30, 30, 30, 30, 30];
    let mut now = t0;
    for (idx, &backoff_s) in expected_backoffs.iter().enumerate() {
        assert!(pg.is_due(now), "attempt {} should be due", idx + 1);
        assert_eq!(pg.pick_candidate(&peers), Some(phone_a));
        let gen_id = pg.begin_attempt_for(phone_a);

        // Mid-flight ACL Connected=true (and even ServicesResolved=true) for same peer MUST NOT
        // reset attempts or bump gen_id!
        assert!(!pg.on_device_connected_signal_for_peer(
            now + Duration::from_millis(200),
            Some(&phone_a.to_ascii_lowercase()),
            false,
        ));
        assert!(!pg.on_device_connected_signal_for_peer(
            now + Duration::from_millis(250),
            Some(phone_a),
            true,
        ));
        assert_eq!(pg.gen_id(), gen_id);

        // Worker records AuthFailed -> MUST apply cleanly (not dropped as stale gen_id!).
        let t_fail = now + Duration::from_millis(300);
        let delay = pg
            .record_outcome(gen_id, t_fail, PageAttemptOutcome::AuthFailed)
            .expect("auth failure outcome must apply");
        assert_eq!(delay, Duration::from_secs(backoff_s));
        assert_eq!(pg.attempts(), (idx + 1) as u8);

        // Delayed D-Bus Connected=true echoes inside SELF_CONNECTED_ECHO_WINDOW (5 s) MUST NOT
        // reset attempts or shorten backoff.
        for echo_ms in [50u64, 1_500, 4_900] {
            let t_echo = t_fail + Duration::from_millis(echo_ms);
            assert!(!pg.on_device_connected_signal_for_peer(t_echo, Some(phone_a), false));
            assert_eq!(pg.attempts(), (idx + 1) as u8);
            assert!(!pg.is_due(t_echo));
        }

        now = t_fail + delay;
    }

    // After PAGER_MAX_ATTEMPTS (6), pager enters calm passive listen and refuses further pages.
    assert!(pg.is_exhausted());
    assert_eq!(pg.attempts(), PAGER_MAX_ATTEMPTS);
    assert!(!pg.is_due(now + Duration::from_secs(3_600)));
    assert_eq!(pg.pick_candidate(&peers), None);
}

#[test]
fn genuine_inbound_reconnect_after_calm_settlement_wakes_exhausted_pager() {
    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let phone_a = "AA:BB:CC:DD:EE:01";

    let mut now = t0;
    for _ in 0..PAGER_MAX_ATTEMPTS {
        let g = pg.begin_attempt_for(phone_a);
        let d = pg
            .record_outcome(g, now, PageAttemptOutcome::ConnectionRefusedOrUnsupported)
            .unwrap();
        now += d;
    }
    let last_finish = now - Duration::from_secs(30);
    assert!(pg.is_exhausted());

    // Just before 5 s echo window expires -> still ignored as self-induced echo.
    assert!(!pg.on_device_connected_signal_for_peer(
        last_finish + SELF_CONNECTED_ECHO_WINDOW - Duration::from_millis(1),
        Some(phone_a),
        false,
    ));
    assert!(pg.is_exhausted());

    // Once calm settlement window (>= 5 s) passes, phone walking back into range wakes cleanly!
    let t_return = last_finish + SELF_CONNECTED_ECHO_WINDOW;
    assert!(pg.on_device_connected_signal_for_peer(t_return, Some(phone_a), false));
    assert!(!pg.is_exhausted());
    assert_eq!(pg.attempts(), 0);
    assert!(pg.is_event_triggered());
    assert!(!pg.is_due(t_return + Duration::from_millis(299)));
    assert!(pg.is_due(t_return + CONNECTED_SETTLE_DELAY));

    // Following ServicesResolved=true 80 ms later accelerates immediately to 0 ms.
    let t_sdp = t_return + Duration::from_millis(80);
    assert!(pg.on_device_connected_signal_for_peer(t_sdp, Some(phone_a), true));
    assert!(pg.is_due(t_sdp));
}

#[test]
fn different_peer_wakes_immediately_and_stale_completion_does_not_clobber() {
    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    // Phone A is actively being paged in flight; Phone B connects -> Phone B wakes immediately!
    let gen_a = pg.begin_attempt_for(phone_a);
    let t1 = t0 + Duration::from_millis(100);
    assert!(pg.on_device_connected_signal_for_peer(t1, Some(phone_b), false));
    assert!(pg.is_event_triggered());
    assert_ne!(pg.gen_id(), gen_a);

    // Phone A's own ACL echo arriving while Phone A is STILL in flight must NOT clobber Phone B!
    let gen_b_wake = pg.gen_id();
    assert!(!pg.on_device_connected_signal_for_peer(
        t1 + Duration::from_millis(50),
        Some(phone_a),
        false,
    ));
    assert_eq!(pg.gen_id(), gen_b_wake);

    // Phone B's ServicesResolved=true accelerates immediately to 0 ms.
    let t_b_sdp = t1 + Duration::from_millis(80);
    assert!(pg.on_device_connected_signal_for_peer(t_b_sdp, Some(phone_b), true));
    assert!(pg.is_due(t_b_sdp));

    // Stale Phone A completion returns None (never clobbers Phone B) AND releases in_flight.
    assert_eq!(
        pg.record_outcome(
            gen_a,
            t_b_sdp + Duration::from_millis(20),
            PageAttemptOutcome::OtherError
        ),
        None
    );
    assert!(pg.is_due(t_b_sdp + Duration::from_millis(20)));
}

#[test]
fn pairing_started_clears_inflight_and_completed_pre_pairing_pages_without_reopening_post_pairing_storm()
 {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";

    // 1) Pre-pairing page to Phone A is STILL in flight when pairing starts (`on_pairing_started`):
    //    fresh re-pair MUST wake immediately, and the stale pre-pairing AuthFailed MUST NOT
    //    clobber the wake or arm a 5 s echo window.
    let mut pg_inflight = BtPagerState::new(t0);
    let pre_gen = pg_inflight.begin_attempt_for(phone_a);
    let t_pair = t0 + Duration::from_millis(200);
    pg_inflight.on_pairing_started();
    assert_ne!(pg_inflight.gen_id(), pre_gen);
    assert!(!pg_inflight.is_self_induced_connected_signal(t_pair, Some(phone_a)));
    assert!(pg_inflight.on_device_connected_signal_for_peer(t_pair, Some(phone_a), true));
    assert_eq!(pg_inflight.attempts(), 0);
    assert!(pg_inflight.is_due(t_pair));

    // Late completion of pre-pairing worker returns None and leaves wake + echo state untouched.
    let t_stale = t_pair + Duration::from_millis(150);
    assert_eq!(
        pg_inflight.record_outcome(pre_gen, t_stale, PageAttemptOutcome::AuthFailed),
        None
    );
    assert_eq!(pg_inflight.attempts(), 0);
    assert!(pg_inflight.is_due(t_stale));
    assert!(!pg_inflight.is_self_induced_connected_signal(t_stale, Some(phone_a)));

    // 2) Pre-pairing page already failed (< 5 s ago): `on_pairing_started` clears the 5 s echo
    //    window immediately so re-pairing Phone A wakes with 0 ms delay on ServicesResolved=true.
    let mut pg_recent = BtPagerState::new(t0);
    let g_prev = pg_recent.begin_attempt_for(phone_a);
    let t_fail = t0 + Duration::from_millis(200);
    assert_eq!(
        pg_recent.record_outcome(g_prev, t_fail, PageAttemptOutcome::AuthFailed),
        Some(Duration::from_secs(15))
    );
    let t_re_pair = t_fail + Duration::from_secs(1);
    pg_recent.on_pairing_started();
    assert!(pg_recent.on_device_connected_signal_for_peer(t_re_pair, Some(phone_a), true));
    assert_eq!(pg_recent.attempts(), 0);
    assert!(pg_recent.is_due(t_re_pair));

    // 3) Post-pairing storm guard: while explicit_pairing_until (120 s) or AdapterPairingState::
    //    PostSspGrace stays active after HoldMode opens, an outbound page launched *after*
    //    `on_pairing_started()` MUST still suppress its own Connected=true echoes and step cleanly
    //    to exhaustion instead of looping every 300 ms!
    let mut tracker = AdapterPairingTracker::new(false, true);
    assert_eq!(tracker.update(Some(true), None), Some(true)); // Idle -> Discoverable (calls on_pairing_started)
    assert_eq!(tracker.update(Some(false), None), None); // Discoverable -> PostSspGrace (NO reset!)
    assert!(tracker.is_active());

    let mut now = t_re_pair;
    for expected_attempt in 1..=PAGER_MAX_ATTEMPTS {
        let g_post = pg_recent.begin_attempt_for(phone_a);
        assert!(!pg_recent.on_device_connected_signal_for_peer(
            now + Duration::from_millis(100),
            Some(phone_a),
            false,
        ));
        let t_post_fail = now + Duration::from_millis(250);
        let delay = pg_recent
            .record_outcome(g_post, t_post_fail, PageAttemptOutcome::AuthFailed)
            .expect("post-pairing auth failure must apply");
        assert_eq!(pg_recent.attempts(), expected_attempt);
        assert!(!pg_recent.on_device_connected_signal_for_peer(
            t_post_fail + Duration::from_millis(50),
            Some(phone_a),
            false,
        ));
        assert!(!pg_recent.on_device_connected_signal_for_peer(
            t_post_fail + Duration::from_secs(2),
            Some(phone_a),
            false,
        ));
        now = t_post_fail + delay;
    }
    assert!(pg_recent.is_exhausted());
}

#[test]
fn classify_page_error_and_dbus_name_message_cover_auth_ebade_enomem_and_spaced_bodies() {
    for auth_err in [
        "org.bluez.Error.AuthenticationFailed",
        "org.bluez.Error.AuthenticationRejected",
        "org.bluez.Error.Failed: Permission denied",
        "org.bluez.Error.Failed: Operation not permitted",
        "org.bluez.Error.Failed: Invalid exchange",
        "org.bluez.Error.Failed: EBADE",
        "org.bluez.Error.NotPermitted",
        "org.bluez.Error.NotAuthorized",
        "org.bluez.Error.Failed: Key rejected by service",
        "org.bluez.Error.Failed: br-connection-key-missing",
    ] {
        assert_eq!(
            classify_page_error(auth_err),
            PageAttemptOutcome::AuthFailed,
            "expected AuthFailed for {auth_err:?}"
        );
    }

    for refused_err in [
        "org.bluez.Error.Failed: Cannot allocate memory",
        "btd_service_connect(): Cannot allocate memory",
        "org.bluez.Error.Failed: ENOMEM",
        "org.bluez.Error.Failed: br-connection-profile-unavailable",
        "ext_connect(): Connection refused (111)",
        "org.bluez.Error.DoesNotExist",
        "org.bluez.Error.NotSupported",
    ] {
        assert_eq!(
            classify_page_error(refused_err),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported,
            "expected ConnectionRefusedOrUnsupported for {refused_err:?}"
        );
    }

    // Spaced message bodies alone (what dbus::Error::to_string() returns) would drop error names;
    // verify classify_dbus_page_error(name, message) classifies every split BlueZ/D-Bus error.
    assert_eq!(
        classify_page_error("Operation already in progress"),
        PageAttemptOutcome::OtherError
    );
    assert_eq!(
        classify_page_error("Does Not Exist"),
        PageAttemptOutcome::OtherError
    );
    assert_eq!(
        classify_page_error("Not Supported"),
        PageAttemptOutcome::OtherError
    );

    let split_cases = [
        (
            Some("org.bluez.Error.InProgress"),
            Some("Operation already in progress"),
            PageAttemptOutcome::InProgress,
        ),
        (
            Some("org.bluez.Error.AuthenticationFailed"),
            Some("Authentication Failed"),
            PageAttemptOutcome::AuthFailed,
        ),
        (
            Some("org.bluez.Error.NotPermitted"),
            Some("Not permitted"),
            PageAttemptOutcome::AuthFailed,
        ),
        (
            Some("org.bluez.Error.NotAuthorized"),
            Some("Not authorized"),
            PageAttemptOutcome::AuthFailed,
        ),
        (
            Some("org.bluez.Error.Failed"),
            Some("Invalid exchange"),
            PageAttemptOutcome::AuthFailed,
        ),
        (
            Some("org.bluez.Error.Failed"),
            Some("Permission denied"),
            PageAttemptOutcome::AuthFailed,
        ),
        (
            Some("org.bluez.Error.DoesNotExist"),
            Some("Does Not Exist"),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported,
        ),
        (
            Some("org.bluez.Error.NotSupported"),
            Some("Not Supported"),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported,
        ),
        (
            Some("org.bluez.Error.Failed"),
            Some("Cannot allocate memory"),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported,
        ),
        (
            Some("org.freedesktop.DBus.Error.UnknownObject"),
            Some("Method \"ConnectProfile\" on interface \"org.bluez.Device1\" doesn't exist"),
            PageAttemptOutcome::UnknownObject,
        ),
        (
            Some("org.bluez.Error.NotPermitted"),
            None,
            PageAttemptOutcome::AuthFailed,
        ),
        (
            None,
            Some("Invalid exchange"),
            PageAttemptOutcome::AuthFailed,
        ),
        (None, None, PageAttemptOutcome::OtherError),
    ];
    for (name, message, expected) in split_cases {
        assert_eq!(
            classify_dbus_page_error(name, message),
            expected,
            "expected {expected:?} for name={name:?} message={message:?}"
        );
    }
}

#[test]
fn cold_boot_direct_rfcomm_auth_failure_backs_off_while_channel_refused_and_spawn_abort_clear_cleanly()
 {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";

    // 1) Boot direct-RFCOMM EACCES/EBADE -> AuthFailed consumes attempt 1, backs off 15 s, and
    //    suppresses BlueZ's immediate Connected=true echo.
    let mut pg_auth = BtPagerState::new(t0);
    let g_auth = pg_auth.begin_attempt_for(phone_a);
    let t1 = t0 + Duration::from_millis(250);
    assert_eq!(
        pg_auth.record_outcome(g_auth, t1, PageAttemptOutcome::AuthFailed),
        Some(Duration::from_secs(15))
    );
    assert_eq!(pg_auth.attempts(), 1);
    assert!(!pg_auth.is_due(t1 + Duration::from_secs(14)));
    assert!(pg_auth.is_due(t1 + Duration::from_secs(15)));
    assert!(!pg_auth.on_device_connected_signal_for_peer(
        t1 + Duration::from_millis(100),
        Some(phone_a),
        false,
    ));

    // 2) Boot direct-RFCOMM ChannelRefused -> finish_attempt_without_backoff leaves budget=0
    //    and is_due(now) == true so BlueZ ConnectProfile SDP lookup runs immediately!
    let mut pg_rot = BtPagerState::new(t0);
    let g_rot = pg_rot.begin_attempt_for(phone_a);
    pg_rot.finish_attempt_without_backoff(g_rot, t1);
    assert_eq!(pg_rot.attempts(), 0);
    assert!(pg_rot.is_due(t1));

    // 3) Worker thread spawn failure -> abort_attempt clears last_page immediately (no Bluetooth
    //    page hit the wire, so zero bogus 5 s echo window!) while deferring the next page by 2 s.
    let mut pg_abort = BtPagerState::new(t0);
    let g_ab = pg_abort.begin_attempt_for(phone_a);
    assert!(pg_abort.is_self_induced_connected_signal(t1, Some(phone_a)));
    pg_abort.abort_attempt(g_ab, t1, Duration::from_secs(2));
    assert!(!pg_abort.is_due(t1 + Duration::from_millis(1_999)));
    assert!(pg_abort.is_due(t1 + Duration::from_secs(2)));
    assert!(!pg_abort.is_self_induced_connected_signal(t1, Some(phone_a)));
    assert!(pg_abort.on_device_connected_signal_for_peer(
        t1 + Duration::from_millis(10),
        Some(phone_a),
        false,
    ));
}
