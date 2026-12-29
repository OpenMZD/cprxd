// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for self-induced `Connected=true` auth-failure storms, echo-window settlement,
//! fresh pairing wakes, and BlueZ error classification (`EACCES`, `ENOMEM`, `Connection refused`).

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
            false,
        ));
        assert!(!pg.on_device_connected_signal_for_peer(
            now + Duration::from_millis(250),
            Some(phone_a),
            true,
            false,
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
            assert!(!pg.on_device_connected_signal_for_peer(t_echo, Some(phone_a), false, false));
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
        false,
    ));
    assert!(pg.is_exhausted());

    // Once calm settlement window (>= 5 s) passes, phone walking back into range wakes cleanly!
    let t_return = last_finish + SELF_CONNECTED_ECHO_WINDOW;
    assert!(pg.on_device_connected_signal_for_peer(t_return, Some(phone_a), false, false));
    assert!(!pg.is_exhausted());
    assert_eq!(pg.attempts(), 0);
    assert!(pg.is_event_triggered());
    assert!(!pg.is_due(t_return + Duration::from_millis(299)));
    assert!(pg.is_due(t_return + CONNECTED_SETTLE_DELAY));

    // Following ServicesResolved=true 80 ms later accelerates immediately to 0 ms.
    let t_sdp = t_return + Duration::from_millis(80);
    assert!(pg.on_device_connected_signal_for_peer(t_sdp, Some(phone_a), true, false));
    assert!(pg.is_due(t_sdp));
}

#[test]
fn different_peer_and_fresh_pairing_services_resolved_wake_immediately() {
    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    // 1) Phone A is actively being paged in flight; Phone B connects -> Phone B wakes immediately!
    let gen_a = pg.begin_attempt_for(phone_a);
    let t1 = t0 + Duration::from_millis(100);
    assert!(pg.on_device_connected_signal_for_peer(t1, Some(phone_b), false, false));
    assert!(pg.is_event_triggered());
    assert_ne!(pg.gen_id(), gen_a);

    // Phone A's own ACL echo arriving while Phone A is STILL in flight must NOT clobber Phone B!
    let gen_b_wake = pg.gen_id();
    assert!(!pg.on_device_connected_signal_for_peer(
        t1 + Duration::from_millis(50),
        Some(phone_a),
        false,
        false,
    ));
    assert_eq!(pg.gen_id(), gen_b_wake);

    // Phone B's ServicesResolved=true accelerates immediately to 0 ms.
    let t_b_sdp = t1 + Duration::from_millis(80);
    assert!(pg.on_device_connected_signal_for_peer(t_b_sdp, Some(phone_b), true, false));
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

    // 2) Fresh pairing window (`in_pairing = true`): even within 1 s of a completed failure for
    //    Phone A, re-pairing Phone A wakes immediately on ServicesResolved=true (0 ms).
    let mut pg2 = BtPagerState::new(t0);
    let g2 = pg2.begin_attempt_for(phone_a);
    let t_fail = t0 + Duration::from_millis(200);
    assert_eq!(
        pg2.record_outcome(g2, t_fail, PageAttemptOutcome::AuthFailed),
        Some(Duration::from_secs(15))
    );
    let t_pair = t_fail + Duration::from_secs(1);
    assert!(pg2.on_device_connected_signal_for_peer(t_pair, Some(phone_a), true, true));
    assert_eq!(pg2.attempts(), 0);
    assert!(pg2.is_due(t_pair));
}

#[test]
fn classify_page_error_maps_auth_permission_denied_and_enomem_to_bounded_backoff() {
    for auth_err in [
        "org.bluez.Error.AuthenticationFailed",
        "org.bluez.Error.AuthenticationRejected",
        "org.bluez.Error.Failed: Permission denied",
        "org.bluez.Error.Failed: Operation not permitted",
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
}

#[test]
fn cold_boot_direct_rfcomm_auth_failure_backs_off_while_channel_refused_falls_back_immediately() {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";

    // 1) Boot direct-RFCOMM EACCES -> AuthFailed consumes attempt 1, backs off 15 s, and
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
        false,
    ));

    // 2) Boot direct-RFCOMM ChannelRefused -> finish_attempt_without_backoff leaves budget=0
    //    and is_due(now) == true so BlueZ ConnectProfile SDP lookup runs immediately!
    let mut pg_rot = BtPagerState::new(t0);
    let g_rot = pg_rot.begin_attempt_for(phone_a);
    pg_rot.finish_attempt_without_backoff(g_rot, t1);
    assert_eq!(pg_rot.attempts(), 0);
    assert!(pg_rot.is_due(t1));

    // 3) Worker thread spawn failure -> abort_attempt releases in_flight and defers 2 s.
    let mut pg_abort = BtPagerState::new(t0);
    let g_ab = pg_abort.begin_attempt_for(phone_a);
    assert!(pg_abort.is_self_induced_connected_signal(t1, Some(phone_a), false));
    pg_abort.abort_attempt(g_ab, t1, Duration::from_secs(2));
    assert!(!pg_abort.is_due(t1 + Duration::from_millis(1_999)));
    assert!(pg_abort.is_due(t1 + Duration::from_secs(2)));
    assert!(!pg_abort.is_self_induced_connected_signal(
        t1 + SELF_CONNECTED_ECHO_WINDOW,
        Some(phone_a),
        false
    ));
}
