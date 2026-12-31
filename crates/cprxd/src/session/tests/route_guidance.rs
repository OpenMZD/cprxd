// SPDX-License-Identifier: GPL-3.0-or-later
//! iAP2 route guidance maneuver/state mapping, backward-compat JSON, and wire diagnostic tests.

use super::make_test_state;
use crate::ipc::{
    CarPlayManeuverType, CarPlayRouteGuidance, CarPlayRouteState, ContinuityEvent, DistanceUnits,
};
use crate::log;
use crate::session::DaemonRtspCallbacks;
use crate::session::rtsp_callbacks::{map_iap2_maneuver, map_iap2_route_state};
use crate::session::telemetry::{RouteGuidanceLogKey, RouteGuidanceLogState};
use cprx_iap2::control::{
    Iap2Event, MSG_ROUTE_GUIDANCE_MANEUVER, MSG_ROUTE_GUIDANCE_UPDATE, RouteGuidanceUpdateData,
};
use cprx_rtsp::server::RtspCallbacks;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn assert_route_states() {
    for (raw, expected) in [
        (0u8, Some(CarPlayRouteState::NotSet)),
        (1, Some(CarPlayRouteState::Active)),
        (2, Some(CarPlayRouteState::Arrived)),
        (3, Some(CarPlayRouteState::Rerouting)),
        (4, Some(CarPlayRouteState::Rerouting)),
        (5, Some(CarPlayRouteState::Rerouting)),
        (6, Some(CarPlayRouteState::Active)),
        (7, None),
        (99, None),
    ] {
        assert_eq!(map_iap2_route_state(raw), expected);
    }
}

fn assert_all_maneuvers_0_to_53() {
    assert_route_states();

    assert_eq!(
        map_iap2_maneuver(0, None, None),
        CarPlayManeuverType::NoTurn
    );
    for c in [1u16, 20] {
        assert_eq!(map_iap2_maneuver(c, None, None), CarPlayManeuverType::Left);
    }
    for c in [2u16, 21] {
        assert_eq!(map_iap2_maneuver(c, None, None), CarPlayManeuverType::Right);
    }
    for c in [3u16, 5, 11, 15, 16, 17] {
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::Straight
        );
    }
    for c in [4u16, 18, 19, 26] {
        assert_eq!(
            map_iap2_maneuver(c, None, Some(false)),
            CarPlayManeuverType::UTurnLeft
        );
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::UTurnLeft
        );
        assert_eq!(
            map_iap2_maneuver(c, None, Some(true)),
            CarPlayManeuverType::UTurnRight
        );
    }
    for c in [6u16, 7] {
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::RoundaboutExit { exit_number: 1 }
        );
        assert_eq!(
            map_iap2_maneuver(c, Some(0), None),
            CarPlayManeuverType::RoundaboutExit { exit_number: 1 }
        );
        assert_eq!(
            map_iap2_maneuver(c, Some(3), None),
            CarPlayManeuverType::RoundaboutExit { exit_number: 3 }
        );
    }
    for (code, expected) in [
        (8u16, CarPlayManeuverType::OffRampRight),
        (9, CarPlayManeuverType::MergeRight),
        (10, CarPlayManeuverType::Arrive),
        (12, CarPlayManeuverType::Arrive),
        (27, CarPlayManeuverType::Arrive),
        (13, CarPlayManeuverType::KeepLeft),
        (14, CarPlayManeuverType::KeepRight),
        (22, CarPlayManeuverType::OffRampLeft),
        (23, CarPlayManeuverType::OffRampRight),
        (24, CarPlayManeuverType::ArriveLeft),
        (25, CarPlayManeuverType::ArriveRight),
        (47, CarPlayManeuverType::SharpLeft),
        (48, CarPlayManeuverType::SharpRight),
        (49, CarPlayManeuverType::SlightLeft),
        (50, CarPlayManeuverType::SlightRight),
        (51, CarPlayManeuverType::KeepRight),
        (52, CarPlayManeuverType::KeepLeft),
        (53, CarPlayManeuverType::KeepRight),
    ] {
        assert_eq!(map_iap2_maneuver(code, None, None), expected);
    }
    for code in 28u16..=46 {
        assert_eq!(
            map_iap2_maneuver(code, Some(99), None),
            CarPlayManeuverType::RoundaboutExit {
                exit_number: (code - 27) as u8,
            }
        );
    }
}

fn assert_route_guidance_json_compat() {
    let legacy_json = r#"{"route_state":"active","maneuver":{"kind":"left"},"distance_to_maneuver_m":200,"distance_units":"meters","road_name":"Main St"}"#;
    let decoded_legacy: CarPlayRouteGuidance = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(decoded_legacy.route_state, CarPlayRouteState::Active);
    assert_eq!(decoded_legacy.maneuver, CarPlayManeuverType::Left);
    assert_eq!(decoded_legacy.distance_display, None);
    assert_eq!(decoded_legacy.maneuver_state, None);
    assert_eq!(decoded_legacy.driving_side_left, None);
    assert_eq!(decoded_legacy.junction_type, None);
    assert_eq!(decoded_legacy.junction_exit_angle_deg, None);
    assert_eq!(decoded_legacy.maneuver_raw_code, None);
    let reencoded_legacy = serde_json::to_string(&decoded_legacy).unwrap();
    assert!(!reencoded_legacy.contains("distance_display"));
    assert!(!reencoded_legacy.contains("maneuver_raw_code"));

    let rich = CarPlayRouteGuidance {
        route_state: CarPlayRouteState::Active,
        maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
        distance_to_maneuver_m: Some(150),
        distance_units: Some(DistanceUnits::Meters),
        road_name: Some("Elm St".into()),
        current_road_name: Some("Oak Ave".into()),
        destination_name: Some("Airport".into()),
        speed_limit_kph: None,
        eta_seconds: Some(600),
        distance_display: Some("150 m".into()),
        maneuver_state: Some(3),
        driving_side_left: Some(true),
        junction_type: Some(1),
        junction_exit_angle_deg: Some(-90),
        maneuver_raw_code: Some(29),
    };
    let rich_json = serde_json::to_string(&rich).unwrap();
    let rich_dec: CarPlayRouteGuidance = serde_json::from_str(&rich_json).unwrap();
    assert_eq!(rich_dec, rich);
}

fn assert_route_guidance_log_rate_limiting() {
    let mut rlog = RouteGuidanceLogState::default();
    let t0 = Instant::now();
    let key_a = RouteGuidanceLogKey {
        raw_route_state: 1,
        mapped_route_state: Some(CarPlayRouteState::Active),
        maneuver: CarPlayManeuverType::Right,
        maneuver_raw_code: Some(2),
        junction_exit_angle_deg: None,
        road_name: Some("Elm St".to_string()),
        current_road_name: Some("Oak Ave".to_string()),
    };
    for i in 0..8 {
        assert_eq!(
            rlog.on_route_guidance(t0 + Duration::from_millis(i * 100), key_a.clone()),
            (true, true),
            "initial frame {i} must log with raw summary"
        );
    }
    assert!(!rlog.on_cached_maneuver());
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(900), key_a.clone()),
        (false, false)
    );
    let key_b = RouteGuidanceLogKey {
        raw_route_state: 1,
        mapped_route_state: Some(CarPlayRouteState::Active),
        maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
        maneuver_raw_code: Some(29),
        junction_exit_angle_deg: Some(-90),
        road_name: Some("Elm St".to_string()),
        current_road_name: Some("Oak Ave".to_string()),
    };
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(950), key_b.clone()),
        (true, false)
    );
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(3_000), key_b.clone()),
        (true, false)
    );
    // Past frame 8, any raw route_state transition (e.g. 1 -> 5, 5 -> 6, 6 -> 0, or unknown 7)
    // MUST still log WITH raw=[...] param summary.
    let key_reroute = RouteGuidanceLogKey {
        raw_route_state: 5,
        mapped_route_state: Some(CarPlayRouteState::Rerouting),
        ..key_b.clone()
    };
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(3_050), key_reroute),
        (true, true)
    );
    let key_proceed = RouteGuidanceLogKey {
        raw_route_state: 6,
        mapped_route_state: Some(CarPlayRouteState::Active),
        ..key_b.clone()
    };
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(3_100), key_proceed),
        (true, true)
    );
    let key_unknown = RouteGuidanceLogKey {
        raw_route_state: 7,
        mapped_route_state: None,
        ..key_b
    };
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(3_150), key_unknown),
        (true, true)
    );
    assert!(rlog.on_unhandled_msg(0x5555));
    assert!(!rlog.on_unhandled_msg(0x5555));
    rlog.reset();
    assert!(rlog.on_unhandled_msg(0x5555));
    assert_eq!(rlog.on_route_guidance(t0, key_a), (true, true));
}

#[test]
fn route_guidance_maps_all_maneuvers_0_to_53_route_states_and_backward_compat_json_and_logs() {
    assert_all_maneuvers_0_to_53();
    assert_route_guidance_json_compat();

    let (dir, st, stop) = make_test_state("route-guidance");
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    cb.on_wifi_iap2_event(Iap2Event::RouteGuidance(Box::new(
        RouteGuidanceUpdateData {
            route_state: 1,
            state_param_present: true,
            maneuver_state: Some(2),
            current_road: Some("Oak Ave".into()),
            destination: Some("Airport".into()),
            eta_seconds: Some(600),
            distance_m: Some(150),
            distance_display: Some("150 m".into()),
            distance_units: Some(2),
            active_maneuver_index: Some(1),
            source_name: Some("Maps".into()),
            source_supports_route_guidance: Some(true),
            maneuver_type: Some(29),
            road_name: Some("Elm St".into()),
            driving_side_left: Some(true),
            junction_type: Some(1),
            junction_exit_angle_deg: Some(-90),
            raw_msg_id: MSG_ROUTE_GUIDANCE_UPDATE,
            raw_param_summary: vec![(0x0001, 1), (0x000A, 8), (0x000D, 2)],
            ..Default::default()
        },
    )));
    cb.on_wifi_iap2_event(Iap2Event::RouteGuidanceManeuverCached {
        index: 2,
        active_index: Some(1),
        maneuver_type: Some(47),
        raw_param_summary: vec![(0x0001, 2), (0x0003, 1)],
    });
    cb.on_wifi_iap2_event(Iap2Event::UnhandledMessage {
        msg_id: 0x5998,
        param_summary: vec![(0x0000, 2)],
    });
    cb.on_wifi_iap2_event(Iap2Event::UnhandledMessage {
        msg_id: 0x5998,
        param_summary: vec![(0x0000, 2)],
    });

    let evs = st.continuity_out.drain_all();
    assert_eq!(evs.len(), 1);
    let ContinuityEvent::RouteGuidance { guidance } = &evs[0] else {
        panic!("expected ContinuityEvent::RouteGuidance");
    };
    assert_eq!(guidance.route_state, CarPlayRouteState::Active);
    assert_eq!(
        guidance.maneuver,
        CarPlayManeuverType::RoundaboutExit { exit_number: 2 }
    );
    assert_eq!(guidance.distance_display.as_deref(), Some("150 m"));
    assert_eq!(guidance.maneuver_state, Some(2));
    assert_eq!(guidance.driving_side_left, Some(true));
    assert_eq!(guidance.junction_type, Some(1));
    assert_eq!(guidance.junction_exit_angle_deg, Some(-90));
    assert_eq!(guidance.maneuver_raw_code, Some(29));

    let diag = log::snapshot_diag(0, 0);
    assert!(diag.lines.iter().any(|l| {
        l.contains("ROUTE_GUIDANCE_RX:")
            && l.contains("msg=0x5201")
            && l.contains("raw_state=1")
            && l.contains("has_state=true")
            && l.contains("src=Some(\"Maps\")")
            && l.contains("src_rg=Some(true)")
            && l.contains("raw=[0x0001:1,0x000a:8,0x000d:2]")
    }));
    assert!(diag.lines.iter().any(|l| {
        l.contains("ROUTE_GUIDANCE_RX:")
            && l.contains("msg=0x5202 cached_only=true idx=2")
            && l.contains("raw=[0x0001:2,0x0003:1]")
    }));
    assert_eq!(
        diag.lines
            .iter()
            .filter(|l| l.contains("WIFI_IAP2_UNHANDLED: msg_id=0x5998"))
            .count(),
        1
    );
    assert_eq!(MSG_ROUTE_GUIDANCE_MANEUVER, 0x5202);

    assert_route_guidance_log_rate_limiting();

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_guidance_unknown_raw_state_skips_not_set_and_logs_raw_past_frame_8() {
    let (dir, st, stop) = make_test_state("route-guidance-unknown-state");
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // Burn through the initial 8-frame window with active guidance updates.
    for i in 0..9u32 {
        cb.on_wifi_iap2_event(Iap2Event::RouteGuidance(Box::new(
            RouteGuidanceUpdateData {
                route_state: 1,
                state_param_present: i == 0,
                distance_m: Some(1_000 - i * 20),
                road_name: Some("State St".into()),
                source_name: Some("Maps".into()),
                source_supports_route_guidance: Some(true),
                maneuver_type: Some(1),
                raw_msg_id: MSG_ROUTE_GUIDANCE_UPDATE,
                raw_param_summary: vec![(0x000A, 4)],
                ..Default::default()
            },
        )));
    }
    let initial_evs = st.continuity_out.drain_all();
    assert_eq!(initial_evs.len(), 9);

    // Frame 10 (well past frame 8): unknown raw_state = 7 MUST log loudly with raw=[...] and
    // skip emitting ContinuityEvent::RouteGuidance (never collapsing into NotSet).
    cb.on_wifi_iap2_event(Iap2Event::RouteGuidance(Box::new(
        RouteGuidanceUpdateData {
            route_state: 7,
            state_param_present: true,
            distance_m: Some(800),
            road_name: Some("State St".into()),
            source_name: Some("Maps".into()),
            source_supports_route_guidance: Some(true),
            maneuver_type: Some(1),
            raw_msg_id: MSG_ROUTE_GUIDANCE_UPDATE,
            raw_param_summary: vec![(0x0000, 2), (0x0001, 1), (0x000A, 4)],
            ..Default::default()
        },
    )));
    assert!(
        st.continuity_out.drain_all().is_empty(),
        "unknown raw_state >= 7 must not emit destructive NotSet IPC event"
    );

    // Frame 11 (past frame 8): explicit cancel raw_state = 0 emits NotSet AND logs raw=[...].
    cb.on_wifi_iap2_event(Iap2Event::RouteGuidance(Box::new(
        RouteGuidanceUpdateData {
            route_state: 0,
            state_param_present: true,
            source_name: Some("Maps".into()),
            source_supports_route_guidance: Some(true),
            raw_msg_id: MSG_ROUTE_GUIDANCE_UPDATE,
            raw_param_summary: vec![(0x0000, 2), (0x0001, 1)],
            ..Default::default()
        },
    )));
    let cancel_evs = st.continuity_out.drain_all();
    assert_eq!(cancel_evs.len(), 1);
    let ContinuityEvent::RouteGuidance { guidance } = &cancel_evs[0] else {
        panic!("expected RouteGuidance on explicit raw_state=0 cancel");
    };
    assert_eq!(guidance.route_state, CarPlayRouteState::NotSet);

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("ROUTE_GUIDANCE_RX:")
                && l.contains("state=Unknown(7)")
                && l.contains("raw_state=7")
                && l.contains("has_state=true")
                && l.contains("action=skip_ipc")
                && l.contains("src=Some(\"Maps\")")
                && l.contains("src_rg=Some(true)")
                && l.contains("raw=[0x0000:2,0x0001:1,0x000a:4]")
        }),
        "expected loud Unknown(7) ROUTE_GUIDANCE_RX log with raw params past frame 8"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("ROUTE_GUIDANCE_RX:")
                && l.contains("state=NotSet")
                && l.contains("raw_state=0")
                && l.contains("has_state=true")
                && l.contains("raw=[0x0000:2,0x0001:1]")
        }),
        "expected raw_state=0 transition log with raw params past frame 8"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}
