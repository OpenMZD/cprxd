// SPDX-License-Identifier: GPL-3.0-or-later
//! DSL parser, bind error UX, early drop cleanup, and unit location forwarder tests for `--sim`.

use super::{mk_nmea, sim_cfg, temp_sim_dir};
use crate::ipc::{
    CallStatus, CarPlayManeuverType, CarPlayRouteState, ContinuityEvent, ControlServer,
};
use crate::sim::driver::SimDriver;
use crate::sim::dsl::{DEFAULT_BT_MAC, SimAction, parse_sim_line, parse_sim_script};
use crate::sim::state::SimState;
use crate::sim::{format_sim_bind_error, run_sim_loop};
use cprx_iap2::control::LocationMask;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

fn assert_valid_script_actions(acts: &[SimAction]) {
    assert_eq!(acts.len(), 23);
    assert_eq!(acts[0], SimAction::WaitClient { timeout_ms: 2500 });
    assert_eq!(
        acts[1],
        SimAction::Attach {
            device_name: "Road Test Phone".into(),
            bt_mac: "02:AA:BB:CC:DD:01".into(),
        }
    );
    assert_eq!(
        acts[2],
        SimAction::Call {
            status: CallStatus::Incoming,
            caller: Some("Alex Driver".into()),
        }
    );
    assert_eq!(
        acts[5],
        SimAction::RouteGuidance {
            state: CarPlayRouteState::Active,
            maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
            raw_code: None,
            distance_m: Some(250),
            road_name: Some("Main St".into()),
            current_road_name: Some("Oak Ave".into()),
            destination_name: Some("City Airport".into()),
            speed_limit_kph: Some(80),
            eta_seconds: Some(420),
        }
    );
    assert_eq!(
        acts[6],
        SimAction::RouteGuidance {
            state: CarPlayRouteState::Active,
            maneuver: CarPlayManeuverType::Left,
            raw_code: Some(1),
            distance_m: Some(120),
            road_name: Some("Oak Ave".into()),
            current_road_name: None,
            destination_name: None,
            speed_limit_kph: None,
            eta_seconds: None,
        }
    );
    assert_eq!(
        acts[7],
        SimAction::RouteGuidance {
            state: CarPlayRouteState::Active,
            maneuver: CarPlayManeuverType::Straight,
            raw_code: None,
            distance_m: None,
            road_name: None,
            current_road_name: None,
            destination_name: Some("Harbor Pier".into()),
            speed_limit_kph: None,
            eta_seconds: Some(95),
        }
    );
    assert_eq!(
        acts[12],
        SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
        }
    );
    assert_eq!(
        acts[13],
        SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: false,
            },
        }
    );
    assert_eq!(
        acts[14],
        SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: false,
                gphdt: true,
            },
        }
    );
    assert_eq!(
        acts[15],
        SimAction::Location {
            active: false,
            mask: LocationMask::default(),
        }
    );
    assert_eq!(acts[22], SimAction::Quit);
}

#[test]
fn dsl_parser_supports_quotes_comments_maneuvers_and_rejects_bad_lines() {
    let script = r#"
        # Comment line
        wait-client 2500
        attach "Road Test Phone" 02:AA:BB:CC:DD:01 # inline comment
        call ringing "Alex Driver"
        call held 'Jane Doe'
        alt-audio on
        route-guidance active roundabout_exit:2 250 "Main St" --current-road "Oak Ave" --dest "City Airport" --speed-limit 80 --eta 420
        route-guidance active 1 120 "Oak Ave"
        route-guidance active --dest 'Harbor Pier' --eta 95
        route-guidance inactive
        oem-exit
        radio-priority wifi
        radio-priority balanced
        location on
        location on gga rmc
        location on GPGGA GpHdT
        location off
        speech recognizing
        time 1765315200000 -360 0
        time off
        pairing on
        sleep 10
        disconnect
        quit
    "#;
    let acts = parse_sim_script(script).expect("valid script must parse");
    assert_valid_script_actions(&acts);

    for bad in [
        "bogus-cmd",
        "attach \"unterminated",
        "sleep nope",
        "pairing maybe",
        "call exploding",
        "location",
        "location maybe",
        "location off gga",
        "location on vtg",
        "location on bogus",
        "location on \"\"",
        "route-guidance",
        "route-guidance active 99",
        "route-guidance active roundabout_exit:0",
        "route-guidance active --bogus foo",
        "route-guidance active --dest",
        "route-guidance active --dest --eta 10",
        "route-guidance active --current-road \"\"",
        "route-guidance active --dest A --dest B",
        "route-guidance active --speed-limit -5",
        "route-guidance active --speed-limit 70000",
        "route-guidance active --eta nope",
        "route-guidance active --eta 10 --eta 20",
        "route-guidance active --dest \"Airport\" left",
        "route-guidance active left 10 \"Main\" extra",
        "radio-priority ultra",
        "disconnect extra",
        "time off 123",
    ] {
        assert!(
            parse_sim_line(bad).is_err(),
            "malformed DSL line must fail closed: {bad}"
        );
    }
}

#[test]
fn sim_wait_client_times_out_fail_closed() {
    let dir = temp_sim_dir("timeout");
    let cfg = sim_cfg(&dir);
    let stop = AtomicBool::new(false);
    let dump = AtomicBool::new(false);
    let actions = parse_sim_script("wait-client 50\nquit\n").unwrap();

    let res = run_sim_loop(
        &cfg,
        SimDriver::Script(VecDeque::from(actions)),
        &stop,
        &dump,
    );
    assert!(res.is_err());
    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sim_drop_cleans_carplay_incoming_on_early_wait_client_timeout() {
    let dir = temp_sim_dir("early-drop");
    let cfg = sim_cfg(&dir);
    let stop = AtomicBool::new(false);
    let dump = AtomicBool::new(false);
    // Attach before waiting for a client that never arrives -> early Err return must still
    // clean up `carplay-incoming` via SimState::drop!
    let actions = parse_sim_script("attach\nwait-client 30\nquit\n").unwrap();
    let res = run_sim_loop(
        &cfg,
        SimDriver::Script(VecDeque::from(actions)),
        &stop,
        &dump,
    );
    assert!(res.is_err());
    assert!(!dir.join("carplay-incoming").exists());
    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sim_bind_error_includes_path_io_error_and_unix_path_max_hint() {
    let short = PathBuf::from("/tmp/cprxd-sim/control.sock");
    let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "permission denied");
    let short_msg = format_sim_bind_error("control.sock", &short, &io_err);
    assert!(short_msg.contains("/tmp/cprxd-sim/control.sock"));
    assert!(short_msg.contains("permission denied"));
    assert!(!short_msg.contains("UNIX_PATH_MAX"));

    let long_path = PathBuf::from(format!("/tmp/{}/control.sock", "a".repeat(95)));
    let long_err = io::Error::new(io::ErrorKind::InvalidInput, "path must be shorter");
    let long_msg = format_sim_bind_error("control.sock", &long_path, &long_err);
    assert!(long_msg.contains("control.sock"));
    assert!(long_msg.contains("path must be shorter"));
    assert!(long_msg.contains("UNIX_PATH_MAX"));
    assert!(long_msg.contains("--run-dir /tmp/cprxd-sim"));
}

#[test]
fn sim_location_forwarder_rate_limit_mask_rejection_and_reset_unit() {
    let dir = temp_sim_dir("loc-unit");
    let cfg = sim_cfg(&dir);
    let mut state = SimState::new(&cfg);
    let mut srv = ControlServer::bind(&cfg.control_sock).unwrap();

    let gngga = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
    let gnrmc = mk_nmea("GNRMC,083527.00,A,3723.2475,N,12158.3416,W,0.0,0.0,161226,,,A");
    let gphdt = mk_nmea("GPHDT,180.5,T");
    let t0 = Instant::now();

    // 1. Inactive: both valid and invalid NMEA fail closed silently (0 batches, 0 rejected)
    state.handle_ipc_location(&[gngga.clone(), "$GPGGA,BAD*00".into()], t0);
    state.handle_gps_datagram(b"NOT_NMEA\r\n", t0);
    assert_eq!(state.stats.location_tx_batches, 0);
    assert_eq!(state.stats.location_tx_sentences, 0);
    assert_eq!(state.stats.location_rejected, 0);

    // 2. Selective `location on gga rmc`: GGA+RMC forward, HDT filtered out silently
    state.execute_action(
        &mut srv,
        SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: false,
            },
        },
    );
    state.handle_ipc_location(&[gngga.clone(), gnrmc.clone(), gphdt.clone()], t0);
    assert_eq!(state.stats.location_tx_batches, 1);
    assert_eq!(state.stats.location_tx_sentences, 2);
    assert_eq!(state.stats.location_rejected, 0);

    // 3. <= 2 Hz per-kind rate limit: repeat GGA at +200 ms dropped; GGA at +500 ms forwards
    state.handle_ipc_location(
        std::slice::from_ref(&gngga),
        t0 + Duration::from_millis(200),
    );
    assert_eq!(state.stats.location_tx_batches, 1);
    assert_eq!(state.stats.location_tx_sentences, 2);

    state.handle_ipc_location(
        std::slice::from_ref(&gngga),
        t0 + Duration::from_millis(500),
    );
    assert_eq!(state.stats.location_tx_batches, 2);
    assert_eq!(state.stats.location_tx_sentences, 3);

    // 4. Enable GPHDT without resetting GGA/RMC timers -> GPHDT delivers immediately at +550 ms
    state.execute_action(
        &mut srv,
        SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
        },
    );
    state.handle_ipc_location(
        &[gngga.clone(), gphdt.clone()],
        t0 + Duration::from_millis(550),
    );
    assert_eq!(state.stats.location_tx_batches, 3);
    assert_eq!(state.stats.location_tx_sentences, 4);

    // 5. Bad checksum + malformed gps.sock datagram increment location_rejected
    state.handle_ipc_location(&["$GPGGA,BAD*00".into()], t0 + Duration::from_millis(600));
    assert_eq!(state.stats.location_rejected, 1);
    state.handle_gps_datagram(&[0xFF, 0xFE], t0 + Duration::from_millis(610));
    assert_eq!(state.stats.location_rejected, 2);

    // 6. `location off` resets forwarder -> re-arming `location on` lets GGA forward immediately
    state.execute_action(
        &mut srv,
        SimAction::Location {
            active: false,
            mask: LocationMask::default(),
        },
    );
    state.handle_ipc_location(
        std::slice::from_ref(&gngga),
        t0 + Duration::from_millis(640),
    );
    assert_eq!(state.stats.location_tx_batches, 3);

    state.execute_action(
        &mut srv,
        SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
        },
    );
    state.handle_ipc_location(
        std::slice::from_ref(&gngga),
        t0 + Duration::from_millis(650),
    );
    assert_eq!(state.stats.location_tx_batches, 4);
    assert_eq!(state.stats.location_tx_sentences, 5);

    // 7. Attach resets any pre-existing location state cleanly (matching production on_session_live)
    state.attach(&mut srv, "Phone".into(), DEFAULT_BT_MAC.into());
    assert!(!state.location.active);
    assert_eq!(state.location.mask, LocationMask::default());
    state.handle_ipc_location(&[gngga], t0 + Duration::from_millis(700));
    assert_eq!(state.stats.location_tx_batches, 4);

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sim_state_monotonic_session_ids_across_sequential_sessions_and_reattach() {
    let dir = temp_sim_dir("sid");
    let cfg = sim_cfg(&dir);
    let mut state = SimState::new(&cfg);
    let mut srv = ControlServer::bind(&cfg.control_sock).unwrap();

    // Idle attach replay before any session emits session_id == 0 unconditionally.
    assert!(state.initial_control_events().iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: false,
            session_id: 0,
            ..
        }
    )));

    // Session 1 connect -> replay -> disconnect matches 1.
    state.attach(&mut srv, "Phone A".into(), "02:00:00:00:00:0A".into());
    assert!(matches!(
        state.session_event(),
        ContinuityEvent::SessionState {
            connected: true,
            session_id: 1,
            ..
        }
    ));
    assert!(state.initial_control_events().iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: true,
            session_id: 1,
            ..
        }
    )));
    state.disconnect(&mut srv, "test_end");
    assert!(matches!(
        state.session_event(),
        ContinuityEvent::SessionState {
            connected: false,
            session_id: 1,
            ..
        }
    ));

    // Session 2 connect -> direct reattach to Session 3 -> disconnect matches 3.
    state.attach(&mut srv, "Phone B".into(), "02:00:00:00:00:0B".into());
    assert!(matches!(
        state.session_event(),
        ContinuityEvent::SessionState {
            connected: true,
            session_id: 2,
            ..
        }
    ));
    state.attach(&mut srv, "Phone C".into(), "02:00:00:00:00:0C".into());
    assert!(matches!(
        state.session_event(),
        ContinuityEvent::SessionState {
            connected: true,
            session_id: 3,
            ..
        }
    ));
    assert_eq!(state.last_ended_session_id, 2);
    state.disconnect(&mut srv, "final_end");
    assert!(matches!(
        state.session_event(),
        ContinuityEvent::SessionState {
            connected: false,
            session_id: 3,
            ..
        }
    ));

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}
