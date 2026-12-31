// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for iAP2 CSM encoding, BT bootstrap, location control, and route guidance (`0x5200..0x5203`).

use super::super::*;
use cprx_mfi::MockMfiProvider;

fn wifi_session_cfg(enable_call_state: bool) -> Iap2SessionConfig {
    Iap2SessionConfig {
        mode: Iap2TransportMode::WifiInSession,
        name: "CarPlay".into(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial: "CP00112233".into(),
        firmware_version: "0.1.0".into(),
        hardware_version: "1.0".into(),
        bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        wifi_ssid: "CarPlay-AP".into(),
        wifi_passphrase: "test-passphrase-123".into(),
        wifi_channel: 11,
        enable_location: true,
        enable_route_guidance: true,
        enable_call_state,
    }
}

#[test]
fn vector_3_location_information_exact_bytes() {
    let frame =
        Iap2ControlSession::encode_location_information(&["$GPHDT,180.5,T*39\r\n".to_string()]);
    assert_eq!(frame.len(), 30);
    assert_eq!(
        &frame[0..10],
        &[0x40, 0x40, 0x00, 0x1E, 0xFF, 0xFB, 0x00, 0x18, 0x00, 0x00]
    );
    assert_eq!(&frame[10..29], b"$GPHDT,180.5,T*39\r\n");
    assert_eq!(frame[29], 0x00);
}

#[test]
fn full_bt_bootstrap_auth_identify_and_wifi_handoff() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let cfg = Iap2SessionConfig {
        mode: Iap2TransportMode::BluetoothBootstrap,
        name: "CarPlay".into(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial: "CP00112233".into(),
        firmware_version: "0.1.0".into(),
        hardware_version: "1.0".into(),
        bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        wifi_ssid: "CarPlay-AP".into(),
        wifi_passphrase: "test-passphrase-123".into(),
        wifi_channel: 6,
        enable_location: true,
        enable_route_guidance: true,
        enable_call_state: true,
    };
    let mut sess = Iap2ControlSession::new(cfg);

    // 1. Cert request
    let (out, _) = sess
        .handle_message(&CsmMessage::new(MSG_REQUEST_AUTH_CERT).encode(), &mfi)
        .unwrap();
    let cert_msg = CsmMessage::decode(&out[0]).unwrap();
    assert_eq!(cert_msg.msg_id, MSG_AUTH_CERT);
    assert_eq!(cert_msg.find(0x0000).unwrap().len(), 128);

    // 2. Challenge sign
    let mut ch_req = CsmMessage::new(MSG_REQUEST_AUTH_CHALLENGE);
    ch_req.push_raw(0x0000, &[0x55; 20]);
    let (out, _) = sess.handle_message(&ch_req.encode(), &mfi).unwrap();
    let resp = CsmMessage::decode(&out[0]).unwrap();
    assert_eq!(resp.msg_id, MSG_AUTH_RESPONSE);
    assert_eq!(resp.find(0x0000).unwrap(), &[0xAA; 128]);

    // 3. StartIdentification -> IdentificationInformation with 0x0018 WirelessCarPlay + 0x0014 VehicleInfo
    let (out, _) = sess
        .handle_message(&CsmMessage::new(MSG_START_IDENTIFICATION).encode(), &mfi)
        .unwrap();
    let id_msg = CsmMessage::decode(&out[0]).unwrap();
    assert_eq!(id_msg.msg_id, MSG_IDENTIFICATION_INFO);
    assert!(id_msg.find(0x0011).is_some());
    assert!(id_msg.find(0x0014).is_some());
    assert!(id_msg.find(0x0018).is_some());
    assert!(id_msg.find(0x001B).is_none());
    assert!(
        id_msg.find(0x0016).is_none(),
        "BT bootstrap must not declare Wi-Fi Location"
    );

    // 4. RequestAccessoryWiFiConfigurationInformation -> 0x5703
    let (out, evs) = sess
        .handle_message(&CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(), &mfi)
        .unwrap();
    assert_eq!(evs, vec![Iap2Event::WifiCredentialsSent]);
    let wifi = CsmMessage::decode(&out[0]).unwrap();
    assert_eq!(wifi.msg_id, MSG_WIFI_CONFIG_INFO);
    assert_eq!(
        wifi.find(0x0000).unwrap(),
        &[0x02, 0x11, 0x22, 0x33, 0x44, 0x56]
    );
    assert_eq!(wifi.find_str(0x0001).as_deref(), Some("CarPlay-AP"));
    assert_eq!(wifi.find_u8(0x0003), Some(0x02));
    assert_eq!(wifi.find_u8(0x0004), Some(6));

    // 5. Duplicate 0x5702 while 0x5703 is still unacknowledged in flight is suppressed with causal
    //    telemetry; the instant the link layer ACKs 0x5703 (`wifi_creds_in_flight=false`), a
    //    subsequent 0x5702 is answered immediately with zero arbitrary wall-clock debounce.
    let t_now = std::time::Instant::now();
    let (out2, evs2) = sess
        .handle_message_with_link_state(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            true,
            true,
            1,
            t_now,
        )
        .unwrap();
    assert!(out2.is_empty());
    assert!(
        matches!(
            evs2.as_slice(),
            [Iap2Event::WifiConfigRequestSuppressedInFlight {
                unacked_count: 1,
                ..
            }]
        ),
        "expected WifiConfigRequestSuppressedInFlight telemetry, got {evs2:?}"
    );

    let (out3, evs3) = sess
        .handle_message_with_link_state(
            &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
            &mfi,
            true,
            false,
            0,
            t_now + std::time::Duration::from_millis(1),
        )
        .unwrap();
    assert_eq!(out3.len(), 1);
    assert_eq!(
        CsmMessage::decode(&out3[0]).unwrap().msg_id,
        MSG_WIFI_CONFIG_INFO
    );
    assert_eq!(evs3, vec![Iap2Event::WifiCredentialsSent]);
}

#[test]
fn start_location_information_handles_min_interval_filter_params_and_component_id_fallback() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(true));

    // 1) ComponentID (0x0000) + min-interval filter params (0x8001/0x8002/0x8007)
    let mut req1 = CsmMessage::new(MSG_START_LOCATION);
    req1.push_u16(0x0000, 4001);
    req1.push_u16(0x8001, 1000);
    req1.push_u16(0x8002, 1000);
    req1.push_u16(0x8007, 1000);
    let (_, evs1) = sess.handle_message(&req1.encode(), &mfi).unwrap();
    assert_eq!(
        evs1,
        vec![Iap2Event::LocationControl {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
            raw_param_ids: vec![0x0000, 0x8001, 0x8002, 0x8007],
        }]
    );

    // 2) Selective filter params (0x8001 + 0x8002 only) keeps gphdt=false
    let mut req2 = CsmMessage::new(MSG_START_LOCATION);
    req2.push_u16(0x0000, 4001);
    req2.push_u16(0x8001, 1000);
    req2.push_u16(0x8002, 1000);
    let (_, evs2) = sess.handle_message(&req2.encode(), &mfi).unwrap();
    assert_eq!(
        evs2,
        vec![Iap2Event::LocationControl {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: false,
            },
            raw_param_ids: vec![0x0000, 0x8001, 0x8002],
        }]
    );

    // 3) ComponentID-only 0xFFFA falls back to all advertised sentences
    let mut req3 = CsmMessage::new(MSG_START_LOCATION);
    req3.push_u16(0x0000, 4001);
    let (_, evs3) = sess.handle_message(&req3.encode(), &mfi).unwrap();
    assert_eq!(
        evs3,
        vec![Iap2Event::LocationControl {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
            raw_param_ids: vec![0x0000],
        }]
    );

    // 4) StopLocationInformation (0xFFFC) clears mask and deactivates
    let (_, evs4) = sess
        .handle_message(&CsmMessage::new(MSG_STOP_LOCATION).encode(), &mfi)
        .unwrap();
    assert_eq!(
        evs4,
        vec![Iap2Event::LocationControl {
            active: false,
            mask: LocationMask::default(),
            raw_param_ids: Vec::new(),
        }]
    );
}

#[test]
fn start_route_guidance_includes_component_id_5001_after_identification_accepted() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(true));

    // 1) IdentificationInformation declares 0x001E RouteGuidanceDisplayComponent with ID 5001
    let (id_out, _) = sess
        .handle_message(&CsmMessage::new(MSG_START_IDENTIFICATION).encode(), &mfi)
        .unwrap();
    let id_msg = CsmMessage::decode(&id_out[0]).unwrap();
    let rg_group = id_msg
        .find(0x001E)
        .expect("0x001E RouteGuidanceDisplayComponent must be declared");
    assert_eq!(&rg_group[0..6], &[0x00, 0x06, 0x00, 0x00, 0x13, 0x89]);

    // 2) IdentificationAccepted sends 0x5200 WITH required ComponentID 0x0000 = 5001u16
    let (acc_out, evs) = sess
        .handle_message(&CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(), &mfi)
        .unwrap();
    assert_eq!(evs, vec![Iap2Event::Identified]);
    assert_eq!(acc_out.len(), 2);
    let start_rg = CsmMessage::decode(&acc_out[0]).unwrap();
    assert_eq!(start_rg.msg_id, MSG_START_ROUTE_GUIDANCE);
    assert_eq!(start_rg.find_u16(0x0000), Some(ROUTE_GUIDANCE_COMPONENT_ID));
    let start_call = CsmMessage::decode(&acc_out[1]).unwrap();
    assert_eq!(start_call.msg_id, MSG_START_CALL_STATE);

    // 3) Helper build_stop_route_guidance encodes 0x5203 with ComponentID 0x0000 = 5001u16
    let stop_rg =
        CsmMessage::decode(&Iap2ControlSession::build_stop_route_guidance().encode()).unwrap();
    assert_eq!(stop_rg.msg_id, MSG_STOP_ROUTE_GUIDANCE);
    assert_eq!(stop_rg.find_u16(0x0000), Some(ROUTE_GUIDANCE_COMPONENT_ID));
}

fn build_sample_route_update_0() -> CsmMessage {
    let mut upd0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    upd0.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    upd0.push_u8(0x0001, 1);
    upd0.push_u8(0x0002, 2);
    upd0.push_cstr(0x0003, "Oak Ave");
    upd0.push_cstr(0x0004, "Airport");
    upd0.push_u64(0x0005, 1_765_318_800);
    upd0.push_u64(0x0006, 900);
    upd0.push_u64(0x0007, 12_400);
    upd0.push_cstr(0x0008, "12.4 km");
    upd0.push_u8(0x0009, 0);
    upd0.push_u64(0x000A, 350);
    upd0.push_cstr(0x000B, "350 m");
    upd0.push_u8(0x000C, 2);
    upd0.push_u16(0x000D, 0);
    upd0.push_u16(0x000D, 1);
    upd0.push_u16(0x000E, 2);
    upd0.push_cstr(0x0010, "Maps");
    upd0.push_u8(0x0011, 1);
    upd0
}

#[test]
fn route_guidance_0x5201_full_field_decoding() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(false));

    let (_, evs0) = sess
        .handle_message(&build_sample_route_update_0().encode(), &mfi)
        .unwrap();
    let Iap2Event::RouteGuidance(rg0) = &evs0[0] else {
        panic!("expected RouteGuidance");
    };
    assert_eq!(rg0.route_state, 1);
    assert!(rg0.state_param_present);
    assert_eq!(rg0.maneuver_state, Some(2));
    assert_eq!(rg0.current_road.as_deref(), Some("Oak Ave"));
    assert_eq!(rg0.destination.as_deref(), Some("Airport"));
    assert_eq!(rg0.estimated_time_of_arrival, Some(1_765_318_800));
    assert_eq!(rg0.eta_seconds, Some(900));
    assert_eq!(rg0.distance_remaining_m, Some(12_400));
    assert_eq!(rg0.distance_remaining_display.as_deref(), Some("12.4 km"));
    assert_eq!(rg0.distance_remaining_units, Some(0));
    assert_eq!(rg0.distance_m, Some(350));
    assert_eq!(rg0.distance_display.as_deref(), Some("350 m"));
    assert_eq!(rg0.distance_units, Some(2));
    assert_eq!(rg0.active_maneuver_index, Some(0));
    assert_eq!(rg0.maneuver_count, Some(2));
    assert_eq!(rg0.source_name.as_deref(), Some("Maps"));
    assert_eq!(rg0.source_supports_route_guidance, Some(true));
    assert_eq!(rg0.raw_msg_id, MSG_ROUTE_GUIDANCE_UPDATE);
    assert!(!rg0.raw_param_summary.is_empty());
}

#[test]
fn route_guidance_indexed_0x5202_cache_roundtrip() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(false));
    let _ = sess
        .handle_message(&build_sample_route_update_0().encode(), &mfi)
        .unwrap();

    // 0x5202 for active index 0 updates live guidance; 0x0007 units MUST NOT become exit_number.
    let mut man0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man0.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    man0.push_u16(0x0001, 0);
    man0.push_cstr(0x0002, "Turn left onto Main St");
    man0.push_u8(0x0003, 1);
    man0.push_cstr(0x0004, "Main St");
    man0.push_u32(0x0005, 500);
    man0.push_cstr(0x0006, "500 ft");
    man0.push_u8(0x0007, 4);
    man0.push_u8(0x0008, 0);
    man0.push_u8(0x0009, 0);
    let (_, evs_m0) = sess.handle_message(&man0.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_m0) = &evs_m0[0] else {
        panic!("expected RouteGuidance on active index 0");
    };
    assert_eq!(rg_m0.maneuver_type, Some(1));
    assert_eq!(rg_m0.road_name.as_deref(), Some("Main St"));
    assert_eq!(
        rg_m0.maneuver_description.as_deref(),
        Some("Turn left onto Main St")
    );
    assert_eq!(rg_m0.driving_side_left, Some(false));
    assert_eq!(rg_m0.junction_type, Some(0));
    assert_eq!(rg_m0.exit_number, None);
    assert_eq!(rg_m0.distance_m, Some(350));

    // Future non-active index 1 (roundabout, LHD, signed i16 angle -90, ExitInfo="Exit 2").
    let mut man1 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man1.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    man1.push_u16(0x0001, 1);
    man1.push_cstr(0x0002, "Take the 2nd exit onto Elm St");
    man1.push_u16(0x0003, 29);
    man1.push_cstr(0x0004, "Elm St");
    man1.push_u8(0x0008, 1);
    man1.push_u8(0x0009, 1);
    man1.push_i16(0x000B, -90);
    man1.push_cstr(0x000C, "Exit 2");
    let (_, evs_m1) = sess.handle_message(&man1.encode(), &mfi).unwrap();
    assert!(matches!(
        &evs_m1[0],
        Iap2Event::RouteGuidanceManeuverCached {
            index: 1,
            active_index: Some(0),
            maneuver_type: Some(29),
            ..
        }
    ));

    // Packed 4-byte 0x000D selecting [1, 2] activates cached index 1.
    let mut upd1 = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    upd1.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    upd1.push_u8(0x0001, 1);
    upd1.push_u8(0x0002, 3);
    upd1.push_u32(0x000A, 120);
    upd1.push_cstr(0x000B, "120 m");
    upd1.push_u8(0x000C, 2);
    upd1.push_u16_list(0x000D, &[1, 2]);
    let (_, evs1) = sess.handle_message(&upd1.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg1) = &evs1[0] else {
        panic!("expected RouteGuidance selecting index 1");
    };
    assert_eq!(rg1.active_maneuver_index, Some(1));
    assert_eq!(rg1.maneuver_state, Some(3));
    assert_eq!(rg1.distance_m, Some(120));
    assert_eq!(rg1.distance_display.as_deref(), Some("120 m"));
    assert_eq!(rg1.maneuver_type, Some(29));
    assert_eq!(rg1.road_name.as_deref(), Some("Elm St"));
    assert_eq!(rg1.driving_side_left, Some(true));
    assert_eq!(rg1.junction_type, Some(1));
    assert_eq!(rg1.junction_exit_angle_deg, Some(-90));
    assert_eq!(rg1.exit_info.as_deref(), Some("Exit 2"));
    assert_eq!(rg1.exit_number, Some(2));
}

#[test]
fn route_guidance_no_route_clear_flex_widths_and_unhandled_msg() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(false));

    // Seed index 1 with 1-byte signed angle (-45i8) and non-numeric ExitInfo.
    let mut upd = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    upd.push_u8(0x0001, 1);
    upd.push_u16(0x000D, 1);
    let _ = sess.handle_message(&upd.encode(), &mfi).unwrap();

    let mut man1_i8 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man1_i8.push_u16(0x0001, 1);
    man1_i8.push_u8(0x0003, 6);
    man1_i8.push_u8(0x000B, (-45i8) as u8);
    man1_i8.push_cstr(0x000C, "North");
    let (_, evs_i8) = sess.handle_message(&man1_i8.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_i8) = &evs_i8[0] else {
        panic!("expected RouteGuidance");
    };
    assert_eq!(rg_i8.junction_exit_angle_deg, Some(-45));
    assert_eq!(rg_i8.exit_info.as_deref(), Some("North"));
    assert_eq!(rg_i8.exit_number, None);

    // NoRouteSet (0x0001 = 0) clears maneuver cache and all stale route/maneuver fields.
    let mut clear_upd = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    clear_upd.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    clear_upd.push_u8(0x0001, 0);
    let (_, evs_clr) = sess.handle_message(&clear_upd.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_clr) = &evs_clr[0] else {
        panic!("expected RouteGuidance on NoRouteSet");
    };
    assert_eq!(rg_clr.route_state, 0);
    assert_eq!(rg_clr.active_maneuver_index, None);
    assert_eq!(rg_clr.distance_m, None);
    assert_eq!(rg_clr.maneuver_type, None);
    assert_eq!(rg_clr.road_name, None);
    assert_eq!(rg_clr.exit_number, None);
    assert_eq!(rg_clr.junction_exit_angle_deg, None);

    // Selecting index 1 on a new trip MUST NOT resurrect cleared prior-trip maneuver.
    let mut new_trip = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    new_trip.push_u8(0x0001, 1);
    new_trip.push_u16(0x000D, 1);
    let (_, evs_new) = sess.handle_message(&new_trip.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_new) = &evs_new[0] else {
        panic!("expected RouteGuidance");
    };
    assert_eq!(rg_new.maneuver_type, None);
    assert_eq!(rg_new.road_name, None);

    // Param 0x0011 accepts both 2-byte u16 and 1-byte u8 encodings cleanly via find_u16_flex.
    for (bytes_u16, expected) in [
        (vec![0x00u8, 0x01], Some(true)),
        (vec![0x00u8, 0x00], Some(false)),
        (vec![0x01u8], Some(true)),
    ] {
        let mut sup = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        sup.push_raw(0x0011, &bytes_u16);
        let (_, evs_sup) = sess.handle_message(&sup.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_sup) = &evs_sup[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg_sup.source_supports_route_guidance, expected);
    }

    // Unknown msg_id emits UnhandledMessage with bounded param summary.
    let mut unk = CsmMessage::new(0x5999);
    unk.push_u16(0x0000, 1234);
    unk.push_u8(0x0005, 7);
    let (_, evs_unk) = sess.handle_message(&unk.encode(), &mfi).unwrap();
    assert_eq!(
        evs_unk,
        vec![Iap2Event::UnhandledMessage {
            msg_id: 0x5999,
            param_summary: vec![(0x0000, 2), (0x0005, 1)],
        }]
    );
}

#[test]
fn route_guidance_0x5202_while_no_route_caches_without_spurious_not_set_and_promotes_on_active() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(false));

    // 1) 0x5202 index 0 arrives while route_state == 0: MUST cache cleanly and emit
    //    RouteGuidanceManeuverCached (never spurious Iap2Event::RouteGuidance with route_state=0).
    let mut man0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man0.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    man0.push_u16(0x0001, 0);
    man0.push_u8(0x0003, 1); // Left
    man0.push_cstr(0x0004, "Main St");
    let (_, evs_m0) = sess.handle_message(&man0.encode(), &mfi).unwrap();
    assert!(
        matches!(
            evs_m0.as_slice(),
            [Iap2Event::RouteGuidanceManeuverCached {
                index: 0,
                active_index: None,
                maneuver_type: Some(1),
                ..
            }]
        ),
        "expected RouteGuidanceManeuverCached while route_state == 0, got {evs_m0:?}"
    );

    // 2) Subsequent 0x5201 establishing route_state = 1 (even omitting 0x000D) promotes cached
    //    maneuver index 0 cleanly.
    let mut act = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    act.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    act.push_u8(0x0001, 1);
    act.push_u32(0x000A, 420);
    let (_, evs_act) = sess.handle_message(&act.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_act) = &evs_act[0] else {
        panic!("expected RouteGuidance on activation");
    };
    assert_eq!(rg_act.route_state, 1);
    assert!(rg_act.state_param_present);
    assert_eq!(rg_act.maneuver_type, Some(1));
    assert_eq!(rg_act.road_name.as_deref(), Some("Main St"));
    assert_eq!(rg_act.distance_m, Some(420));

    // 3) Live 0x5202 update while route_state == 1 emits RouteGuidance with state_param_present=false.
    let mut man0_upd = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man0_upd.push_u16(0x0001, 0);
    man0_upd.push_u8(0x0003, 2); // Right
    man0_upd.push_cstr(0x0004, "Broadway");
    let (_, evs_m0_upd) = sess.handle_message(&man0_upd.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_m0_upd) = &evs_m0_upd[0] else {
        panic!("expected RouteGuidance on live maneuver update");
    };
    assert_eq!(rg_m0_upd.route_state, 1);
    assert!(!rg_m0_upd.state_param_present);
    assert_eq!(rg_m0_upd.maneuver_type, Some(2));
    assert_eq!(rg_m0_upd.road_name.as_deref(), Some("Broadway"));
}

#[test]
fn route_guidance_no_route_keeps_fields_cleared_and_unknown_state_does_not_poison_deltas() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(false));

    // Seed active route.
    let _ = sess
        .handle_message(&build_sample_route_update_0().encode(), &mfi)
        .unwrap();

    // 1) Unknown raw_state >= 7 surfaces raw value for logging WITHOUT poisoning tracker state:
    //    subsequent delta 0x5201 omitting 0x0001 continues with prior active route_state = 1.
    let mut unk_state = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    unk_state.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    unk_state.push_u8(0x0001, 7);
    unk_state.push_cstr(0x0010, "Maps");
    unk_state.push_u8(0x0011, 1);
    let (_, evs_unk) = sess.handle_message(&unk_state.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_unk) = &evs_unk[0] else {
        panic!("expected RouteGuidance for unknown state observation");
    };
    assert_eq!(rg_unk.route_state, 7);
    assert!(rg_unk.state_param_present);
    assert_eq!(rg_unk.source_name.as_deref(), Some("Maps"));
    assert_eq!(rg_unk.source_supports_route_guidance, Some(true));

    let mut delta = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    delta.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    delta.push_u32(0x000A, 280);
    let (_, evs_delta) = sess.handle_message(&delta.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_delta) = &evs_delta[0] else {
        panic!("expected RouteGuidance on delta update");
    };
    assert_eq!(rg_delta.route_state, 1);
    assert!(!rg_delta.state_param_present);
    assert_eq!(rg_delta.distance_m, Some(280));

    // 2) 0x5201 carrying 0x0001 = 0 with co-resident route fields keeps ALL route/maneuver fields
    //    cleared while still accepting 0x0010 / 0x0011 source metadata.
    let mut cancel_with_fields = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    cancel_with_fields.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    cancel_with_fields.push_u8(0x0001, 0);
    cancel_with_fields.push_u8(0x0002, 3);
    cancel_with_fields.push_cstr(0x0003, "Stale Rd");
    cancel_with_fields.push_cstr(0x0004, "Stale Dest");
    cancel_with_fields.push_u32(0x000A, 6_000);
    cancel_with_fields.push_u16(0x000E, 4);
    cancel_with_fields.push_cstr(0x0010, "Apple Maps");
    cancel_with_fields.push_u8(0x0011, 0);
    let (_, evs_clr) = sess
        .handle_message(&cancel_with_fields.encode(), &mfi)
        .unwrap();
    let Iap2Event::RouteGuidance(rg_clr) = &evs_clr[0] else {
        panic!("expected RouteGuidance on NoRouteSet");
    };
    assert_eq!(rg_clr.route_state, 0);
    assert!(rg_clr.state_param_present);
    assert_eq!(rg_clr.maneuver_state, None);
    assert_eq!(rg_clr.current_road, None);
    assert_eq!(rg_clr.destination, None);
    assert_eq!(rg_clr.distance_m, None);
    assert_eq!(rg_clr.maneuver_count, None);
    assert_eq!(rg_clr.maneuver_type, None);
    assert_eq!(rg_clr.road_name, None);
    assert_eq!(rg_clr.source_name.as_deref(), Some("Apple Maps"));
    assert_eq!(rg_clr.source_supports_route_guidance, Some(false));

    // 3) Follow-up metadata/partial 0x5201 without 0x0001 while route_state == 0 MUST NOT
    //    repopulate cleared route fields.
    let mut idle_partial = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    idle_partial.push_u32(0x000A, 999);
    idle_partial.push_cstr(0x0004, "Ghost Dest");
    idle_partial.push_u8(0x0011, 1);
    let (_, evs_idle) = sess.handle_message(&idle_partial.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_idle) = &evs_idle[0] else {
        panic!("expected RouteGuidance on idle partial update");
    };
    assert_eq!(rg_idle.route_state, 0);
    assert!(!rg_idle.state_param_present);
    assert_eq!(rg_idle.distance_m, None);
    assert_eq!(rg_idle.destination, None);
    assert_eq!(rg_idle.source_supports_route_guidance, Some(true));
}

#[test]
fn route_guidance_explicit_empty_0x000d_never_resurrects_cached_index_0() {
    let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
    let mut sess = Iap2ControlSession::new(wifi_session_cfg(false));

    // 1) Seed active route with maneuver index 0 cached and active.
    let _ = sess
        .handle_message(&build_sample_route_update_0().encode(), &mfi)
        .unwrap();
    let mut man0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man0.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    man0.push_u16(0x0001, 0);
    man0.push_u8(0x0003, 1); // Left
    man0.push_cstr(0x0004, "Stale First Turn");
    let (_, evs_m0) = sess.handle_message(&man0.encode(), &mfi).unwrap();
    assert!(matches!(&evs_m0[0], Iap2Event::RouteGuidance(rg) if rg.maneuver_type == Some(1)));

    // 2) Explicit empty 0x000D (e.g. entering Rerouting with no active maneuver) clears maneuver
    //    fields while maneuver index 0 remains in maneuver_cache.
    let mut clear_list = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    clear_list.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    clear_list.push_u8(0x0001, 5); // Rerouting
    clear_list.push_raw(0x000D, &[]);
    let (_, evs_empty) = sess.handle_message(&clear_list.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_empty) = &evs_empty[0] else {
        panic!("expected RouteGuidance on explicit empty 0x000D");
    };
    assert_eq!(rg_empty.route_state, 5);
    assert_eq!(rg_empty.active_maneuver_index, None);
    assert_eq!(rg_empty.maneuver_type, None);
    assert_eq!(rg_empty.road_name, None);

    // 3) Follow-up delta 0x5201 omitting 0x000D (e.g. current road / ETA update) MUST NOT
    //    resurrect cached maneuver index 0.
    let mut delta = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    delta.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    delta.push_cstr(0x0003, "Highway 12");
    let (_, evs_delta) = sess.handle_message(&delta.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_delta) = &evs_delta[0] else {
        panic!("expected RouteGuidance on delta update");
    };
    assert_eq!(rg_delta.route_state, 5);
    assert_eq!(rg_delta.current_road.as_deref(), Some("Highway 12"));
    assert_eq!(rg_delta.active_maneuver_index, None);
    assert_eq!(rg_delta.maneuver_type, None);
    assert_eq!(rg_delta.road_name, None);

    // 4) Subsequent 0x5202 for index 0 while selection is ExplicitEmpty MUST cache only (never
    //    promote index 0 as active).
    let mut man0_again = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    man0_again.push_u16(0x0001, 0);
    man0_again.push_u8(0x0003, 2); // Right
    man0_again.push_cstr(0x0004, "Should Stay Cached");
    let (_, evs_m0_again) = sess.handle_message(&man0_again.encode(), &mfi).unwrap();
    assert!(
        matches!(
            evs_m0_again.as_slice(),
            [Iap2Event::RouteGuidanceManeuverCached {
                index: 0,
                active_index: None,
                maneuver_type: Some(2),
                ..
            }]
        ),
        "0x5202(index=0) must remain cached-only while 0x000D is ExplicitEmpty, got {evs_m0_again:?}"
    );

    // 5) After an explicit NoRouteSet (0x0001 = 0) reset, Implicit mode is restored cleanly for a
    //    fresh trip (pre-route 0x5202 index 0 promotes when 0x5201 activates without 0x000D).
    let mut no_route = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    no_route.push_u8(0x0001, 0);
    let _ = sess.handle_message(&no_route.encode(), &mfi).unwrap();

    let mut fresh_m0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
    fresh_m0.push_u16(0x0001, 0);
    fresh_m0.push_u8(0x0003, 1);
    fresh_m0.push_cstr(0x0004, "Fresh Trip Rd");
    let (_, evs_fm0) = sess.handle_message(&fresh_m0.encode(), &mfi).unwrap();
    assert!(matches!(
        &evs_fm0[0],
        Iap2Event::RouteGuidanceManeuverCached { index: 0, .. }
    ));

    let mut fresh_act = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
    fresh_act.push_u8(0x0001, 1);
    let (_, evs_fact) = sess.handle_message(&fresh_act.encode(), &mfi).unwrap();
    let Iap2Event::RouteGuidance(rg_fact) = &evs_fact[0] else {
        panic!("expected RouteGuidance on fresh trip activation");
    };
    assert_eq!(rg_fact.maneuver_type, Some(1));
    assert_eq!(rg_fact.road_name.as_deref(), Some("Fresh Trip Rd"));
}
