// SPDX-License-Identifier: GPL-3.0-or-later
//! Wi-Fi iAP2 Control Session configuration, event translation, and maneuver/state mapping.

use crate::ipc::{
    CallDirection, CallStatus, CarPlayCallState, CarPlayManeuverType, CarPlayRouteGuidance,
    CarPlayRouteState, ContinuityEvent, DistanceUnits, NmeaSentenceMask,
};
use crate::session::SharedRuntimeState;
use crate::session::telemetry::RouteGuidanceLogKey;
use crate::{cprx_err, cprx_info, cprx_life, log};
use cprx_iap2::control::{
    CallStateUpdateData, Iap2Event, Iap2SessionConfig, Iap2TransportMode, LocationMask,
    RouteGuidanceUpdateData,
};

pub(super) fn build_wifi_iap2_config(state: &SharedRuntimeState) -> Option<Iap2SessionConfig> {
    if !state.cfg.iap2.wifi_iap2 {
        return None;
    }
    let (wifi_bssid, bt_mac) = state.adapter_bssid_and_bt_bytes();
    let serial = format!(
        "CP{:02X}{:02X}{:02X}{:02X}",
        wifi_bssid[2], wifi_bssid[3], wifi_bssid[4], wifi_bssid[5]
    );
    Some(Iap2SessionConfig {
        mode: Iap2TransportMode::WifiInSession,
        name: state.cfg.bt_alias.clone(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial,
        firmware_version: env!("CARGO_PKG_VERSION").to_string(),
        hardware_version: "1.0".into(),
        bt_mac,
        wifi_bssid,
        wifi_ssid: state.cfg.ssid.clone(),
        wifi_passphrase: state.cfg.pass.as_str().to_string(),
        wifi_channel: state.cfg.channel,
        enable_location: true,
        enable_route_guidance: state.cfg.iap2.route_guidance,
        enable_call_state: state.cfg.iap2.call_state,
    })
}

fn handle_location_control(
    state: &SharedRuntimeState,
    active: bool,
    mask: LocationMask,
    raw_param_ids: &[u16],
) {
    let raw_hex: Vec<String> = raw_param_ids
        .iter()
        .map(|id| format!("0x{id:04x}"))
        .collect();
    cprx_life!(
        "LOCATION_CONTROL",
        "active={active} gpgga={} gprmc={} gphdt={} raw_params=[{}]",
        mask.gpgga,
        mask.gprmc,
        mask.gphdt,
        raw_hex.join(",")
    );
    state.location.set_control(active, mask);
    state.continuity_out.push(ContinuityEvent::LocationControl {
        active,
        mask: NmeaSentenceMask::from_iap2_mask(mask),
    });
}

fn handle_route_guidance(state: &SharedRuntimeState, rg: RouteGuidanceUpdateData) {
    let mapped_state = map_iap2_route_state(rg.route_state);
    let distance_units = rg.distance_units.map(|u| match u {
        0 => DistanceUnits::Kilometers,
        1 => DistanceUnits::Miles,
        2 => DistanceUnits::Meters,
        3 => DistanceUnits::Yards,
        _ => DistanceUnits::Feet,
    });
    let maneuver = map_iap2_maneuver(
        rg.maneuver_type.unwrap_or(0),
        rg.exit_number,
        rg.driving_side_left,
    );
    let (should_log, include_raw) = state.should_log_route_guidance(RouteGuidanceLogKey {
        raw_route_state: rg.route_state,
        mapped_route_state: mapped_state,
        maneuver,
        maneuver_raw_code: rg.maneuver_type,
        junction_exit_angle_deg: rg.junction_exit_angle_deg,
        road_name: rg.road_name.clone(),
        current_road_name: rg.current_road.clone(),
    });
    if should_log {
        let state_label = match mapped_state {
            Some(st) => format!("{st:?}"),
            None => format!("Unknown({})", rg.route_state),
        };
        let action_suffix = if mapped_state.is_none() {
            " action=skip_ipc"
        } else {
            ""
        };
        let raw_suffix = if include_raw {
            format!(" raw=[{}]", format_raw_param_summary(&rg.raw_param_summary))
        } else {
            String::new()
        };
        cprx_life!(
            "ROUTE_GUIDANCE_RX",
            "msg=0x{:04x} state={state_label} raw_state={} has_state={}{action_suffix} mstate={:?} idx={:?} maneuver={:?} raw_code={:?} dist_m={:?} dist_str={:?} units={:?} angle={:?} lhd={:?} jtype={:?} road={:?} cur={:?} src={:?} src_rg={:?}{raw_suffix}",
            rg.raw_msg_id,
            rg.route_state,
            rg.state_param_present,
            rg.maneuver_state,
            rg.active_maneuver_index,
            maneuver,
            rg.maneuver_type,
            rg.distance_m,
            rg.distance_display,
            distance_units,
            rg.junction_exit_angle_deg,
            rg.driving_side_left,
            rg.junction_type,
            rg.road_name,
            rg.current_road,
            rg.source_name,
            rg.source_supports_route_guidance
        );
    }
    let Some(route_state) = mapped_state else {
        // Unknown iAP2 RouteGuidanceState values (>= 7) must never collapse into `NotSet`
        // (which triggers destructive HUD clearing on hosts).
        return;
    };
    let guidance = CarPlayRouteGuidance {
        route_state,
        maneuver,
        distance_to_maneuver_m: rg.distance_m,
        distance_units,
        road_name: rg.road_name,
        current_road_name: rg.current_road,
        destination_name: rg.destination,
        speed_limit_kph: None,
        eta_seconds: rg.eta_seconds,
        distance_display: rg.distance_display,
        maneuver_state: rg.maneuver_state,
        driving_side_left: rg.driving_side_left,
        junction_type: rg.junction_type,
        junction_exit_angle_deg: rg.junction_exit_angle_deg,
        maneuver_raw_code: rg.maneuver_type,
    };
    state
        .continuity_out
        .push(ContinuityEvent::RouteGuidance { guidance });
}

fn handle_call_state(state: &SharedRuntimeState, cs: CallStateUpdateData) {
    let status = match cs.status {
        1 | 3 => CallStatus::Dialing,
        2 => CallStatus::Incoming,
        4 => CallStatus::Active,
        5 => CallStatus::Holding,
        6 => CallStatus::Disconnecting,
        _ => CallStatus::Idle,
    };
    let direction = cs.direction.map(|d| {
        if d == 0 {
            CallDirection::Incoming
        } else {
            CallDirection::Outgoing
        }
    });
    state.continuity_out.push(ContinuityEvent::CallState {
        call: CarPlayCallState {
            status,
            call_uuid: cs.call_uuid,
            display_name: cs.display_name,
            started_mono_ms: (status == CallStatus::Active).then(log::mono_ms),
            direction,
            muted: false,
        },
    });
}

pub(super) fn handle_wifi_iap2_event(state: &SharedRuntimeState, event: Iap2Event) {
    match event {
        Iap2Event::Identified => {
            cprx_life!(
                "WIFI_IAP2_IDENTIFIED",
                "location=true route_guidance={} call_state={}",
                state.cfg.iap2.route_guidance,
                state.cfg.iap2.call_state
            );
        }
        Iap2Event::AuthFailed => {
            cprx_err!("WIFI_IAP2_ERROR: stage=auth reason=auth_failed");
        }
        Iap2Event::IdentificationRejected => {
            cprx_err!("WIFI_IAP2_ERROR: stage=identification reason=rejected");
        }
        Iap2Event::LocationControl {
            active,
            mask,
            raw_param_ids,
        } => handle_location_control(state, active, mask, &raw_param_ids),
        Iap2Event::RouteGuidance(rg) => handle_route_guidance(state, *rg),
        Iap2Event::RouteGuidanceManeuverCached {
            index,
            active_index,
            maneuver_type,
            raw_param_summary,
        } => {
            if state.should_log_cached_route_maneuver() {
                let raw = format_raw_param_summary(&raw_param_summary);
                cprx_life!(
                    "ROUTE_GUIDANCE_RX",
                    "msg=0x5202 cached_only=true idx={index} active_idx={active_index:?} raw_code={maneuver_type:?} raw=[{raw}]"
                );
            }
        }
        Iap2Event::UnhandledMessage {
            msg_id,
            param_summary,
        } => {
            if state.should_log_unhandled_iap2_msg(msg_id) {
                let raw = format_raw_param_summary(&param_summary);
                cprx_life!("WIFI_IAP2_UNHANDLED", "msg_id=0x{msg_id:04x} raw=[{raw}]");
            }
        }
        Iap2Event::CallState(cs) => handle_call_state(state, cs),
        other @ (Iap2Event::Authenticated
        | Iap2Event::WifiCredentialsSent
        | Iap2Event::WifiConfigRequestSuppressedInFlight { .. }
        | Iap2Event::WifiCredentialsDeferred { .. }
        | Iap2Event::BtCallActivity { .. }) => {
            cprx_info!("Wi-Fi iAP2 event: {other:?}");
        }
    }
}

fn format_raw_param_summary(params: &[(u16, usize)]) -> String {
    let parts: Vec<String> = params
        .iter()
        .map(|(id, len)| format!("0x{id:04x}:{len}"))
        .collect();
    parts.join(",")
}

#[cfg(test)]
pub(in crate::session) fn map_iap2_route_state(state: u8) -> Option<CarPlayRouteState> {
    map_iap2_route_state_inner(state)
}

#[cfg(not(test))]
fn map_iap2_route_state(state: u8) -> Option<CarPlayRouteState> {
    map_iap2_route_state_inner(state)
}

fn map_iap2_route_state_inner(state: u8) -> Option<CarPlayRouteState> {
    match state {
        0 => Some(CarPlayRouteState::NotSet),
        1 | 6 => Some(CarPlayRouteState::Active),
        2 => Some(CarPlayRouteState::Arrived),
        3..=5 => Some(CarPlayRouteState::Rerouting),
        _ => None,
    }
}

pub(crate) fn map_iap2_maneuver(
    code: u16,
    exit_number: Option<u8>,
    driving_side_left: Option<bool>,
) -> CarPlayManeuverType {
    match code {
        0 => CarPlayManeuverType::NoTurn,
        1 | 20 => CarPlayManeuverType::Left,
        2 | 21 => CarPlayManeuverType::Right,
        3 | 5 | 11 | 15..=17 => CarPlayManeuverType::Straight,
        4 | 18 | 19 | 26 => {
            if driving_side_left == Some(true) {
                CarPlayManeuverType::UTurnRight
            } else {
                CarPlayManeuverType::UTurnLeft
            }
        }
        6 | 7 => CarPlayManeuverType::RoundaboutExit {
            exit_number: exit_number.unwrap_or(1).max(1),
        },
        8 | 23 => CarPlayManeuverType::OffRampRight,
        9 => CarPlayManeuverType::MergeRight,
        10 | 12 | 27 => CarPlayManeuverType::Arrive,
        13 | 52 => CarPlayManeuverType::KeepLeft,
        14 | 51 | 53 => CarPlayManeuverType::KeepRight,
        22 => CarPlayManeuverType::OffRampLeft,
        24 => CarPlayManeuverType::ArriveLeft,
        25 => CarPlayManeuverType::ArriveRight,
        28..=46 => CarPlayManeuverType::RoundaboutExit {
            exit_number: (code - 27) as u8,
        },
        47 => CarPlayManeuverType::SharpLeft,
        48 => CarPlayManeuverType::SharpRight,
        49 => CarPlayManeuverType::SlightLeft,
        50 => CarPlayManeuverType::SlightRight,
        _ => CarPlayManeuverType::Straight,
    }
}
