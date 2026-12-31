// SPDX-License-Identifier: GPL-3.0-or-later
//! iAP2 Route Guidance (`0x5200`–`0x5203`) decoding, maneuver cache, and state tracking.

use super::csm::CsmMessage;
use super::{
    Iap2Event, MAX_ROUTE_GUIDANCE_MANEUVER_CACHE, MSG_ROUTE_GUIDANCE_MANEUVER,
    MSG_ROUTE_GUIDANCE_UPDATE, MSG_START_ROUTE_GUIDANCE, MSG_STOP_ROUTE_GUIDANCE,
    ROUTE_GUIDANCE_COMPONENT_ID,
};

fn non_empty_str(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

/// Best-effort extraction of a positive integer exit number from `0x000C ExitInfo`
/// (e.g. `"2"`, `"Exit 3"`, `"3rd exit"` -> `Some(2|3)`), returning `None` for non-numeric names.
fn parse_exit_number_from_info(info: &str) -> Option<u8> {
    let bytes = info.as_bytes();
    let start = bytes.iter().position(|b| b.is_ascii_digit())?;
    let end = bytes[start..]
        .iter()
        .position(|b| !b.is_ascii_digit())
        .map_or(bytes.len(), |rel| start + rel);
    let parsed = info[start..end].parse::<u8>().ok()?;
    (parsed >= 1).then_some(parsed)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteGuidanceManeuverEntry {
    pub index: u16,
    pub description: Option<String>,
    pub maneuver_type: Option<u16>,
    pub after_maneuver_road_name: Option<String>,
    pub distance_between_m: Option<u32>,
    pub distance_between_display: Option<String>,
    pub distance_between_units: Option<u8>,
    pub driving_side_left: Option<bool>,
    pub junction_type: Option<u8>,
    pub junction_exit_angle_deg: Option<i16>,
    pub exit_info: Option<String>,
    pub exit_number: Option<u8>,
}

/// Highest known Apple iAP2 `0x5201 RouteGuidanceUpdate` `RouteGuidanceState` enum value
/// (`0` NoRouteSet, `1` RouteSet, `2` Arrived, `3` Loading, `4` Locating, `5` Rerouting,
/// `6` ProceedToRoute). Values `> MAX_KNOWN_IAP2_ROUTE_STATE` are surfaced as raw observations
/// without poisoning active tracker state.
const MAX_KNOWN_IAP2_ROUTE_STATE: u8 = 6;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteGuidanceUpdateData {
    pub route_state: u8,
    pub state_param_present: bool,
    pub maneuver_state: Option<u8>,
    pub current_road: Option<String>,
    pub destination: Option<String>,
    pub estimated_time_of_arrival: Option<u64>,
    pub eta_seconds: Option<u32>,
    pub distance_remaining_m: Option<u32>,
    pub distance_remaining_display: Option<String>,
    pub distance_remaining_units: Option<u8>,
    pub distance_m: Option<u32>,
    pub distance_display: Option<String>,
    pub distance_units: Option<u8>,
    pub active_maneuver_index: Option<u16>,
    pub maneuver_count: Option<u16>,
    pub source_name: Option<String>,
    pub source_supports_route_guidance: Option<bool>,
    pub maneuver_type: Option<u16>,
    pub maneuver_description: Option<String>,
    pub exit_info: Option<String>,
    pub exit_number: Option<u8>,
    pub road_name: Option<String>,
    pub driving_side_left: Option<bool>,
    pub junction_type: Option<u8>,
    pub junction_exit_angle_deg: Option<i16>,
    pub raw_msg_id: u16,
    pub raw_param_summary: Vec<(u16, usize)>,
}

/// Builds `StartRouteGuidanceUpdates` (`0x5200`) with required `0x0000 ComponentID`.
pub(super) fn build_start_route_guidance() -> CsmMessage {
    let mut msg = CsmMessage::new(MSG_START_ROUTE_GUIDANCE);
    msg.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    msg
}

/// Builds `StopRouteGuidanceUpdates` (`0x5203`) with required `0x0000 ComponentID`.
pub(super) fn build_stop_route_guidance() -> CsmMessage {
    let mut msg = CsmMessage::new(MSG_STOP_ROUTE_GUIDANCE);
    msg.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
    msg
}

/// Tracks how the active maneuver index in `0x5201` (`0x000D`) was selected so an explicit empty
/// maneuver list never collapses into the initial pre-`0x000D` implicit index-0 state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ActiveManeuverSelection {
    /// No `0x000D` list has been received yet in the current route (implicit index 0).
    #[default]
    Implicit,
    /// `0x000D` explicitly selected maneuver index `u16`.
    Explicit(u16),
    /// `0x000D` was explicitly present with an empty list (no active maneuver).
    ExplicitEmpty,
}

impl ActiveManeuverSelection {
    const fn explicit_index(self) -> Option<u16> {
        match self {
            Self::Explicit(idx) => Some(idx),
            Self::Implicit | Self::ExplicitEmpty => None,
        }
    }

    const fn matches_maneuver(self, index: u16) -> bool {
        match self {
            Self::Explicit(active) => active == index,
            Self::Implicit => index == 0,
            Self::ExplicitEmpty => false,
        }
    }
}

/// Maintains merged `0x5201` route guidance state and the bounded `0x5202` maneuver cache.
#[derive(Debug, Default)]
pub(super) struct RouteGuidanceTracker {
    last_guidance: RouteGuidanceUpdateData,
    maneuver_cache: Vec<RouteGuidanceManeuverEntry>,
    active_maneuver: ActiveManeuverSelection,
}

impl RouteGuidanceTracker {
    fn clear_active_maneuver_fields(&mut self) {
        self.last_guidance.maneuver_type = None;
        self.last_guidance.maneuver_description = None;
        self.last_guidance.exit_info = None;
        self.last_guidance.exit_number = None;
        self.last_guidance.road_name = None;
        self.last_guidance.driving_side_left = None;
        self.last_guidance.junction_type = None;
        self.last_guidance.junction_exit_angle_deg = None;
    }

    fn clear_on_no_route(&mut self) {
        self.maneuver_cache.clear();
        self.active_maneuver = ActiveManeuverSelection::Implicit;
        self.last_guidance.route_state = 0;
        self.last_guidance.maneuver_state = None;
        self.last_guidance.current_road = None;
        self.last_guidance.destination = None;
        self.last_guidance.estimated_time_of_arrival = None;
        self.last_guidance.eta_seconds = None;
        self.last_guidance.distance_remaining_m = None;
        self.last_guidance.distance_remaining_display = None;
        self.last_guidance.distance_remaining_units = None;
        self.last_guidance.distance_m = None;
        self.last_guidance.distance_display = None;
        self.last_guidance.distance_units = None;
        self.last_guidance.active_maneuver_index = None;
        self.last_guidance.maneuver_count = None;
        self.clear_active_maneuver_fields();
    }

    fn apply_source_metadata(&mut self, msg: &CsmMessage) {
        if let Some(src) = msg.find_str(0x0010) {
            self.last_guidance.source_name = non_empty_str(src);
        }
        if let Some(sup) = msg.find_u16_flex(0x0011) {
            self.last_guidance.source_supports_route_guidance = Some(sup != 0);
        }
    }

    fn apply_maneuver_entry(&mut self, entry: &RouteGuidanceManeuverEntry) {
        self.last_guidance.maneuver_type = entry.maneuver_type;
        self.last_guidance.road_name = entry.after_maneuver_road_name.clone();
        self.last_guidance.maneuver_description = entry.description.clone();
        self.last_guidance.driving_side_left = entry.driving_side_left;
        self.last_guidance.junction_type = entry.junction_type;
        self.last_guidance.junction_exit_angle_deg = entry.junction_exit_angle_deg;
        self.last_guidance.exit_info = entry.exit_info.clone();
        self.last_guidance.exit_number = entry.exit_number;
    }

    fn apply_active_maneuver_selection(&mut self, msg: &CsmMessage) {
        if self.last_guidance.route_state == 0 {
            return;
        }
        if msg.find(0x000D).is_some() {
            let list = msg.find_all_u16_list(0x000D);
            let prev_active = self.active_maneuver;
            let new_active = list.first().copied();
            self.active_maneuver = new_active.map_or(
                ActiveManeuverSelection::ExplicitEmpty,
                ActiveManeuverSelection::Explicit,
            );
            self.last_guidance.active_maneuver_index = new_active;
            if let Some(idx) = new_active {
                if let Some(entry) = self.maneuver_cache.iter().find(|e| e.index == idx).cloned() {
                    self.apply_maneuver_entry(&entry);
                } else if prev_active != ActiveManeuverSelection::Explicit(idx) {
                    self.clear_active_maneuver_fields();
                }
            } else {
                self.clear_active_maneuver_fields();
            }
            return;
        }
        // If `0x5202` pre-cached maneuver index 0 while `route_state == 0` and no explicit
        // `0x000D` has been seen yet in this route (`Implicit`), promote cached index 0 once
        // active guidance begins. Never resurrect index 0 after an explicit empty `0x000D`.
        if self.active_maneuver == ActiveManeuverSelection::Implicit
            && self.last_guidance.maneuver_type.is_none()
            && let Some(entry) = self.maneuver_cache.iter().find(|e| e.index == 0).cloned()
        {
            self.apply_maneuver_entry(&entry);
        }
    }

    pub fn handle_update(&mut self, msg: &CsmMessage) -> Iap2Event {
        let raw_param_summary = msg.param_summary();
        let raw_state_param = msg.find_u8(0x0001);
        self.apply_source_metadata(msg);

        if let Some(st) = raw_state_param
            && st > MAX_KNOWN_IAP2_ROUTE_STATE
        {
            // Surface unknown extended states verbatim for wire logging without overwriting
            // `self.last_guidance.route_state` or poisoning subsequent delta updates.
            let mut unknown_snapshot = self.last_guidance.clone();
            unknown_snapshot.route_state = st;
            unknown_snapshot.state_param_present = true;
            unknown_snapshot.raw_msg_id = MSG_ROUTE_GUIDANCE_UPDATE;
            unknown_snapshot.raw_param_summary = raw_param_summary;
            return Iap2Event::RouteGuidance(Box::new(unknown_snapshot));
        }

        if let Some(st) = raw_state_param {
            if st == 0 {
                self.clear_on_no_route();
            } else {
                self.last_guidance.route_state = st;
            }
        }
        self.last_guidance.state_param_present = raw_state_param.is_some();

        // While `route_state == 0` (`NoRouteSet`), keep all route/maneuver fields cleared so
        // co-resident params on a cancel frame (or idle metadata frames) never repopulate state.
        if self.last_guidance.route_state != 0 {
            if let Some(ms) = msg.find_u8(0x0002) {
                self.last_guidance.maneuver_state = Some(ms);
            }
            if let Some(road) = msg.find_str(0x0003) {
                self.last_guidance.current_road = non_empty_str(road);
            }
            if let Some(dest) = msg.find_str(0x0004) {
                self.last_guidance.destination = non_empty_str(dest);
            }
            if let Some(eta_ts) = msg.find_u64_flex(0x0005) {
                self.last_guidance.estimated_time_of_arrival = Some(eta_ts);
            }
            if let Some(eta_rem) = msg.find_u64_flex(0x0006) {
                self.last_guidance.eta_seconds = Some(eta_rem.min(u64::from(u32::MAX)) as u32);
            }
            if let Some(dist_rem) = msg.find_u64_flex(0x0007) {
                self.last_guidance.distance_remaining_m =
                    Some(dist_rem.min(u64::from(u32::MAX)) as u32);
            }
            if let Some(dist_rem_str) = msg.find_str(0x0008) {
                self.last_guidance.distance_remaining_display = non_empty_str(dist_rem_str);
            }
            if let Some(dist_rem_units) = msg.find_u8(0x0009) {
                self.last_guidance.distance_remaining_units = Some(dist_rem_units);
            }
            if let Some(dist_next) = msg.find_u64_flex(0x000A) {
                self.last_guidance.distance_m = Some(dist_next.min(u64::from(u32::MAX)) as u32);
            }
            if let Some(dist_str) = msg.find_str(0x000B) {
                self.last_guidance.distance_display = non_empty_str(dist_str);
            }
            if let Some(units) = msg.find_u8(0x000C) {
                self.last_guidance.distance_units = Some(units);
            }
            self.apply_active_maneuver_selection(msg);
            if let Some(cnt) = msg.find_u16_flex(0x000E) {
                self.last_guidance.maneuver_count = Some(cnt);
            }
        }
        self.last_guidance.raw_msg_id = MSG_ROUTE_GUIDANCE_UPDATE;
        self.last_guidance.raw_param_summary = raw_param_summary;
        Iap2Event::RouteGuidance(Box::new(self.last_guidance.clone()))
    }

    fn upsert_maneuver_cache(&mut self, entry: RouteGuidanceManeuverEntry) {
        if let Some(slot) = self
            .maneuver_cache
            .iter_mut()
            .find(|e| e.index == entry.index)
        {
            *slot = entry;
            return;
        }
        if self.maneuver_cache.len() >= MAX_ROUTE_GUIDANCE_MANEUVER_CACHE
            && let Some(evict_pos) = self
                .maneuver_cache
                .iter()
                .enumerate()
                .filter(|(_, e)| Some(e.index) != self.active_maneuver.explicit_index())
                .min_by_key(|(_, e)| e.index)
                .map(|(pos, _)| pos)
                .or_else(|| (!self.maneuver_cache.is_empty()).then_some(0))
        {
            self.maneuver_cache.swap_remove(evict_pos);
        }
        self.maneuver_cache.push(entry);
    }

    pub fn handle_maneuver(&mut self, msg: &CsmMessage) -> Iap2Event {
        let raw_param_summary = msg.param_summary();
        let index = msg.find_u16_flex(0x0001).unwrap_or(0);
        let exit_info = msg.find_str(0x000C).and_then(non_empty_str);
        let exit_number = exit_info.as_deref().and_then(parse_exit_number_from_info);
        let driving_side_left = msg.find_u8(0x0008).and_then(|v| match v {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        });
        let entry = RouteGuidanceManeuverEntry {
            index,
            description: msg.find_str(0x0002).and_then(non_empty_str),
            maneuver_type: msg.find_u16_flex(0x0003),
            after_maneuver_road_name: msg.find_str(0x0004).and_then(non_empty_str),
            distance_between_m: msg
                .find_u64_flex(0x0005)
                .map(|v| v.min(u64::from(u32::MAX)) as u32),
            distance_between_display: msg.find_str(0x0006).and_then(non_empty_str),
            distance_between_units: msg.find_u8(0x0007),
            driving_side_left,
            junction_type: msg.find_u8(0x0009),
            junction_exit_angle_deg: msg.find_i16_flex(0x000B),
            exit_info,
            exit_number,
        };
        let is_active = self.active_maneuver.matches_maneuver(index);
        let mtype = entry.maneuver_type;
        if is_active && self.last_guidance.route_state != 0 {
            self.apply_maneuver_entry(&entry);
            self.upsert_maneuver_cache(entry);
            self.last_guidance.state_param_present = false;
            self.last_guidance.raw_msg_id = MSG_ROUTE_GUIDANCE_MANEUVER;
            self.last_guidance.raw_param_summary = raw_param_summary;
            Iap2Event::RouteGuidance(Box::new(self.last_guidance.clone()))
        } else {
            self.upsert_maneuver_cache(entry);
            Iap2Event::RouteGuidanceManeuverCached {
                index,
                active_index: self.active_maneuver.explicit_index(),
                maneuver_type: mtype,
                raw_param_summary,
            }
        }
    }
}
