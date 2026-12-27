// SPDX-License-Identifier: GPL-3.0-or-later
//! AirPlay CarPlay resource/app-state mode tracking (`WireModesState`) and `changeModes` plist builder.

use crate::bplist::Plist;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireModesState {
    pub screen_entity: u8,
    pub screen_permanent: u8,
    pub main_audio_entity: u8,
    pub main_audio_permanent: u8,
    pub speech_entity: u8,
    pub speech_mode: i8,
    pub phone_call_entity: u8,
    pub turn_by_turn_entity: u8,
}

impl WireModesState {
    pub fn initial() -> Self {
        Self {
            screen_entity: 1,
            screen_permanent: 1,
            main_audio_entity: 2,
            main_audio_permanent: 2,
            speech_entity: 0,
            speech_mode: -1,
            phone_call_entity: 0,
            turn_by_turn_entity: 0,
        }
    }

    pub fn update_from_plist(&mut self, params: &Plist) {
        if let Some(resources) = params.get("resources").and_then(Plist::as_array) {
            for r in resources {
                let rid = r.get("resourceID").and_then(Plist::as_u64).unwrap_or(0);
                let tt = r
                    .get("transferType")
                    .and_then(Plist::as_u64)
                    .map(|v| v as u8);
                let ent = r.get("entity").and_then(Plist::as_u64).map(|v| v as u8);
                let perm = r
                    .get("permanentEntity")
                    .and_then(Plist::as_u64)
                    .map(|v| v as u8);
                let apply_res = |e: &mut u8, p: &mut u8| {
                    if let Some(t) = tt {
                        // Inbound changeModes is from Controller (entity = 1).
                        match t {
                            1 => {
                                *e = 1;
                                *p = 1;
                            }
                            2 => {
                                *e = 2;
                                *p = 2;
                            }
                            3 => {
                                *e = 1;
                            }
                            4 => {
                                *e = *p;
                            }
                            _ => {}
                        }
                    }
                    if let Some(v) = ent {
                        *e = v;
                    }
                    if let Some(v) = perm {
                        *p = v;
                    }
                };
                match rid {
                    1 => apply_res(&mut self.screen_entity, &mut self.screen_permanent),
                    2 => apply_res(&mut self.main_audio_entity, &mut self.main_audio_permanent),
                    _ => {}
                }
            }
        }
        if let Some(states) = params.get("appStates").and_then(Plist::as_array) {
            for s in states {
                let sid = s.get("appStateID").and_then(Plist::as_u64).unwrap_or(0);
                let ent = s.get("entity").and_then(Plist::as_u64).map(|v| v as u8);
                match sid {
                    1 => {
                        if let Some(e) = ent {
                            self.speech_entity = e;
                        }
                        if let Some(sm) = s.get("speechMode").and_then(Plist::as_i64) {
                            self.speech_mode = sm as i8;
                        }
                    }
                    2 => {
                        if let Some(e) = ent {
                            self.phone_call_entity = e;
                        }
                    }
                    3 => {
                        if let Some(e) = ent {
                            self.turn_by_turn_entity = e;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn to_plist(&self) -> Plist {
        Plist::dict(vec![
            (
                "resources",
                Plist::Array(vec![
                    Plist::dict(vec![
                        ("resourceID", Plist::UInt(1)),
                        ("entity", Plist::UInt(u64::from(self.screen_entity))),
                        (
                            "permanentEntity",
                            Plist::UInt(u64::from(self.screen_permanent)),
                        ),
                    ]),
                    Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(u64::from(self.main_audio_entity))),
                        (
                            "permanentEntity",
                            Plist::UInt(u64::from(self.main_audio_permanent)),
                        ),
                    ]),
                ]),
            ),
            (
                "appStates",
                Plist::Array(vec![
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(1)),
                        ("entity", Plist::UInt(u64::from(self.speech_entity))),
                        ("speechMode", Plist::Int(i64::from(self.speech_mode))),
                    ]),
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(2)),
                        ("entity", Plist::UInt(u64::from(self.phone_call_entity))),
                    ]),
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(3)),
                        ("entity", Plist::UInt(u64::from(self.turn_by_turn_entity))),
                    ]),
                ]),
            ),
        ])
    }
}

/// Converts a high-level mode transfer request into an AirPlay `/command changeModes` plist.
/// Constraint values are exact AirPlay wire constants (`100` Anytime, `500` UserInitiated, `1000` Never).
pub fn build_change_modes_plist(
    screen_transfer: Option<(u8, u16, u16)>,
    audio_transfer: Option<(u8, u16, u16)>,
    turn_by_turn: Option<u8>,
    phone_call: Option<u8>,
    speech: Option<(u8, i8)>,
) -> Plist {
    let mut resources = Vec::new();
    if let Some((tt, tc, bc)) = screen_transfer {
        resources.push(Plist::dict(vec![
            ("resourceID", Plist::UInt(1)),
            ("transferType", Plist::UInt(u64::from(tt))),
            ("transferPriority", Plist::UInt(500)),
            ("takeConstraint", Plist::UInt(u64::from(tc))),
            ("borrowConstraint", Plist::UInt(u64::from(bc))),
        ]));
    }
    if let Some((tt, tc, bc)) = audio_transfer {
        resources.push(Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(u64::from(tt))),
            ("transferPriority", Plist::UInt(500)),
            ("takeConstraint", Plist::UInt(u64::from(tc))),
            ("borrowConstraint", Plist::UInt(u64::from(bc))),
        ]));
    }
    let mut app_states = Vec::new();
    if let Some((ent, sm)) = speech {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(1)),
            ("entity", Plist::UInt(u64::from(ent))),
            ("speechMode", Plist::Int(i64::from(sm))),
        ]));
    }
    if let Some(ent) = phone_call {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(2)),
            ("entity", Plist::UInt(u64::from(ent))),
        ]));
    }
    if let Some(ent) = turn_by_turn {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(3)),
            ("entity", Plist::UInt(u64::from(ent))),
        ]));
    }
    let mut entries = Vec::new();
    if !resources.is_empty() {
        entries.push(("resources", Plist::Array(resources)));
    }
    if !app_states.is_empty() {
        entries.push(("appStates", Plist::Array(app_states)));
    }
    Plist::dict(entries)
}
