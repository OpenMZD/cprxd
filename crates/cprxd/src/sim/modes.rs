// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulated CarPlay resource mode, call state, route guidance, and session substate transitions.

use super::ingress::SimLocationState;
use super::state::SimState;
use crate::ipc::{
    BorrowReason, CallDirection, CallStatus, CarPlayCallState, CarPlayManeuverType,
    CarPlayRouteGuidance, CarPlayRouteState, ContinuityEvent, ControlServer, Entity,
    MainAudioModeSnapshot, ModeChangeRequest, ModeStateSnapshot, ModeTransferType,
    ResourceTransfer, ScreenModeSnapshot,
};
use crate::log;
use cprx_iap2::control::LocationMask;

const DEFAULT_CALL_UUID: &str = "00000000-0000-4000-8000-000000000001";

impl SimState {
    pub(super) fn base_modes(connected: bool, audio_output_ready: bool) -> ModeStateSnapshot {
        let screen_owner = if connected {
            Entity::Controller
        } else {
            Entity::Accessory
        };
        let (audio_owner, audio_perm, audio_borrowed) = if connected {
            if audio_output_ready {
                (Entity::Controller, Entity::Controller, false)
            } else {
                (Entity::Accessory, Entity::Controller, true)
            }
        } else {
            (Entity::Accessory, Entity::Accessory, false)
        };
        ModeStateSnapshot {
            carplay_connected: connected,
            screen: ScreenModeSnapshot {
                screen_owner,
                screen_permanent_owner: screen_owner,
                screen_borrowed: false,
            },
            main_audio: MainAudioModeSnapshot {
                main_audio_owner: audio_owner,
                main_audio_permanent_owner: audio_perm,
                main_audio_borrowed: audio_borrowed,
            },
            turn_by_turn: None,
            phone_call: None,
            speech: None,
            reverse_active: false,
        }
    }

    pub(super) fn idle_call() -> CarPlayCallState {
        CarPlayCallState {
            status: CallStatus::Idle,
            call_uuid: None,
            display_name: None,
            started_mono_ms: None,
            direction: None,
            muted: false,
        }
    }

    pub(super) fn empty_guidance(
        route_state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
    ) -> CarPlayRouteGuidance {
        CarPlayRouteGuidance {
            route_state,
            maneuver,
            distance_to_maneuver_m: None,
            distance_units: None,
            road_name: None,
            current_road_name: None,
            destination_name: None,
            speed_limit_kph: None,
            eta_seconds: None,
            distance_display: None,
            maneuver_state: None,
            driving_side_left: None,
            junction_type: None,
            junction_exit_angle_deg: None,
            maneuver_raw_code: None,
        }
    }

    pub(super) fn emit_modes(&self, server: &mut ControlServer) {
        self.emit(
            server,
            ContinuityEvent::ModesChanged {
                snapshot: self.modes.clone(),
            },
        );
    }

    pub(super) fn clear_session_substates(&mut self, server: &mut ControlServer) {
        if self.audio.alt_audio_active {
            self.audio.alt_audio_active = false;
            self.emit(server, ContinuityEvent::AltAudioState { active: false });
        }
        if self.call.status != CallStatus::Idle {
            self.call = Self::idle_call();
            self.emit(
                server,
                ContinuityEvent::CallState {
                    call: self.call.clone(),
                },
            );
        }
        if self.guidance.take().is_some() {
            self.emit(
                server,
                ContinuityEvent::RouteGuidance {
                    guidance: Self::empty_guidance(
                        CarPlayRouteState::NotSet,
                        CarPlayManeuverType::NoTurn,
                    ),
                },
            );
        }
        if self.location.reset_and_was_active() {
            self.emit(
                server,
                SimLocationState::location_event(false, LocationMask::default()),
            );
        }
    }

    fn apply_resource_transfer(
        owner: &mut Entity,
        perm: &mut Entity,
        borrowed: &mut bool,
        tr: ResourceTransfer,
    ) {
        match tr.transfer {
            ModeTransferType::Take => {
                *owner = tr.entity;
                *perm = tr.entity;
                *borrowed = false;
            }
            ModeTransferType::Borrow => {
                *owner = tr.entity;
                *borrowed = *owner != *perm;
            }
            ModeTransferType::Unborrow => {
                *owner = *perm;
                *borrowed = false;
            }
        }
    }

    pub(super) fn apply_mode_change(&mut self, req: &ModeChangeRequest) {
        if let Some(tr) = req.screen {
            Self::apply_resource_transfer(
                &mut self.modes.screen.screen_owner,
                &mut self.modes.screen.screen_permanent_owner,
                &mut self.modes.screen.screen_borrowed,
                tr,
            );
            self.modes.reverse_active = tr.transfer == ModeTransferType::Borrow
                && tr.reason == Some(BorrowReason::ReverseCamera);
        }
        if let Some(tr) = req.main_audio {
            if !self.audio.output_ready {
                let perm =
                    if tr.transfer == ModeTransferType::Take && tr.entity == Entity::Accessory {
                        Entity::Accessory
                    } else {
                        self.modes.main_audio.main_audio_permanent_owner
                    };
                self.modes.main_audio = MainAudioModeSnapshot {
                    main_audio_owner: Entity::Accessory,
                    main_audio_permanent_owner: perm,
                    main_audio_borrowed: perm != Entity::Accessory,
                };
            } else {
                Self::apply_resource_transfer(
                    &mut self.modes.main_audio.main_audio_owner,
                    &mut self.modes.main_audio.main_audio_permanent_owner,
                    &mut self.modes.main_audio.main_audio_borrowed,
                    tr,
                );
            }
        }
        if let Some(tbt) = req.turn_by_turn {
            self.modes.turn_by_turn = tbt;
        }
        if let Some(call) = req.phone_call {
            self.modes.phone_call = call;
        }
        if let Some(sp) = req.speech {
            self.modes.speech = sp;
        }
    }

    pub(super) fn set_call(
        &mut self,
        server: &mut ControlServer,
        status: CallStatus,
        caller: Option<String>,
    ) {
        self.call = if status == CallStatus::Idle {
            Self::idle_call()
        } else {
            CarPlayCallState {
                status,
                call_uuid: Some(DEFAULT_CALL_UUID.into()),
                display_name: caller.or_else(|| self.call.display_name.clone()),
                started_mono_ms: if status == CallStatus::Active {
                    Some(self.call.started_mono_ms.unwrap_or_else(log::mono_ms))
                } else {
                    None
                },
                direction: Some(match status {
                    CallStatus::Dialing => CallDirection::Outgoing,
                    CallStatus::Incoming => CallDirection::Incoming,
                    CallStatus::Active
                    | CallStatus::Holding
                    | CallStatus::Disconnecting
                    | CallStatus::Idle => self.call.direction.unwrap_or(CallDirection::Incoming),
                }),
                muted: false,
            }
        };
        self.modes.phone_call = if status == CallStatus::Idle {
            None
        } else {
            Some(Entity::Controller)
        };
        self.emit(
            server,
            ContinuityEvent::CallState {
                call: self.call.clone(),
            },
        );
        self.emit_modes(server);
    }
}
