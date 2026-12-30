// SPDX-License-Identifier: GPL-3.0-or-later
//! AirPlay `WireModesState` -> Continuity IPC `ModeStateSnapshot` mapping and notification.

use crate::cprx_life;
use crate::ipc::{
    ContinuityEvent, Entity, MainAudioModeSnapshot, ModeStateSnapshot, ScreenModeSnapshot,
    SpeechMode, SpeechState,
};
use crate::session::SharedRuntimeState;
use crate::session::telemetry::format_wire_modes_summary;
use cprx_rtsp::server::WireModesState;

pub(in crate::session) fn snapshot_from_wire_modes(
    m: &WireModesState,
    screen_accessory_override: bool,
) -> ModeStateSnapshot {
    let map_e = |v: u8| {
        if v == 1 {
            Entity::Controller
        } else {
            Entity::Accessory
        }
    };
    let map_opt_e = |v: u8| match v {
        1 => Some(Entity::Controller),
        2 => Some(Entity::Accessory),
        _ => None,
    };
    let speech = match (map_opt_e(m.speech_entity), m.speech_mode) {
        (Some(entity), 1) => Some(SpeechState {
            entity,
            mode: SpeechMode::Speaking,
        }),
        (Some(entity), 2) => Some(SpeechState {
            entity,
            mode: SpeechMode::Recognizing,
        }),
        _ => None,
    };
    let screen = if screen_accessory_override {
        ScreenModeSnapshot {
            screen_owner: Entity::Accessory,
            screen_permanent_owner: Entity::Accessory,
            screen_borrowed: false,
        }
    } else {
        ScreenModeSnapshot {
            screen_owner: map_e(m.screen_entity),
            screen_permanent_owner: map_e(m.screen_permanent),
            screen_borrowed: m.screen_entity != m.screen_permanent,
        }
    };
    ModeStateSnapshot {
        carplay_connected: true,
        screen,
        main_audio: MainAudioModeSnapshot {
            main_audio_owner: map_e(m.main_audio_entity),
            main_audio_permanent_owner: map_e(m.main_audio_permanent),
            main_audio_borrowed: m.main_audio_entity != m.main_audio_permanent,
        },
        turn_by_turn: map_opt_e(m.turn_by_turn_entity),
        phone_call: map_opt_e(m.phone_call_entity),
        speech,
        reverse_active: false,
    }
}

pub(in crate::session) fn notify_modes_changed(
    state: &SharedRuntimeState,
    m: &WireModesState,
    source: &str,
) {
    if state.record_modes_transition(m) {
        cprx_life!(
            "MODES_CHANGED",
            "dir={source} {}",
            format_wire_modes_summary(m)
        );
    }
    // Preempt AltAudioState and purge buffered Media whenever Siri speech or PhoneCall mode
    // is active (§11.2) so stale music cannot bleed onto the louder Voice/Call channel.
    let siri_or_call = m.speech_entity != 0 || m.phone_call_entity != 0;
    if let Some(mixer) = state.audio_mixer() {
        mixer.set_modes_preemption(siri_or_call);
    }
    let snapshot = snapshot_from_wire_modes(m, false);
    state
        .continuity_out
        .push(ContinuityEvent::ModesChanged { snapshot });
}
