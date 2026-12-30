// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialized `MainAudio` withholding (`!audio_output_ready`) and host/inbound `changeModes`
//! coordination on [`ActiveSessionControl`].

use super::{ActiveSessionControl, ActiveSessionInner};
use crate::bplist::Plist;
use crate::events::{EventPriority, ReverseEventSender};
use crate::rtsp_wire::SessionStopSignal;
use crate::server::modes::{
    MAIN_AUDIO_TAKE_NEVER, MainAudioRetakeDecision, WireModesState, build_change_modes_plist,
    build_main_audio_take_never_plist, build_main_audio_untake_anytime_plist,
    params_requests_main_audio_for_controller, params_updates_main_audio_resource,
};
use crate::timesync::TimeSyncBoostHandle;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Reverse-channel `MainAudio` wire action emitted by an `audio_output_ready` transition
/// or initial `RECORD` live transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioReadyWireAction {
    None,
    TakeNeverSent,
    TakeNeverDropped,
    UntakeAnytimeSent,
    UntakeAnytimeDropped,
}

impl AudioReadyWireAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TakeNeverSent => "take_main_audio_never",
            Self::TakeNeverDropped => "take_main_audio_never_dropped",
            Self::UntakeAnytimeSent => "untake_main_audio_anytime",
            Self::UntakeAnytimeDropped => "untake_main_audio_anytime_dropped",
        }
    }
}

/// Result of synchronizing `audio_output_ready` into [`ActiveSessionControl`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioOutputReadyTransition {
    pub changed: bool,
    pub ready: bool,
    pub wire_action: AudioReadyWireAction,
    /// Updated `WireModesState` snapshot when `ready = false` clamped Controller `MainAudio`
    /// back to Accessory (`2/2`) on a live session.
    pub updated_modes: Option<WireModesState>,
}

/// Result of sending a host-initiated `ContinuityCommand::ChangeModes` through [`ActiveSessionControl`].
#[derive(Clone)]
pub struct HostChangeModesOutcome {
    pub has_session: bool,
    pub sent: bool,
    pub main_audio_clamped: bool,
    pub timesync_boost: Option<TimeSyncBoostHandle>,
    pub updated_modes: Option<WireModesState>,
}

impl HostChangeModesOutcome {
    fn no_session() -> Self {
        Self {
            has_session: false,
            sent: false,
            main_audio_clamped: false,
            timesync_boost: None,
            updated_modes: None,
        }
    }
}

/// Outcome of applying an inbound peer `modesChanged` or `changeModes` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::server) enum InboundMainAudioAction {
    None,
    HeldChangeModes,
    RetakeSent { attempt: u8 },
    RetakeDropped { attempt: u8 },
    RetakeCooldown,
    RetakeBudgetExhausted,
}

pub(in crate::server) struct InboundModesOutcome {
    pub(in crate::server) prev_speech: bool,
    pub(in crate::server) snap: WireModesState,
    pub(in crate::server) action: InboundMainAudioAction,
}

impl ActiveSessionControl {
    /// Synchronizes `audio_output_ready` and, on a live session, atomically transmits the
    /// matching reverse `changeModes` (`Take Never/Never` on `false`, `Untake Anytime/Anytime`
    /// on `true`) serialized against `RECORD`, inbound `modesChanged`, and host `ChangeModes`.
    pub fn sync_audio_output_ready(&self, ready: bool) -> AudioOutputReadyTransition {
        let Ok(mut st) = self.inner.lock() else {
            return AudioOutputReadyTransition {
                changed: false,
                ready,
                wire_action: AudioReadyWireAction::None,
                updated_modes: None,
            };
        };
        let prev = st.audio_output_ready;
        st.audio_output_ready = ready;
        let changed = prev != ready;

        let mut wire_action = AudioReadyWireAction::None;
        let mut updated_modes = None;

        if let Some(ref mut active) = st.active {
            if !active.stop.is_stopped() && active.live {
                if !ready && (changed || !active.main_audio_hold.is_never_lock_armed()) {
                    wire_action = send_take_never(active.event_tx.as_ref());
                    if wire_action == AudioReadyWireAction::TakeNeverSent {
                        active.main_audio_hold.arm_never_lock();
                        updated_modes = clamp_modes_main_audio_accessory(&active.modes);
                    }
                } else if ready && (changed || active.main_audio_hold.is_never_lock_armed()) {
                    active.main_audio_hold.reset();
                    wire_action = send_untake_anytime(active.event_tx.as_ref());
                }
            } else if changed {
                active.main_audio_hold.reset();
            }
        }

        AudioOutputReadyTransition {
            changed,
            ready,
            wire_action,
            updated_modes,
        }
    }

    /// Sends a host-initiated `POST /command changeModes` over the active Reverse Event channel.
    /// While `!audio_output_ready`, any `audio` transfer is clamped to Accessory `Take(Never/Never)`
    /// so host mode changes cannot weaken the hold or grant Controller `MainAudio`.
    pub fn send_host_change_modes(
        &self,
        screen: Option<(u8, u16, u16)>,
        audio: Option<(u8, u16, u16)>,
        turn_by_turn: Option<u8>,
        phone_call: Option<u8>,
        speech: Option<(u8, i8)>,
    ) -> HostChangeModesOutcome {
        let Ok(mut st) = self.inner.lock() else {
            return HostChangeModesOutcome::no_session();
        };
        let audio_ready = st.audio_output_ready;
        let Some(ref mut active) = st.active else {
            return HostChangeModesOutcome::no_session();
        };
        if active.stop.is_stopped() {
            return HostChangeModesOutcome::no_session();
        }
        let Some(ref tx) = active.event_tx else {
            return HostChangeModesOutcome::no_session();
        };
        let (eff_audio, main_audio_clamped) = if !audio_ready && let Some(req_audio) = audio {
            (
                Some(MAIN_AUDIO_TAKE_NEVER),
                req_audio != MAIN_AUDIO_TAKE_NEVER,
            )
        } else {
            (audio, false)
        };
        let pl = build_change_modes_plist(screen, eff_audio, turn_by_turn, phone_call, speech);
        let sent = tx.send_command("changeModes", pl, EventPriority::Control);
        let updated_modes = if sent && !audio_ready && audio.is_some() {
            clamp_modes_main_audio_accessory(&active.modes)
        } else {
            None
        };
        HostChangeModesOutcome {
            has_session: true,
            sent,
            main_audio_clamped,
            timesync_boost: active.timesync_boost.clone(),
            updated_modes,
        }
    }

    /// Marks the active session live at `RECORD 200 OK`, arming proactive reverse
    /// `MainAudio Take(Never)` when `!audio_output_ready`, or proactively releasing
    /// `Untake(Anytime)` if `GET /info` advertised `AccessoryNever` before `audio_output_ready`
    /// flipped to `true` prior to `RECORD`.
    pub(in crate::server) fn on_session_record_live(
        &self,
        stop: &Arc<SessionStopSignal>,
        modes_arc: &Arc<Mutex<WireModesState>>,
        info_advertised_audio_unready: bool,
    ) -> (Option<AudioReadyWireAction>, WireModesState) {
        if let Ok(mut st) = self.inner.lock() {
            let audio_ready = st.audio_output_ready;
            if let Some(ref mut active) = st.active
                && Arc::ptr_eq(&active.stop, stop)
                && !active.stop.is_stopped()
            {
                active.live = true;
                if !audio_ready {
                    let action = send_take_never(active.event_tx.as_ref());
                    let snap = if action == AudioReadyWireAction::TakeNeverSent {
                        active.main_audio_hold.arm_never_lock();
                        let mut m = active.modes.lock().unwrap_or_else(|e| e.into_inner());
                        m.main_audio_entity = 2;
                        m.main_audio_permanent = 2;
                        m.clone()
                    } else {
                        active
                            .modes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                    };
                    return (Some(action), snap);
                }
                active.main_audio_hold.reset();
                let action = info_advertised_audio_unready
                    .then(|| send_untake_anytime(active.event_tx.as_ref()));
                let snap = active
                    .modes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                return (action, snap);
            }
        }
        let snap = modes_arc.lock().unwrap_or_else(|e| e.into_inner()).clone();
        (None, snap)
    }

    /// Atomically applies an inbound `POST /command` `modesChanged` or `changeModes` update under
    /// `ActiveSessionControl`, enforcing `MainAudio` withholding and bounded reactive re-takes
    /// when `!audio_output_ready`.
    pub(in crate::server) fn apply_inbound_modes_command(
        &self,
        stop: &Arc<SessionStopSignal>,
        modes_arc: &Arc<Mutex<WireModesState>>,
        params: &Plist,
        is_change_modes: bool,
        now: Instant,
    ) -> InboundModesOutcome {
        let Ok(mut st) = self.inner.lock() else {
            let mut m = modes_arc.lock().unwrap_or_else(|e| e.into_inner());
            let prev_speech = m.speech_entity != 0;
            m.update_from_plist(params);
            return InboundModesOutcome {
                prev_speech,
                snap: m.clone(),
                action: InboundMainAudioAction::None,
            };
        };
        let audio_ready = st.audio_output_ready;
        let touches_audio = params_updates_main_audio_resource(params);
        let mut m = modes_arc.lock().unwrap_or_else(|e| e.into_inner());
        let prev_speech = m.speech_entity != 0;
        m.update_from_plist(params);

        let mut action = InboundMainAudioAction::None;
        if !audio_ready && touches_audio {
            if is_change_modes {
                m.main_audio_entity = 2;
                m.main_audio_permanent = 2;
                if params_requests_main_audio_for_controller(params) {
                    action = InboundMainAudioAction::HeldChangeModes;
                }
            } else if (m.main_audio_entity == 1 || m.main_audio_permanent == 1)
                && let Some(ref mut active) = st.active
                && Arc::ptr_eq(&active.stop, stop)
                && !active.stop.is_stopped()
            {
                action = handle_unready_controller_assert(active, &mut m, now);
            }
        }
        InboundModesOutcome {
            prev_speech,
            snap: m.clone(),
            action,
        }
    }
}

fn clamp_modes_main_audio_accessory(modes: &Arc<Mutex<WireModesState>>) -> Option<WireModesState> {
    let mut m = modes.lock().unwrap_or_else(|e| e.into_inner());
    let changed = m.main_audio_entity != 2 || m.main_audio_permanent != 2;
    m.main_audio_entity = 2;
    m.main_audio_permanent = 2;
    changed.then(|| m.clone())
}

fn send_take_never(event_tx: Option<&ReverseEventSender>) -> AudioReadyWireAction {
    if let Some(tx) = event_tx
        && tx.send_command(
            "changeModes",
            build_main_audio_take_never_plist(),
            EventPriority::Control,
        )
    {
        AudioReadyWireAction::TakeNeverSent
    } else {
        AudioReadyWireAction::TakeNeverDropped
    }
}

fn send_untake_anytime(event_tx: Option<&ReverseEventSender>) -> AudioReadyWireAction {
    if let Some(tx) = event_tx
        && tx.send_command(
            "changeModes",
            build_main_audio_untake_anytime_plist(),
            EventPriority::Control,
        )
    {
        AudioReadyWireAction::UntakeAnytimeSent
    } else {
        AudioReadyWireAction::UntakeAnytimeDropped
    }
}

fn handle_unready_controller_assert(
    active: &mut ActiveSessionInner,
    modes: &mut WireModesState,
    now: Instant,
) -> InboundMainAudioAction {
    match active.main_audio_hold.on_controller_assert(now) {
        MainAudioRetakeDecision::SendRetake { attempt } => {
            if matches!(
                send_take_never(active.event_tx.as_ref()),
                AudioReadyWireAction::TakeNeverSent
            ) {
                modes.main_audio_entity = 2;
                modes.main_audio_permanent = 2;
                InboundMainAudioAction::RetakeSent { attempt }
            } else {
                InboundMainAudioAction::RetakeDropped { attempt }
            }
        }
        MainAudioRetakeDecision::CooldownSuppressed => {
            modes.main_audio_entity = 2;
            modes.main_audio_permanent = 2;
            InboundMainAudioAction::RetakeCooldown
        }
        MainAudioRetakeDecision::BudgetExhausted => InboundMainAudioAction::RetakeBudgetExhausted,
    }
}
