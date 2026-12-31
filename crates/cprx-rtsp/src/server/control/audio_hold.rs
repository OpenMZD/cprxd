// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialized `MainAudio` withholding (`!audio_output_ready`) and host/inbound `changeModes`
//! coordination on [`ActiveSessionControl`].

use super::{ActiveSessionControl, ActiveSessionInner};
use crate::bplist::Plist;
use crate::events::{EventPriority, ReverseEventSender};
use crate::rtsp_wire::SessionStopSignal;
use crate::server::modes::{
    MAIN_AUDIO_BORROW_NEVER, MAIN_AUDIO_TAKE_NEVER, MainAudioRetakeDecision, WireModesState,
    build_change_modes_plist, build_main_audio_borrow_never_plist, build_main_audio_unborrow_plist,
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
    /// `GET /info` already established iOS's `MainAudio` `Borrow(Never)` (refcount = 1), so
    /// `RECORD` arms local tracking without sending a duplicate wire `Borrow`.
    HeldFromInfo,
    BorrowNeverSent,
    BorrowNeverDropped,
    UnborrowSent,
    UnborrowDropped,
}

impl AudioReadyWireAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::HeldFromInfo => "hold_main_audio_from_info",
            Self::BorrowNeverSent => "borrow_main_audio_never",
            Self::BorrowNeverDropped => "borrow_main_audio_never_dropped",
            Self::UnborrowSent => "unborrow_main_audio",
            Self::UnborrowDropped => "unborrow_main_audio_dropped",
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
    /// back to Accessory (`entity = 2`) on a live session.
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
    ReborrowSent { attempt: u8 },
    ReborrowDropped { attempt: u8 },
    ReborrowCooldown,
    ReborrowBudgetExhausted,
}

pub(in crate::server) struct InboundModesOutcome {
    pub(in crate::server) prev_speech: bool,
    pub(in crate::server) snap: WireModesState,
    pub(in crate::server) action: InboundMainAudioAction,
}

impl ActiveSessionControl {
    /// Synchronizes `audio_output_ready` and, on a live session, atomically transmits the
    /// matching reverse `changeModes` (`Borrow unborrowConstraint=Never` on `false`, bare
    /// `Unborrow` on `true`) serialized against `RECORD`, inbound `modesChanged`, and host
    /// `ChangeModes`.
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
                if !ready {
                    if !active.main_audio_hold.is_borrowed_hold_active() {
                        wire_action = send_borrow_never(active.event_tx.as_ref());
                        if wire_action == AudioReadyWireAction::BorrowNeverSent {
                            active.main_audio_hold.arm_borrowed();
                            updated_modes = clamp_modes_main_audio_borrowed(&active.modes);
                        }
                    }
                } else if changed || active.main_audio_hold.is_borrowed_hold_active() {
                    let depth = active.main_audio_hold.borrow_depth().max(1);
                    let (sent_count, all_sent) = send_unborrow_n(active.event_tx.as_ref(), depth);
                    if all_sent {
                        active.main_audio_hold.reset();
                        wire_action = AudioReadyWireAction::UnborrowSent;
                    } else {
                        active.main_audio_hold.consume_unborrows(sent_count);
                        wire_action = AudioReadyWireAction::UnborrowDropped;
                    }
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
    /// While `!audio_output_ready`, any `audio` transfer is clamped so host mode changes cannot
    /// weaken the hold or grant Controller `MainAudio`: explicit Accessory `Take` (`1`, e.g. native
    /// FM Radio) clamps to `Take(Never/Never)` preserving `perm=acc`, while `Untake`/`Borrow`/`Unborrow`
    /// clamp to `Borrow(unborrowConstraint=Never)` preserving `perm`.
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
        let mut main_audio_clamped = false;
        let mut sending_new_borrow = false;
        let mut sending_take_never = false;
        let eff_audio = if !audio_ready && let Some(req_audio) = audio {
            if req_audio.0 == 1 {
                main_audio_clamped = req_audio != MAIN_AUDIO_TAKE_NEVER;
                sending_take_never = true;
                Some(MAIN_AUDIO_TAKE_NEVER)
            } else {
                main_audio_clamped = req_audio != MAIN_AUDIO_BORROW_NEVER;
                if active.main_audio_hold.is_borrowed_hold_active() {
                    // iOS already holds an active `Borrow(Never)` refcount; suppress duplicate
                    // wire `Borrow` so refcount stays balanced for `Unborrow` on `ready = true`.
                    None
                } else {
                    sending_new_borrow = true;
                    Some(MAIN_AUDIO_BORROW_NEVER)
                }
            }
        } else {
            audio
        };

        let has_wire_payload = screen.is_some()
            || eff_audio.is_some()
            || turn_by_turn.is_some()
            || phone_call.is_some()
            || speech.is_some();
        let sent = if has_wire_payload {
            let pl = build_change_modes_plist(screen, eff_audio, turn_by_turn, phone_call, speech);
            tx.send_command("changeModes", pl, EventPriority::Control)
        } else {
            !tx.is_closed()
        };
        if sent && sending_new_borrow {
            active.main_audio_hold.arm_borrowed();
        }
        let updated_modes = if sent && !audio_ready && audio.is_some() {
            if sending_take_never {
                clamp_modes_main_audio_permanent_accessory(&active.modes)
            } else {
                clamp_modes_main_audio_borrowed(&active.modes)
            }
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

    /// Marks the active session live at `RECORD 200 OK`, arming `MainAudio` borrow tracking
    /// (`borrow_depth = 1`) from `GET /info` without double-borrowing when `info_advertised_audio_unready`
    /// is set, sending one proactive reverse `Borrow(Never)` when `!audio_output_ready` and `/info`
    /// did not already borrow, or releasing bare `Unborrow` if `/info` advertised `AccessoryBorrowNever`
    /// before `audio_output_ready` flipped to `true` prior to `RECORD`.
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
                    if info_advertised_audio_unready {
                        // `GET /info` already established iOS's `MainAudio` `Borrow(Never)`
                        // (refcount = 1, `entity = 2, permanentEntity = 1`). Sending a second
                        // `Borrow` here would push iOS's borrow refcount to 2 and leave `MainAudio`
                        // stuck borrowed after a single `Unborrow` on `audio_output_ready = true`.
                        active.main_audio_hold.arm_from_info();
                        let snap = {
                            let mut m = active.modes.lock().unwrap_or_else(|e| e.into_inner());
                            m.main_audio_entity = 2;
                            m.main_audio_permanent = 1;
                            m.clone()
                        };
                        return (Some(AudioReadyWireAction::HeldFromInfo), snap);
                    }
                    let action = send_borrow_never(active.event_tx.as_ref());
                    let snap = if action == AudioReadyWireAction::BorrowNeverSent {
                        active.main_audio_hold.arm_borrowed();
                        let mut m = active.modes.lock().unwrap_or_else(|e| e.into_inner());
                        m.main_audio_entity = 2;
                        m.main_audio_permanent = 1;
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
                if info_advertised_audio_unready {
                    let action = send_unborrow(active.event_tx.as_ref());
                    if action == AudioReadyWireAction::UnborrowSent {
                        active.main_audio_hold.reset();
                    } else {
                        active.main_audio_hold.arm_from_info();
                    }
                    let snap = active
                        .modes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    return (Some(action), snap);
                }
                active.main_audio_hold.reset();
                let snap = active
                    .modes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                return (None, snap);
            }
        }
        let snap = modes_arc.lock().unwrap_or_else(|e| e.into_inner()).clone();
        (None, snap)
    }

    /// Atomically applies an inbound `POST /command` `modesChanged` or `changeModes` update under
    /// `ActiveSessionControl`, enforcing `MainAudio` borrowing and bounded reactive re-borrows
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
        let prev_perm = m.main_audio_permanent;
        m.update_from_plist(params);

        let mut action = InboundMainAudioAction::None;
        if !audio_ready && touches_audio {
            if is_change_modes {
                m.main_audio_entity = 2;
                m.main_audio_permanent = if prev_perm == 2 { 2 } else { 1 };
                if params_requests_main_audio_for_controller(params) {
                    action = InboundMainAudioAction::HeldChangeModes;
                }
            } else if m.main_audio_entity == 1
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

fn clamp_modes_main_audio_borrowed(modes: &Arc<Mutex<WireModesState>>) -> Option<WireModesState> {
    let mut m = modes.lock().unwrap_or_else(|e| e.into_inner());
    let changed = m.main_audio_entity != 2;
    m.main_audio_entity = 2;
    changed.then(|| m.clone())
}

fn clamp_modes_main_audio_permanent_accessory(
    modes: &Arc<Mutex<WireModesState>>,
) -> Option<WireModesState> {
    let mut m = modes.lock().unwrap_or_else(|e| e.into_inner());
    let changed = m.main_audio_entity != 2 || m.main_audio_permanent != 2;
    m.main_audio_entity = 2;
    m.main_audio_permanent = 2;
    changed.then(|| m.clone())
}

fn send_borrow_never(event_tx: Option<&ReverseEventSender>) -> AudioReadyWireAction {
    if let Some(tx) = event_tx
        && tx.send_command(
            "changeModes",
            build_main_audio_borrow_never_plist(),
            EventPriority::Control,
        )
    {
        AudioReadyWireAction::BorrowNeverSent
    } else {
        AudioReadyWireAction::BorrowNeverDropped
    }
}

fn send_unborrow(event_tx: Option<&ReverseEventSender>) -> AudioReadyWireAction {
    if send_unborrow_n(event_tx, 1).1 {
        AudioReadyWireAction::UnborrowSent
    } else {
        AudioReadyWireAction::UnborrowDropped
    }
}

fn send_unborrow_n(event_tx: Option<&ReverseEventSender>, count: u8) -> (u8, bool) {
    let Some(tx) = event_tx else {
        return (0, false);
    };
    let mut sent = 0u8;
    for _ in 0..count {
        if tx.send_command(
            "changeModes",
            build_main_audio_unborrow_plist(),
            EventPriority::Control,
        ) {
            sent = sent.saturating_add(1);
        } else {
            return (sent, false);
        }
    }
    (sent, true)
}

fn handle_unready_controller_assert(
    active: &mut ActiveSessionInner,
    modes: &mut WireModesState,
    now: Instant,
) -> InboundMainAudioAction {
    match active.main_audio_hold.on_controller_assert(now) {
        MainAudioRetakeDecision::SendRetake { attempt } => {
            if matches!(
                send_borrow_never(active.event_tx.as_ref()),
                AudioReadyWireAction::BorrowNeverSent
            ) {
                active.main_audio_hold.record_reborrow_sent();
                modes.main_audio_entity = 2;
                InboundMainAudioAction::ReborrowSent { attempt }
            } else {
                InboundMainAudioAction::ReborrowDropped { attempt }
            }
        }
        MainAudioRetakeDecision::CooldownSuppressed => {
            modes.main_audio_entity = 2;
            InboundMainAudioAction::ReborrowCooldown
        }
        MainAudioRetakeDecision::BudgetExhausted => InboundMainAudioAction::ReborrowBudgetExhausted,
    }
}
