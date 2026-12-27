// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed `BtHandoffPhase` state machine for Bluetooth iAP2 `0x4154`/`0x4155` active-call
//! deferral of `0x5703 WiFiConfigurationInformation`.

use super::{BT_CALL_PROBE_TIMEOUT, MAX_TRACKED_BT_CALLS, is_call_state_active};
use std::mem;
use std::time::Instant;

/// Tracks active phone calls reported via iAP2 `0x4155 CallStateUpdate` during Bluetooth bootstrap.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BtCallTracker {
    active_uuids: Vec<String>,
    anon_active: bool,
}

impl BtCallTracker {
    pub fn is_active(&self) -> bool {
        !self.active_uuids.is_empty() || self.anon_active
    }

    pub fn active_uuids(&self) -> &[String] {
        &self.active_uuids
    }

    pub fn update(&mut self, call_uuid: Option<&str>, status: u8) -> bool {
        let call_is_active = is_call_state_active(status);
        if let Some(uuid) = call_uuid.filter(|u| !u.is_empty()) {
            if call_is_active {
                if !self.active_uuids.iter().any(|u| u == uuid) {
                    if self.active_uuids.len() >= MAX_TRACKED_BT_CALLS {
                        self.active_uuids.remove(0);
                    }
                    self.active_uuids.push(uuid.to_string());
                }
            } else {
                self.active_uuids.retain(|u| u != uuid);
            }
        } else {
            self.anon_active = call_is_active;
        }
        self.is_active()
    }
}

/// Decision returned by [`BtHandoffPhase::on_wifi_config_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WifiRequestAction {
    EmitHandoff,
    Deferred { call_active: bool },
    AlreadyDeferred,
}

/// Decision returned by [`BtHandoffPhase::on_call_state_update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallUpdateAction {
    /// Late or unsolicited `0x4155` while monitoring is inactive -> drop silently.
    Ignored,
    /// Monitoring without an active deferred handoff (or still waiting on an active call).
    ReportActivity {
        active: bool,
        upgraded_to_active_call_deferral: bool,
    },
    /// Deferred handoff can now be flushed (`!any_active || audio_output_ready`).
    ReleaseDeferredHandoff,
}

/// Typed state machine for Bluetooth bootstrap call-state monitoring and `0x5703` Wi-Fi deferral.
///
/// Replaces scattered boolean flags (`bt_call_updates_started`, `bt_call_state_seen`,
/// `bt_call_active`, `bt_anon_call_active`, `wifi_handoff_deferred`) with mutually exclusive
/// phases so late in-flight `0x4155` frames cannot latch active-call state after `0x5703`/`0x4156`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum BtHandoffPhase {
    /// `0x4154 StartCallStateUpdates` is not active (either never started, non-BT transport,
    /// audio already ready, or `0x5703` + `0x4156` already emitted).
    #[default]
    Inactive,
    /// `0x4154` active prior to receiving `0x5702 RequestWiFiConfig`.
    Monitoring {
        seen_snapshot: bool,
        calls: BtCallTracker,
    },
    /// `0x5702` arrived before any `0x4155` snapshot; holding `0x5703` up to `BT_CALL_PROBE_TIMEOUT`.
    DeferredProbe {
        since: Instant,
        calls: BtCallTracker,
    },
    /// `0x5702` deferred because one or more phone calls are active while audio output is off.
    DeferredActiveCall { calls: BtCallTracker },
}

impl BtHandoffPhase {
    pub fn is_monitoring(&self) -> bool {
        !matches!(self, Self::Inactive)
    }

    pub fn is_deferred(&self) -> bool {
        matches!(
            self,
            Self::DeferredProbe { .. } | Self::DeferredActiveCall { .. }
        )
    }

    pub fn is_call_active(&self) -> bool {
        match self {
            Self::Inactive => false,
            Self::Monitoring { calls, .. }
            | Self::DeferredProbe { calls, .. }
            | Self::DeferredActiveCall { calls } => calls.is_active(),
        }
    }

    pub fn start_monitoring(&mut self) {
        if matches!(self, Self::Inactive) {
            *self = Self::Monitoring {
                seen_snapshot: false,
                calls: BtCallTracker::default(),
            };
        }
    }

    /// Transitions to [`Self::Inactive`] when `0x5703` is emitted; returns `true` iff `0x4156`
    /// (`StopCallStateUpdates`) must be sent.
    pub fn finish_handoff(&mut self) -> bool {
        let was_monitoring = self.is_monitoring();
        *self = Self::Inactive;
        was_monitoring
    }

    pub fn should_release_deferred(&self, audio_output_ready: bool, now: Instant) -> bool {
        match self {
            Self::Inactive | Self::Monitoring { .. } => false,
            Self::DeferredProbe { since, .. } => {
                audio_output_ready || now.saturating_duration_since(*since) >= BT_CALL_PROBE_TIMEOUT
            }
            Self::DeferredActiveCall { .. } => audio_output_ready,
        }
    }

    pub(super) fn on_wifi_config_request(&mut self, now: Instant) -> WifiRequestAction {
        match self {
            Self::Inactive => WifiRequestAction::EmitHandoff,
            Self::Monitoring {
                seen_snapshot,
                calls,
            } => {
                if calls.is_active() {
                    let calls = mem::take(calls);
                    *self = Self::DeferredActiveCall { calls };
                    WifiRequestAction::Deferred { call_active: true }
                } else if !*seen_snapshot {
                    let calls = mem::take(calls);
                    *self = Self::DeferredProbe { since: now, calls };
                    WifiRequestAction::Deferred { call_active: false }
                } else {
                    WifiRequestAction::EmitHandoff
                }
            }
            Self::DeferredProbe { .. } | Self::DeferredActiveCall { .. } => {
                WifiRequestAction::AlreadyDeferred
            }
        }
    }

    pub(super) fn on_call_state_update(
        &mut self,
        call_uuid: Option<&str>,
        status: u8,
        audio_output_ready: bool,
    ) -> CallUpdateAction {
        match self {
            Self::Inactive => CallUpdateAction::Ignored,
            Self::Monitoring {
                seen_snapshot,
                calls,
            } => {
                *seen_snapshot = true;
                let active = calls.update(call_uuid, status);
                CallUpdateAction::ReportActivity {
                    active,
                    upgraded_to_active_call_deferral: false,
                }
            }
            Self::DeferredProbe { calls, .. } => {
                let any_active = calls.update(call_uuid, status);
                if !any_active || audio_output_ready {
                    CallUpdateAction::ReleaseDeferredHandoff
                } else {
                    let calls = mem::take(calls);
                    *self = Self::DeferredActiveCall { calls };
                    CallUpdateAction::ReportActivity {
                        active: true,
                        upgraded_to_active_call_deferral: true,
                    }
                }
            }
            Self::DeferredActiveCall { calls } => {
                let any_active = calls.update(call_uuid, status);
                if !any_active || audio_output_ready {
                    CallUpdateAction::ReleaseDeferredHandoff
                } else {
                    CallUpdateAction::ReportActivity {
                        active: true,
                        upgraded_to_active_call_deferral: false,
                    }
                }
            }
        }
    }
}
