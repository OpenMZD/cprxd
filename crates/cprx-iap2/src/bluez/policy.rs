// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed adapter pairing-window (`AdapterPairingState`) and paging-pause (`PagingPause`) machines.

use super::hold::BtHoldPolicy;
use crate::bt_cache::parse_mac;
use std::time::{Duration, Instant};

fn normalize_valid_mac(mac: Option<&str>) -> Option<String> {
    mac.map(str::to_ascii_uppercase)
        .filter(|m| parse_mac(m).is_some())
}

/// Typed state machine for external BlueZ `Adapter1.Discoverable` / `Pairable` pairing windows.
///
/// Prevents stock BlueZ boot (`Discoverable=false, Pairable=true`) from false-triggering a
/// pairing window, while cleanly modeling post-SSP handoff grace where `Discoverable` turns
/// `false` while `Pairable` remains `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterPairingState {
    /// No pairing window active (`Discoverable=false`). Tracks `pairable` so stock BlueZ boot
    /// stays idle until an explicit `Discoverable=true` edge.
    Idle { pairable: bool },
    /// Adapter is actively `Discoverable=true`.
    Discoverable { pairable: bool },
    /// Post-SSP handoff grace: `Discoverable` turned `false` while `Pairable` remained `true`.
    PostSspGrace,
}

impl Default for AdapterPairingState {
    fn default() -> Self {
        Self::Idle { pairable: false }
    }
}

/// Tracks BlueZ `Adapter1.Discoverable` / `Pairable` transitions via [`AdapterPairingState`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AdapterPairingTracker {
    state: AdapterPairingState,
}

impl AdapterPairingTracker {
    pub fn new(initial_discoverable: bool, initial_pairable: bool) -> Self {
        let state = if initial_discoverable {
            AdapterPairingState::Discoverable {
                pairable: initial_pairable,
            }
        } else {
            AdapterPairingState::Idle {
                pairable: initial_pairable,
            }
        };
        Self { state }
    }

    pub fn state(&self) -> AdapterPairingState {
        self.state
    }

    pub fn is_active(&self) -> bool {
        !matches!(self.state, AdapterPairingState::Idle { .. })
    }

    pub fn is_discoverable(&self) -> bool {
        matches!(self.state, AdapterPairingState::Discoverable { .. })
    }

    /// Applies updated `Discoverable` and/or `Pairable` properties.
    /// Returns `Some(new_state)` when `is_active()` changes OR on a fresh
    /// `Discoverable: false -> true` edge (so a second *Pair Phone* click re-notifies even if
    /// an earlier grace period was cleared early).
    pub fn update(&mut self, discoverable: Option<bool>, pairable: Option<bool>) -> Option<bool> {
        let was_active = self.is_active();
        let was_discoverable = self.is_discoverable();
        let cur_pairable = match self.state {
            AdapterPairingState::Idle { pairable }
            | AdapterPairingState::Discoverable { pairable } => pairable,
            AdapterPairingState::PostSspGrace => true,
        };
        let next_disc = discoverable.unwrap_or(was_discoverable);
        let next_pair = pairable.unwrap_or(cur_pairable);
        let entered_disc = !was_discoverable && discoverable == Some(true);

        self.state = if next_disc {
            AdapterPairingState::Discoverable {
                pairable: next_pair,
            }
        } else if was_active && next_pair {
            AdapterPairingState::PostSspGrace
        } else {
            AdapterPairingState::Idle {
                pairable: next_pair,
            }
        };

        let next_active = self.is_active();
        if next_active != was_active || entered_disc {
            Some(next_active)
        } else {
            None
        }
    }
}

/// Typed state machine for temporary outbound Bluetooth paging pauses (e.g. post-`WifiCredentialsSent`
/// handoff wait so `cprxd` never re-pages the same phone and dismisses iOS's `"Use CarPlay?"` modal).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum PagingPause {
    #[default]
    Active,
    Generic {
        until: Instant,
    },
    /// Peer-bound pause after `WifiCredentialsSent`: while active, `clear_generic()` and
    /// same-MAC `Device1.Connected` / `ServicesResolved` signals MUST NOT wipe the pause.
    PostCredsHandoff {
        until: Instant,
        peer_mac: String,
    },
}

/// Backward-compatible alias for [`PagingPause`].
pub type PagingPauseState = PagingPause;

impl PagingPause {
    /// Arms or monotonically extends a generic paging pause (never shortens a longer active pause
    /// and preserves any active post-creds `peer_mac` while that pause remains active).
    pub fn pause_generic(&mut self, now: Instant, dur: Duration) {
        let next_until = now + dur;
        match self {
            Self::Generic { until } | Self::PostCredsHandoff { until, .. } if now < *until => {
                if next_until > *until {
                    *until = next_until;
                }
            }
            _ => *self = Self::Generic { until: next_until },
        }
    }

    /// Arms a post-`WifiCredentialsSent` handoff pause bound to `peer_mac` (45 s for first-time
    /// unpaired phones so the user can read and tap `"Use CarPlay?"`, 20 s for already-paired
    /// reconnects). Extends monotonically if the same peer re-enters handoff.
    pub fn pause_for_post_creds(&mut self, peer_mac: Option<&str>, now: Instant, dur: Duration) {
        let next_until = now + dur;
        match normalize_valid_mac(peer_mac) {
            Some(mac) => match self {
                Self::PostCredsHandoff {
                    until,
                    peer_mac: cur,
                } if *cur == mac => {
                    *until = (*until).max(next_until);
                }
                _ => {
                    *self = Self::PostCredsHandoff {
                        until: next_until,
                        peer_mac: mac,
                    };
                }
            },
            None => *self = Self::Generic { until: next_until },
        }
    }

    pub fn is_paused(&self, now: Instant) -> bool {
        match self {
            Self::Active => false,
            Self::Generic { until } | Self::PostCredsHandoff { until, .. } => now < *until,
        }
    }

    pub fn handoff_mac(&self, now: Instant) -> Option<&str> {
        match self {
            Self::PostCredsHandoff { until, peer_mac } if now < *until => Some(peer_mac.as_str()),
            _ => None,
        }
    }

    pub fn clear(&mut self) {
        *self = Self::Active;
    }

    /// Clears a generic (non-post-creds) paging pause while preserving any active
    /// post-`WifiCredentialsSent` `peer_mac` pause (`45 s` unpaired / `20 s` paired).
    /// Returns `true` iff no active post-creds pause remains (caller may safely re-arm pager).
    pub fn clear_generic(&mut self, now: Instant) -> bool {
        if self.handoff_mac(now).is_some() {
            return false;
        }
        *self = Self::Active;
        true
    }

    /// Evaluates an allowed `Device1.Connected=true` / `ServicesResolved=true` signal:
    /// - Preserves an active post-creds pause when the signal comes from the same peer (or an
    ///   unparseable path) and returns `false`.
    /// - Otherwise clears any expired/generic pause (or a pause for a different peer) and
    ///   returns `true` to wake the pager normally.
    pub fn should_wake_on_device_connected(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
    ) -> bool {
        if let Self::PostCredsHandoff {
            until,
            peer_mac: hm,
        } = self
            && now < *until
            && peer_mac.is_none_or(|m| m.eq_ignore_ascii_case(hm))
        {
            return false;
        }
        *self = Self::Active;
        true
    }
}

/// Single-lock Bluetooth hold and explicit pairing-window state.
///
/// Pairs `explicit_pairing_until` (cleared ONLY by explicit control transitions or expiry,
/// never by incidental `Device1.Connected` / `Profile1.NewConnection` signals) with
/// [`BtHoldPolicy`] under one mutex so there is no lock-ordering or TOCTOU split between them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BtHoldState {
    pub explicit_pairing_until: Option<Instant>,
    pub policy: BtHoldPolicy,
}

impl BtHoldState {
    pub fn is_explicit_pairing_active(&self, now: Instant) -> bool {
        self.explicit_pairing_until.is_some_and(|until| now < until)
    }

    pub fn is_direct_rfcomm_held(&self, now: Instant) -> bool {
        self.is_explicit_pairing_active(now) || self.policy.is_paging_suppressed(now)
    }

    pub fn enter_pairing_mode(&mut self, displaced_mac: Option<&str>, now: Instant, dur: Duration) {
        self.explicit_pairing_until = Some(now + dur);
        self.policy.arm_pairing(displaced_mac, now, dur);
    }

    /// Clears explicit pairing mode and the bounded pairing hold, returning whether an
    /// underlying indefinite `UserDisconnected` hold remains active.
    pub fn exit_pairing_mode(&mut self) -> bool {
        self.explicit_pairing_until = None;
        self.policy.clear_pairing();
        self.policy.is_user_disconnected()
    }

    pub fn resume_connect(&mut self, target_mac: Option<&str>, now: Instant, target_dur: Duration) {
        self.explicit_pairing_until = None;
        if let Some(target) = target_mac {
            self.policy.arm_connect_target(target, now, target_dur);
        } else {
            self.policy.clear();
        }
    }

    pub fn clear_for_handoff(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
        target_dur: Duration,
    ) {
        self.explicit_pairing_until = None;
        self.policy.clear_for_handoff(peer_mac, now, target_dur);
    }

    pub fn clear(&mut self) {
        self.explicit_pairing_until = None;
        self.policy.clear();
    }

    pub fn clear_all_pairings(&mut self) {
        self.explicit_pairing_until = None;
        self.policy.clear_all_pairings();
    }
}
