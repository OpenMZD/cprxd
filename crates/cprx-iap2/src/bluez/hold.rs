// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed `BtHoldPolicy` state machine for pairing windows, user disconnects, and target pinning.

use crate::bt_cache::parse_mac;
use std::time::{Duration, Instant};

fn normalize_valid_mac(mac: Option<&str>) -> Option<String> {
    mac.map(str::to_ascii_uppercase)
        .filter(|m| parse_mac(m).is_some())
}

/// Typed state machine for post-disconnect Bluetooth paging, pairing windows, and target-pinning.
///
/// Unifies explicit pairing windows, indefinite user-disconnect holds, displaced-peer suppression,
/// and targeted `ConnectSession { bt_mac: Some(mac) }` pinning into mutually exclusive variants so
/// conflicting combinations (such as `user_disconnected && connect_target.is_some()`) are
/// unrepresentable at compile time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtHoldPolicy {
    /// Normal paging/acceptance, optionally suppressing a displaced phone until live Wi-Fi
    /// CarPlay (`clear()`) or an explicit `ConnectSession` targets or releases it.
    Open { displaced_mac: Option<String> },
    /// Bounded pairing window (`SetPairingMode { active: true }`), optionally remembering an
    /// underlying indefinite user-disconnect hold to restore if pairing is canceled.
    PairingWindow {
        until: Instant,
        suppressed_mac: Option<String>,
        restore_user_disconnect: bool,
    },
    /// Indefinite explicit user disconnect (`DisconnectSession` / `ForgetDevice`).
    UserDisconnected { suppressed_mac: Option<String> },
    /// Explicit targeted connect (`ConnectSession { bt_mac: Some(target_mac) }` or post-creds
    /// handoff pin): persistently pins outbound paging to `target_mac` and guards inbound signals
    /// against non-target peers until `inbound_guard_until`, while keeping `displaced_mac` held.
    TargetedConnect {
        target_mac: String,
        inbound_guard_until: Instant,
        displaced_mac: Option<String>,
    },
}

/// Backward-compatible alias for [`BtHoldPolicy`].
pub type DisconnectHoldState = BtHoldPolicy;

impl Default for BtHoldPolicy {
    fn default() -> Self {
        Self::Open {
            displaced_mac: None,
        }
    }
}

impl BtHoldPolicy {
    fn other_suppressed_mac(&self, allowed_mac: &str) -> Option<String> {
        self.suppressed_mac()
            .filter(|m| *m != allowed_mac)
            .map(str::to_string)
    }

    fn take_active_suppressed(&self, now: Instant) -> Option<String> {
        match self {
            Self::PairingWindow { suppressed_mac, .. }
            | Self::UserDisconnected { suppressed_mac }
                if self.is_paging_suppressed(now) =>
            {
                suppressed_mac.clone()
            }
            _ => None,
        }
    }

    /// Arms a bounded pairing-mode hold (`SetPairingMode { active: true }`), preserving any
    /// already-suppressed peer MAC and extending the pairing deadline monotonically.
    pub fn arm_pairing(&mut self, mac: Option<&str>, now: Instant, dur: Duration) {
        let valid_mac = normalize_valid_mac(mac);
        let prev_sup = self.take_active_suppressed(now);
        let restore_user_disconnect = self.is_user_disconnected();
        let next_until = now + dur;
        let until = match self {
            Self::PairingWindow { until, .. } if *until > next_until => *until,
            _ => next_until,
        };
        *self = Self::PairingWindow {
            until,
            suppressed_mac: valid_mac.or(prev_sup),
            restore_user_disconnect,
        };
    }

    /// Arms explicit user-disconnect suppression:
    /// - When `preserve_pairing_bound` is `true` and a bounded pairing window is already active,
    ///   keeps the hold bounded by the active pairing deadline while recording `mac`.
    /// - Otherwise arms **indefinite** `UserDisconnected` suppression.
    pub fn arm_user_disconnect(
        &mut self,
        mac: Option<&str>,
        now: Instant,
        preserve_pairing_bound: bool,
        preserve_existing_mac: bool,
    ) {
        let valid_mac = normalize_valid_mac(mac);
        let prev_sup = if preserve_existing_mac {
            self.take_active_suppressed(now)
        } else {
            None
        };
        let next_mac = valid_mac.or(prev_sup);
        if let Self::PairingWindow {
            until,
            restore_user_disconnect,
            ..
        } = *self
            && now < until
        {
            *self = Self::PairingWindow {
                until,
                suppressed_mac: next_mac,
                restore_user_disconnect: restore_user_disconnect || !preserve_pairing_bound,
            };
        } else {
            *self = Self::UserDisconnected {
                suppressed_mac: next_mac,
            };
        }
    }

    /// Arms a bounded explicit connect target (`ConnectSession { bt_mac: Some(mac) }`):
    /// clears global paging holds, releases `mac` from suppression if previously displaced,
    /// preserves any *other* phone's suppression, and pins outbound paging + inbound acceptance.
    pub fn arm_connect_target(&mut self, mac: &str, now: Instant, dur: Duration) {
        let up = mac.to_ascii_uppercase();
        if parse_mac(&up).is_none() {
            let displaced_mac = match self {
                Self::Open { displaced_mac } | Self::TargetedConnect { displaced_mac, .. } => {
                    displaced_mac.clone()
                }
                Self::PairingWindow { .. } | Self::UserDisconnected { .. } => None,
            };
            *self = Self::Open { displaced_mac };
            return;
        }
        let displaced_mac = self.other_suppressed_mac(&up);
        *self = Self::TargetedConnect {
            target_mac: up,
            inbound_guard_until: now + dur,
            displaced_mac,
        };
    }

    /// Refreshes the bounded `inbound_guard_until` deadline when `peer_mac` matches the currently
    /// targeted/pinned phone (e.g. on `AclConnected` or `WifiCredentialsSent`).
    pub fn refresh_connect_target(&mut self, peer_mac: &str, now: Instant, dur: Duration) {
        let up = peer_mac.to_ascii_uppercase();
        if parse_mac(&up).is_none() {
            return;
        }
        if let Self::TargetedConnect {
            target_mac,
            inbound_guard_until,
            ..
        } = self
            && *target_mac == up
        {
            *inbound_guard_until = (*inbound_guard_until).max(now + dur);
        }
    }

    pub fn active_connect_target(&self, now: Instant) -> Option<&str> {
        match self {
            Self::TargetedConnect {
                target_mac,
                inbound_guard_until,
                ..
            } if now < *inbound_guard_until => Some(target_mac.as_str()),
            _ => None,
        }
    }

    pub fn pinned_paging_target(&self) -> Option<&str> {
        match self {
            Self::TargetedConnect { target_mac, .. } => Some(target_mac.as_str()),
            _ => None,
        }
    }

    /// Clears only the bounded pairing-mode hold (`SetPairingMode { active: false }`), restoring
    /// any underlying indefinite `UserDisconnected` hold or carrying forward a displaced peer.
    pub fn clear_pairing(&mut self) {
        if let Self::PairingWindow {
            suppressed_mac,
            restore_user_disconnect,
            ..
        } = self
        {
            let mac = suppressed_mac.take();
            *self = if *restore_user_disconnect {
                Self::UserDisconnected {
                    suppressed_mac: mac,
                }
            } else {
                Self::Open { displaced_mac: mac }
            };
        }
    }

    /// Clears pairing and global disconnect holds once a peer finishes BT iAP2 `WifiCredentialsSent`,
    /// preserving any displaced phone's suppression until Wi-Fi CarPlay goes live and pinning
    /// `peer_mac` across the `"Use CarPlay?"` consent wait when needed.
    pub fn clear_for_handoff(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
        target_dur: Duration,
    ) {
        let Some(up) = normalize_valid_mac(peer_mac) else {
            if !matches!(self, Self::TargetedConnect { .. }) {
                let displaced_mac = match self {
                    Self::Open { displaced_mac } => displaced_mac.clone(),
                    _ => None,
                };
                *self = Self::Open { displaced_mac };
            }
            return;
        };

        let displaced_mac = self.other_suppressed_mac(&up);
        let prev_same_deadline = match self {
            Self::TargetedConnect {
                target_mac,
                inbound_guard_until,
                ..
            } if *target_mac == up => Some(*inbound_guard_until),
            _ => None,
        };
        let should_pin = prev_same_deadline.is_some() || displaced_mac.is_some();
        if should_pin {
            let next_until = now + target_dur;
            let deadline = prev_same_deadline.map_or(next_until, |prev| prev.max(next_until));
            *self = Self::TargetedConnect {
                target_mac: up,
                inbound_guard_until: deadline,
                displaced_mac,
            };
        } else if let Self::TargetedConnect {
            inbound_guard_until,
            displaced_mac: cur_disp,
            ..
        } = self
            && now < *inbound_guard_until
        {
            *cur_disp = displaced_mac;
        } else {
            *self = Self::Open { displaced_mac };
        }
    }

    /// Clears all pairing, target-pinning, and user-disconnect suppression.
    pub fn clear(&mut self) {
        *self = Self::Open {
            displaced_mac: None,
        };
    }

    pub fn clear_all_pairings(&mut self) {
        self.clear();
    }

    pub fn is_pairing_hold_active(&self, now: Instant) -> bool {
        matches!(self, Self::PairingWindow { until, .. } if now < *until)
    }

    pub fn is_user_disconnected(&self) -> bool {
        matches!(
            self,
            Self::UserDisconnected { .. }
                | Self::PairingWindow {
                    restore_user_disconnect: true,
                    ..
                }
        )
    }

    pub fn is_paging_suppressed(&self, now: Instant) -> bool {
        self.is_user_disconnected() || self.is_pairing_hold_active(now)
    }

    pub fn suppressed_mac(&self) -> Option<&str> {
        match self {
            Self::Open { displaced_mac } | Self::TargetedConnect { displaced_mac, .. } => {
                displaced_mac.as_deref()
            }
            Self::PairingWindow { suppressed_mac, .. }
            | Self::UserDisconnected { suppressed_mac } => suppressed_mac.as_deref(),
        }
    }

    pub fn active_suppressed_mac(&self, now: Instant) -> Option<&str> {
        match self {
            Self::Open { displaced_mac } | Self::TargetedConnect { displaced_mac, .. } => {
                displaced_mac.as_deref()
            }
            Self::UserDisconnected { suppressed_mac } => suppressed_mac.as_deref(),
            Self::PairingWindow {
                until,
                suppressed_mac,
                restore_user_disconnect,
            } => {
                if *restore_user_disconnect || now < *until {
                    suppressed_mac.as_deref()
                } else {
                    None
                }
            }
        }
    }

    /// Filters outbound paging candidates according to active target-pinning and suppression.
    pub fn filter_paging_candidates(
        &self,
        mut candidates: Vec<String>,
        now: Instant,
    ) -> Vec<String> {
        if let Some(target) = self.pinned_paging_target() {
            return vec![target.to_string()];
        }
        if let Some(sup) = self.active_suppressed_mac(now) {
            candidates.retain(|m| m != sup);
        }
        candidates
    }

    /// Evaluates an incoming `Device1.Connected=true` / `ServicesResolved=true` signal for
    /// outbound paging triggers.
    pub fn on_device_connected(
        &mut self,
        peer_mac: &str,
        now: Instant,
        in_pairing_window: bool,
    ) -> bool {
        let up = peer_mac.to_ascii_uppercase();
        match self {
            Self::TargetedConnect {
                target_mac,
                inbound_guard_until,
                displaced_mac,
            } => {
                if !in_pairing_window && now < *inbound_guard_until {
                    up == *target_mac
                } else {
                    displaced_mac.as_deref() != Some(up.as_str())
                }
            }
            Self::Open { displaced_mac } => displaced_mac.as_deref() != Some(up.as_str()),
            Self::PairingWindow {
                until,
                suppressed_mac,
                restore_user_disconnect,
            } => {
                let pairing_live = now < *until;
                if !*restore_user_disconnect && !pairing_live {
                    *self = Self::Open {
                        displaced_mac: None,
                    };
                    return true;
                }
                let allow_blank = in_pairing_window || pairing_live;
                let sup = suppressed_mac.clone();
                self.eval_held_peer_signal(&up, allow_blank, sup)
            }
            Self::UserDisconnected { suppressed_mac } => {
                let sup = suppressed_mac.clone();
                self.eval_held_peer_signal(&up, in_pairing_window, sup)
            }
        }
    }

    fn eval_held_peer_signal(
        &mut self,
        peer_up: &str,
        allow_blank: bool,
        suppressed_mac: Option<String>,
    ) -> bool {
        match suppressed_mac {
            Some(ref sup) if sup == peer_up => false,
            Some(other_sup) => {
                *self = Self::Open {
                    displaced_mac: Some(other_sup),
                };
                true
            }
            None if allow_blank => {
                self.clear();
                true
            }
            None => false,
        }
    }

    /// Evaluates an inbound `Profile1.NewConnection` (iPhone explicitly opened RFCOMM ch 19).
    pub fn on_inbound_profile_connection(
        &mut self,
        peer_mac: &str,
        now: Instant,
        in_pairing_window: bool,
    ) -> bool {
        let up = peer_mac.to_ascii_uppercase();
        if in_pairing_window || self.is_pairing_hold_active(now) {
            let displaced_mac = self.other_suppressed_mac(&up);
            *self = Self::Open { displaced_mac };
            return true;
        }
        match self {
            Self::TargetedConnect {
                target_mac,
                inbound_guard_until,
                displaced_mac,
            } => {
                if now < *inbound_guard_until {
                    up == *target_mac
                } else {
                    displaced_mac.as_deref() != Some(up.as_str())
                }
            }
            Self::Open { displaced_mac } => displaced_mac.as_deref() != Some(up.as_str()),
            Self::PairingWindow {
                restore_user_disconnect: false,
                ..
            } => {
                self.clear();
                true
            }
            Self::UserDisconnected { suppressed_mac }
            | Self::PairingWindow {
                suppressed_mac,
                restore_user_disconnect: true,
                ..
            } => {
                let sup = suppressed_mac.clone();
                self.eval_held_peer_signal(&up, true, sup)
            }
        }
    }
}
