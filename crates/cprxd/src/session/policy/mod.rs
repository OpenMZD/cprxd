// SPDX-License-Identifier: GPL-3.0-or-later
//! Authoritative single-lock `ConnectionPolicy` unifying pairing windows, user-disconnect holds,
//! target-pinning, per-peer suppression, call-hijack deferral, and logical radio priority across
//! Bluetooth, mDNS, `_carplay-ctrl`, and RTSP.

mod bt_transport;
mod coex_transitions;
#[cfg(test)]
mod forget_tests;
mod queries;
#[cfg(test)]
mod tests;
mod transitions;

#[cfg(test)]
pub use transitions::ForgetPolicyOutcome;
pub use transitions::ForgetSessionRelation;

use super::coex::RadioCoexState;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::rtsp_wire::normalize_ip;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Mutually exclusive global hold / targeting state for CarPlay auto-reconnect and BT paging.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HoldMode {
    #[default]
    Open,
    /// Bounded explicit pairing window (`SetPairingMode { active: true }`), optionally remembering
    /// an underlying indefinite `UserDisconnected` hold (`Some(scoped_to_mac)`) to restore on exit
    /// or expiry.
    PairingWindow {
        until: Instant,
        scoped_to_mac: bool,
        restore_user_disconnect: Option<bool>,
    },
    /// Indefinite explicit user disconnect (`DisconnectSession` / `ForgetDevice` with remaining peers).
    /// `scoped_to_mac = true` indicates this hold targets a specific suppressed BT MAC (so a
    /// *different* unsuppressed peer connecting over BT may legitimately clear the hold);
    /// `scoped_to_mac = false` is a blank/unscoped disconnect where background `Device1.Connected`
    /// signals must never auto-clear the hold, even when unrelated `Forgotten` peers remain.
    UserDisconnected { scoped_to_mac: bool },
    /// Explicit targeted connect (`ConnectSession { bt_mac: Some(target_mac) }` or post-creds
    /// handoff pin): pins outbound BT paging to `target_mac` and guards inbound BT/mDNS/RTSP
    /// against non-target peers until `inbound_guard_until`.
    TargetedConnect {
        target_mac: String,
        inbound_guard_until: Instant,
        wifi_creds_sent: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SuppressionKind {
    /// Displaced by `SetPairingMode` or `DisconnectSession`; optionally expires if the pairing
    /// window times out naturally without a new phone connecting, and clears on `exit_pairing_mode`
    /// when `!persist_after_pairing_exit` (idle-only pairing cancel). Cleared on `on_session_live`.
    Displaced {
        expires_with_pairing_until: Option<Instant>,
        persist_after_pairing_exit: bool,
    },
    /// Explicitly forgotten via `ForgetDevice`; persists across pairing timeouts and other phones
    /// going live until explicitly re-paired or cleared via `ClearPairings` / `ConnectSession`.
    Forgotten,
}

#[derive(Clone, Debug)]
pub(super) struct SuppressedPeer {
    pub(super) bt_mac: Option<String>,
    pub(super) controller_id: Option<String>,
    pub(super) peer_ips: Vec<IpAddr>,
    pub(super) kind: SuppressionKind,
}

impl SuppressedPeer {
    fn matches_mac_or_cid(&self, bt_mac: Option<&str>, controller_id: Option<&str>) -> bool {
        (bt_mac.is_some() && self.bt_mac.as_deref() == bt_mac)
            || match (self.controller_id.as_deref(), controller_id) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            }
    }

    fn conflicts_with_identity(&self, bt_mac: Option<&str>, controller_id: Option<&str>) -> bool {
        let mac_conflict = matches!((self.bt_mac.as_deref(), bt_mac), (Some(a), Some(b)) if a != b);
        let cid_conflict = matches!(
            (self.controller_id.as_deref(), controller_id),
            (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b)
        );
        mac_conflict || cid_conflict
    }

    pub(super) fn is_active_at(&self, now: Instant) -> bool {
        match self.kind {
            SuppressionKind::Forgotten => true,
            SuppressionKind::Displaced {
                expires_with_pairing_until: Some(until),
                ..
            } => now < until,
            SuppressionKind::Displaced {
                expires_with_pairing_until: None,
                ..
            } => true,
        }
    }

    fn add_ip(&mut self, ip: IpAddr) {
        if !self.peer_ips.contains(&ip) {
            while self.peer_ips.len() >= 8 {
                self.peer_ips.remove(0);
            }
            self.peer_ips.push(ip);
        }
    }
}

/// Edge transition of pre-ACC call-hijack deferral (`!audio_output_ready && bt_call_active`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHijackEdge {
    Unchanged,
    Deferred,
    Released,
}

impl CallHijackEdge {
    pub(super) const fn from_flags(was_deferred: bool, now_deferred: bool) -> Self {
        match (was_deferred, now_deferred) {
            (false, true) => Self::Deferred,
            (true, false) => Self::Released,
            _ => Self::Unchanged,
        }
    }
}

/// Atomic state snapshot emitted on `audio_output_ready` / `bt_call_active` transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHijackTransition {
    pub audio_ready_changed: bool,
    pub audio_ready: bool,
    pub bt_call_active: bool,
    pub edge: CallHijackEdge,
}

/// Peer displaced when entering explicit Bluetooth pairing mode (`SetPairingMode { active: true }`)
/// or tearing down a session via `DisconnectSession`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplacedPeer {
    pub bt_mac: Option<String>,
    pub controller_id: Option<String>,
    pub peer_ip: Option<IpAddr>,
    pub persist_after_pairing_exit: bool,
}

/// Resolved peers for `DisconnectSession` ensuring an explicit target `bt_mac` is never blended
/// with a different active Wi-Fi CarPlay session's `controller_id` or `peer_ip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectTargets {
    pub primary: Option<DisplacedPeer>,
    pub displaced_active: Option<DisplacedPeer>,
    pub effective_bt_mac: Option<String>,
}

pub fn resolve_disconnect_targets(
    norm_mac: Option<String>,
    mapped_cid: Option<String>,
    active_peer: Option<(String, IpAddr)>,
    active_mapped_mac: Option<String>,
) -> DisconnectTargets {
    let active_cid = active_peer.as_ref().map(|(cid, _)| cid.clone());
    let active_ip = active_peer.as_ref().map(|(_, ip)| *ip);
    let active_matches_target = active_peer.is_some()
        && match norm_mac.as_deref() {
            None => true,
            Some(target_mac) => {
                active_mapped_mac.as_deref() == Some(target_mac)
                    || (active_mapped_mac.is_none()
                        && mapped_cid
                            .as_deref()
                            .zip(active_cid.as_deref())
                            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)))
            }
        };
    if active_matches_target {
        let eff_mac = norm_mac.or(active_mapped_mac);
        let eff_cid = mapped_cid.or(active_cid);
        return DisconnectTargets {
            effective_bt_mac: eff_mac.clone(),
            primary: Some(DisplacedPeer {
                bt_mac: eff_mac,
                controller_id: eff_cid,
                peer_ip: active_ip,
                persist_after_pairing_exit: true,
            }),
            displaced_active: None,
        };
    }
    let primary = if norm_mac.is_some() || mapped_cid.is_some() {
        Some(DisplacedPeer {
            bt_mac: norm_mac.clone(),
            controller_id: mapped_cid,
            peer_ip: None,
            persist_after_pairing_exit: true,
        })
    } else {
        None
    };
    let displaced_active = active_peer.map(|(cid, ip)| DisplacedPeer {
        bt_mac: active_mapped_mac,
        controller_id: Some(cid),
        peer_ip: Some(ip),
        persist_after_pairing_exit: true,
    });
    DisconnectTargets {
        effective_bt_mac: norm_mac,
        primary,
        displaced_active,
    }
}

/// Outcome of attempting `enter_coex_off_if_needed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoexEnterOutcome {
    DeferredForBootstrap,
    Unchanged,
    Entered { watchdog_gen: Option<u32> },
}

/// Outcome of `on_bt_bootstrap_complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapCompleteOutcome {
    pub call_transition: CallHijackTransition,
    pub coex_transitioned_to_true: bool,
    pub watchdog_gen: Option<u32>,
}

/// Details returned when a HAP Pair-Verify authenticated controller is rejected by policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRejectInfo {
    pub target_mac: Option<String>,
    pub mismatch_target: bool,
    pub suppressed_cid: bool,
    pub suppressed_mac: bool,
}

#[derive(Default)]
pub(super) struct ConnectionPolicyInner {
    pub(super) hold: HoldMode,
    /// Orthogonal explicit pairing deadline: cleared ONLY by explicit transitions or natural
    /// expiry (never by incidental `Device1.Connected` / `Profile1.NewConnection` signals).
    pub(super) explicit_pairing_until: Option<Instant>,
    pub(super) adapter_pairing: bool,
    pub(super) bt_handoff_auth_until: Option<Instant>,
    pub(super) suppressed_peers: Vec<SuppressedPeer>,
    pub(super) bt_call_active: bool,
    pub(super) disconnect_cmd_active: bool,
    pub(super) coex: RadioCoexState,
}

impl ConnectionPolicyInner {
    pub(super) fn prune_expired(&mut self, now: Instant) {
        if self.explicit_pairing_until.is_some_and(|u| now >= u) {
            self.explicit_pairing_until = None;
        }
        if self.bt_handoff_auth_until.is_some_and(|u| now >= u) {
            self.bt_handoff_auth_until = None;
        }
        self.suppressed_peers.retain(|p| p.is_active_at(now));
        if let HoldMode::PairingWindow {
            until,
            restore_user_disconnect,
            ..
        } = self.hold
            && now >= until
        {
            self.hold = match restore_user_disconnect {
                Some(scoped_to_mac) => HoldMode::UserDisconnected { scoped_to_mac },
                None => HoldMode::Open,
            };
        }
    }

    pub(super) fn is_explicit_pairing_active(&self, now: Instant) -> bool {
        self.explicit_pairing_until.is_some_and(|u| now < u)
    }

    pub(super) fn is_bt_pairing(&self, now: Instant) -> bool {
        self.adapter_pairing || self.is_explicit_pairing_active(now)
    }

    pub(super) fn is_pairing_hold_active(&self, now: Instant) -> bool {
        matches!(self.hold, HoldMode::PairingWindow { until, .. } if now < until)
    }

    pub(super) fn user_disconnected_scope(&self) -> Option<bool> {
        match self.hold {
            HoldMode::UserDisconnected { scoped_to_mac } => Some(scoped_to_mac),
            HoldMode::PairingWindow {
                restore_user_disconnect,
                ..
            } => restore_user_disconnect,
            HoldMode::Open | HoldMode::TargetedConnect { .. } => None,
        }
    }

    pub(super) fn is_user_disconnected(&self) -> bool {
        self.user_disconnected_scope().is_some()
    }

    pub(super) fn is_paging_suppressed(&self, now: Instant) -> bool {
        self.is_user_disconnected() || self.is_pairing_hold_active(now)
    }

    pub(super) fn is_autoconnect_suppressed(&self, now: Instant) -> bool {
        self.is_bt_pairing(now) || self.is_user_disconnected()
    }

    pub(super) fn has_bt_handoff_auth(&self, now: Instant) -> bool {
        self.bt_handoff_auth_until.is_some_and(|u| now < u)
    }

    pub(super) fn active_connect_target(&self, now: Instant) -> Option<(&str, bool)> {
        match &self.hold {
            HoldMode::TargetedConnect {
                target_mac,
                inbound_guard_until,
                wifi_creds_sent,
            } if now < *inbound_guard_until => Some((target_mac.as_str(), *wifi_creds_sent)),
            _ => None,
        }
    }

    pub(super) fn pin_displaced_peers_indefinitely(&mut self) {
        for peer in &mut self.suppressed_peers {
            if let SuppressionKind::Displaced {
                ref mut expires_with_pairing_until,
                ref mut persist_after_pairing_exit,
            } = peer.kind
            {
                *expires_with_pairing_until = None;
                *persist_after_pairing_exit = true;
            }
        }
    }

    pub(super) fn record_suppressed(
        &mut self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
        kind: SuppressionKind,
    ) {
        let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
        let norm_ip = peer_ip.map(normalize_ip);
        if norm_mac.is_none() && controller_id.is_none() && norm_ip.is_none() {
            return;
        }
        let match_idx = self
            .suppressed_peers
            .iter()
            .position(|p| p.matches_mac_or_cid(norm_mac.as_deref(), controller_id.as_deref()))
            .or_else(|| {
                norm_ip.and_then(|ip| {
                    self.suppressed_peers.iter().position(|p| {
                        p.peer_ips.contains(&ip)
                            && !p.conflicts_with_identity(
                                norm_mac.as_deref(),
                                controller_id.as_deref(),
                            )
                    })
                })
            });
        // Strip a recycled DHCP IP from any other peer before attaching it to this peer.
        if let Some(ip) = norm_ip {
            for (idx, p) in self.suppressed_peers.iter_mut().enumerate() {
                if Some(idx) != match_idx {
                    p.peer_ips.retain(|&existing_ip| existing_ip != ip);
                }
            }
        }
        if let Some(idx) = match_idx {
            let existing = &mut self.suppressed_peers[idx];
            if norm_mac.is_some() {
                existing.bt_mac = norm_mac;
            }
            if controller_id.is_some() {
                existing.controller_id = controller_id;
            }
            if let Some(ip) = norm_ip {
                existing.add_ip(ip);
            }
            // Never downgrade Forgotten -> Displaced or indefinite Displaced -> expiring Displaced.
            match (existing.kind, kind) {
                (_, SuppressionKind::Forgotten) => existing.kind = SuppressionKind::Forgotten,
                (
                    SuppressionKind::Displaced {
                        expires_with_pairing_until: cur_exp,
                        persist_after_pairing_exit: cur_persist,
                    },
                    SuppressionKind::Displaced {
                        expires_with_pairing_until: next_exp,
                        persist_after_pairing_exit: next_persist,
                    },
                ) => {
                    let merged_exp = match (cur_exp, next_exp) {
                        (None, _) | (_, None) => None,
                        (Some(a), Some(b)) => Some(a.max(b)),
                    };
                    existing.kind = SuppressionKind::Displaced {
                        expires_with_pairing_until: merged_exp,
                        persist_after_pairing_exit: cur_persist || next_persist,
                    };
                }
                _ => {}
            }
            return;
        }
        while self.suppressed_peers.len() >= 16 {
            self.suppressed_peers.remove(0);
        }
        let mut peer_ips = Vec::new();
        if let Some(ip) = norm_ip {
            peer_ips.push(ip);
        }
        self.suppressed_peers.push(SuppressedPeer {
            bt_mac: norm_mac,
            controller_id,
            peer_ips,
            kind,
        });
    }

    pub(super) fn release_peer(&mut self, bt_mac: Option<&str>, controller_id: Option<&str>) {
        let norm_mac = bt_mac.and_then(normalize_mac);
        self.suppressed_peers
            .retain(|p| !p.matches_mac_or_cid(norm_mac.as_deref(), controller_id));
    }

    pub(super) fn is_bt_mac_suppressed(&self, bt_mac: &str, now: Instant) -> bool {
        self.suppressed_peers
            .iter()
            .any(|p| p.is_active_at(now) && p.bt_mac.as_deref() == Some(bt_mac))
    }

    pub(super) fn is_controller_suppressed(&self, controller_id: &str, now: Instant) -> bool {
        self.suppressed_peers.iter().any(|p| {
            p.is_active_at(now)
                && p.controller_id
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(controller_id))
        })
    }

    pub(super) fn is_ip_suppressed(&self, ip: IpAddr, now: Instant) -> bool {
        let norm = normalize_ip(ip);
        self.suppressed_peers
            .iter()
            .any(|p| p.is_active_at(now) && p.peer_ips.contains(&norm))
    }

    pub(super) fn has_active_suppressed_peers(&self, now: Instant) -> bool {
        self.suppressed_peers.iter().any(|p| p.is_active_at(now))
    }
}

/// Single-lock authoritative connection, pairing, call-hijack, and radio-priority policy.
///
/// Passed directly as `Arc<dyn BtTransportPolicy>` to `cprx-iap2::bluez` and queried by mDNS,
/// `_carplay-ctrl`, RTSP, and `control.sock` IPC — guaranteeing zero split-brain policy state.
pub struct ConnectionPolicy {
    pub(super) inner: Mutex<ConnectionPolicyInner>,
    pub(super) audio_output_ready: Arc<AtomicBool>,
}

impl ConnectionPolicy {
    pub fn new(initial_audio_output_ready: bool) -> Self {
        Self {
            inner: Mutex::new(ConnectionPolicyInner::default()),
            audio_output_ready: Arc::new(AtomicBool::new(initial_audio_output_ready)),
        }
    }

    #[allow(dead_code)]
    pub fn audio_output_ready_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.audio_output_ready)
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, ConnectionPolicyInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}
