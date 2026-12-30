// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-peer suppression records (`Displaced`, `Cleared`, `Forgotten`) for [`super::ConnectionPolicy`].

use super::ConnectionPolicyInner;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::rtsp_wire::normalize_ip;
use std::net::IpAddr;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SuppressionKind {
    /// Displaced by `SetPairingMode` or `DisconnectSession`; optionally expires if the pairing
    /// window times out naturally without a new phone connecting, and clears on `exit_pairing_mode`
    /// when `!persist_after_pairing_exit` (idle-only pairing cancel). Cleared on `on_session_live`.
    Displaced {
        expires_with_pairing_until: Option<Instant>,
        persist_after_pairing_exit: bool,
    },
    /// Cleared by `ClearPairings`: persists across `on_session_live` to block lingering Wi-Fi
    /// mDNS/RTSP/Pair-Verify and background BT `Device1.Connected` auto-paging, while permitting
    /// explicit `ConnectSession` or a fresh inbound BT `Profile1.NewConnection` after re-bonding.
    Cleared,
    /// Explicitly forgotten via `ForgetDevice` (or caught as a `Pair-Setup` imposter); persists
    /// across pairing timeouts and other phones going live until explicitly re-paired or targeted.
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
            SuppressionKind::Forgotten | SuppressionKind::Cleared => true,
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

impl ConnectionPolicyInner {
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
            // Never downgrade Forgotten -> Cleared/Displaced or Cleared -> Displaced.
            match (existing.kind, kind) {
                (_, SuppressionKind::Forgotten) => existing.kind = SuppressionKind::Forgotten,
                (SuppressionKind::Forgotten, _) => {}
                (_, SuppressionKind::Cleared) => existing.kind = SuppressionKind::Cleared,
                (SuppressionKind::Cleared, _) => {}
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

    pub(super) fn is_bt_mac_cleared_only(&self, bt_mac: &str, now: Instant) -> bool {
        let mut saw_match = false;
        for p in &self.suppressed_peers {
            if p.is_active_at(now) && p.bt_mac.as_deref() == Some(bt_mac) {
                if !matches!(p.kind, SuppressionKind::Cleared) {
                    return false;
                }
                saw_match = true;
            }
        }
        saw_match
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
