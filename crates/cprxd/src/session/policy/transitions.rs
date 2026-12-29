// SPDX-License-Identifier: GPL-3.0-or-later
//! Mutating lifecycle, pairing, disconnect, forget, and targeted-connect transitions on
//! [`ConnectionPolicy`].

use super::super::{BT_HANDOFF_AUTH_WINDOW, CONNECT_TARGET_WINDOW};
use super::{ConnectionPolicy, ConnectionPolicyInner, DisplacedPeer, HoldMode, SuppressionKind};
use cprx_iap2::bt_cache::normalize_mac;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

/// Relation between a `ForgetDevice` command and any currently active CarPlay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetSessionRelation {
    Idle,
    MatchesActive,
    UnrelatedActive,
}

/// Transport and session teardown actions computed atomically by
/// [`ConnectionPolicy::on_forget_device`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgetPolicyOutcome {
    pub teardown_session: bool,
    pub teardown_transport: bool,
}

fn target_matches_forget(
    hold: &HoldMode,
    norm_mac: Option<&str>,
    controller_id: Option<&str>,
    remaining_controllers: usize,
) -> bool {
    let HoldMode::TargetedConnect { target_mac, .. } = hold else {
        return false;
    };
    remaining_controllers == 0
        || (norm_mac.is_none() && controller_id.is_none())
        || norm_mac == Some(target_mac.as_str())
}

fn apply_forget_hold(
    st: &mut ConnectionPolicyInner,
    now: Instant,
    has_mac: bool,
    remaining_controllers: usize,
) {
    if remaining_controllers == 0 {
        st.explicit_pairing_until = None;
        st.hold = HoldMode::Open;
    } else if let HoldMode::PairingWindow {
        until,
        scoped_to_mac,
        ..
    } = st.hold
        && now < until
    {
        st.hold = HoldMode::PairingWindow {
            until,
            scoped_to_mac: scoped_to_mac || has_mac,
            restore_user_disconnect: Some(has_mac),
        };
    } else {
        st.hold = HoldMode::UserDisconnected {
            scoped_to_mac: has_mac,
        };
    }
}

impl ConnectionPolicy {
    pub fn take_disconnect_cmd_active(&self) -> bool {
        let mut st = self.lock();
        std::mem::replace(&mut st.disconnect_cmd_active, false)
    }

    pub fn enter_pairing_mode(
        &self,
        now: Instant,
        timeout: Duration,
        displaced: Option<DisplacedPeer>,
        session_active: bool,
        stop: &AtomicBool,
    ) -> Option<bool> {
        let mut st = self.lock();
        st.prune_expired(now);
        let restore_user_disconnect = st.user_disconnected_scope();
        let prev_scoped = match st.hold {
            HoldMode::PairingWindow { scoped_to_mac, .. } => scoped_to_mac,
            _ => false,
        };
        let displaced_has_mac = displaced
            .as_ref()
            .is_some_and(|p| p.bt_mac.as_deref().and_then(normalize_mac).is_some());
        let next_until = now + timeout;
        let until = match st.hold {
            HoldMode::PairingWindow { until, .. } if until > next_until => until,
            _ => next_until,
        };
        st.explicit_pairing_until = Some(until);
        st.bt_handoff_auth_until = None;
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
        st.hold = HoldMode::PairingWindow {
            until,
            scoped_to_mac: prev_scoped || displaced_has_mac,
            restore_user_disconnect,
        };
        if let Some(peer) = displaced {
            st.record_suppressed(
                peer.bt_mac,
                peer.controller_id,
                peer.peer_ip,
                SuppressionKind::Displaced {
                    expires_with_pairing_until: Some(until),
                    persist_after_pairing_exit: peer.persist_after_pairing_exit,
                },
            );
        }
        st.coex.on_pairing_changed(true, true, stop)
    }

    pub fn exit_pairing_mode(&self, stop: &AtomicBool) -> Option<bool> {
        let now = Instant::now();
        let mut st = self.lock();
        st.explicit_pairing_until = None;
        if let HoldMode::PairingWindow {
            restore_user_disconnect,
            ..
        } = st.hold
        {
            st.suppressed_peers.retain(|p| match p.kind {
                SuppressionKind::Forgotten => true,
                SuppressionKind::Displaced {
                    persist_after_pairing_exit,
                    ..
                } => persist_after_pairing_exit,
            });
            st.pin_displaced_peers_indefinitely();
            st.hold = match restore_user_disconnect {
                Some(scoped_to_mac) => HoldMode::UserDisconnected { scoped_to_mac },
                None => HoldMode::Open,
            };
        }
        let pairing_active = st.is_bt_pairing(now);
        st.coex.on_pairing_changed(pairing_active, false, stop)
    }

    pub fn on_disconnect_session_peers(
        &self,
        now: Instant,
        primary: Option<DisplacedPeer>,
        displaced_active: Option<DisplacedPeer>,
        session_active: bool,
    ) -> bool {
        let mut st = self.lock();
        st.prune_expired(now);
        let in_pairing = st.is_bt_pairing(now);
        st.bt_handoff_auth_until = None;
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
        let kind = match st.hold {
            HoldMode::PairingWindow { until, .. } if now < until => SuppressionKind::Displaced {
                expires_with_pairing_until: Some(until),
                persist_after_pairing_exit: true,
            },
            _ => SuppressionKind::Displaced {
                expires_with_pairing_until: None,
                persist_after_pairing_exit: true,
            },
        };
        let has_mac = [&primary, &displaced_active].into_iter().any(|peer| {
            peer.as_ref()
                .is_some_and(|p| p.bt_mac.as_deref().and_then(normalize_mac).is_some())
        });
        if let Some(peer) = primary {
            st.record_suppressed(peer.bt_mac, peer.controller_id, peer.peer_ip, kind);
        }
        if let Some(peer) = displaced_active {
            st.record_suppressed(peer.bt_mac, peer.controller_id, peer.peer_ip, kind);
        }
        if let HoldMode::PairingWindow {
            until,
            scoped_to_mac,
            restore_user_disconnect,
        } = st.hold
            && now < until
        {
            st.hold = HoldMode::PairingWindow {
                until,
                scoped_to_mac: scoped_to_mac || has_mac,
                restore_user_disconnect,
            };
        } else {
            st.hold = HoldMode::UserDisconnected {
                scoped_to_mac: has_mac,
            };
        }
        in_pairing
    }

    pub fn on_forget_device(
        &self,
        now: Instant,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
        remaining_controllers: usize,
        session_relation: ForgetSessionRelation,
    ) -> ForgetPolicyOutcome {
        let mut st = self.lock();
        st.prune_expired(now);
        let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
        let has_mac = norm_mac.is_some();
        let matches_target = target_matches_forget(
            &st.hold,
            norm_mac.as_deref(),
            controller_id.as_deref(),
            remaining_controllers,
        );
        let preserving_unrelated_target = remaining_controllers > 0
            && matches!(st.hold, HoldMode::TargetedConnect { .. })
            && !matches_target;

        st.record_suppressed(norm_mac, controller_id, peer_ip, SuppressionKind::Forgotten);

        match session_relation {
            ForgetSessionRelation::UnrelatedActive => {
                if matches_target {
                    st.hold = HoldMode::Open;
                }
                if !preserving_unrelated_target {
                    st.bt_handoff_auth_until = None;
                }
                ForgetPolicyOutcome {
                    teardown_session: false,
                    teardown_transport: false,
                }
            }
            ForgetSessionRelation::MatchesActive => {
                st.bt_handoff_auth_until = None;
                st.bt_call_active = false;
                st.disconnect_cmd_active = true;
                apply_forget_hold(&mut st, now, has_mac, remaining_controllers);
                ForgetPolicyOutcome {
                    teardown_session: true,
                    teardown_transport: true,
                }
            }
            ForgetSessionRelation::Idle => {
                if preserving_unrelated_target {
                    return ForgetPolicyOutcome {
                        teardown_session: false,
                        teardown_transport: false,
                    };
                }
                st.bt_handoff_auth_until = None;
                st.bt_call_active = false;
                apply_forget_hold(&mut st, now, has_mac, remaining_controllers);
                ForgetPolicyOutcome {
                    teardown_session: false,
                    teardown_transport: true,
                }
            }
        }
    }

    pub fn on_clear_pairings(&self, session_active: bool) {
        let mut st = self.lock();
        st.hold = HoldMode::Open;
        st.explicit_pairing_until = None;
        st.bt_handoff_auth_until = None;
        st.suppressed_peers.clear();
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
    }

    pub fn begin_connect(
        &self,
        now: Instant,
        target_mac: Option<&str>,
        mapped_cid: Option<&str>,
        stop: &AtomicBool,
    ) -> Option<bool> {
        let mut st = self.lock();
        st.prune_expired(now);
        st.explicit_pairing_until = None;
        st.disconnect_cmd_active = false;
        if let Some(norm) = target_mac.and_then(normalize_mac) {
            st.release_peer(Some(&norm), mapped_cid);
            st.pin_displaced_peers_indefinitely();
            st.hold = HoldMode::TargetedConnect {
                target_mac: norm,
                inbound_guard_until: now + CONNECT_TARGET_WINDOW,
                wifi_creds_sent: false,
            };
        } else {
            st.suppressed_peers.clear();
            st.hold = HoldMode::Open;
        }
        let pairing_active = st.is_bt_pairing(now);
        st.coex.on_pairing_changed(pairing_active, false, stop)
    }

    pub fn on_bt_acl_connected(
        &self,
        now: Instant,
        norm_mac: &str,
        mapped_cid: Option<&str>,
    ) -> Result<(), String> {
        let mut st = self.lock();
        st.prune_expired(now);
        if !st.is_bt_pairing(now)
            && let Some((target_mac, _)) = st.active_connect_target(now)
            && target_mac != norm_mac
        {
            return Err(target_mac.to_string());
        }
        st.release_peer(Some(norm_mac), mapped_cid);
        st.bt_handoff_auth_until = Some(now + BT_HANDOFF_AUTH_WINDOW);
        if let HoldMode::TargetedConnect {
            ref target_mac,
            ref mut inbound_guard_until,
            ..
        } = st.hold
            && target_mac == norm_mac
        {
            *inbound_guard_until = (*inbound_guard_until).max(now + CONNECT_TARGET_WINDOW);
        }
        Ok(())
    }

    pub fn begin_post_creds_handoff(
        &self,
        now: Instant,
        norm_mac: Option<&str>,
        mapped_cid: Option<&str>,
        arm_coex_handoff: bool,
    ) -> Result<Option<u32>, String> {
        let mut st = self.lock();
        st.prune_expired(now);
        if !st.is_bt_pairing(now)
            && let Some(m) = norm_mac
            && let Some((target_mac, _)) = st.active_connect_target(now)
            && target_mac != m
        {
            return Err(target_mac.to_string());
        }
        st.explicit_pairing_until = None;
        st.adapter_pairing = false;
        st.disconnect_cmd_active = false;
        st.bt_call_active = false;
        st.bt_handoff_auth_until = Some(now + BT_HANDOFF_AUTH_WINDOW);
        if let Some(m) = norm_mac {
            st.release_peer(Some(m), mapped_cid);
            st.pin_displaced_peers_indefinitely();
            let prev_deadline = match &st.hold {
                HoldMode::TargetedConnect {
                    target_mac,
                    inbound_guard_until,
                    ..
                } if target_mac == m => Some(*inbound_guard_until),
                _ => None,
            };
            let next_until = now + CONNECT_TARGET_WINDOW;
            st.hold = HoldMode::TargetedConnect {
                target_mac: m.to_string(),
                inbound_guard_until: prev_deadline.map_or(next_until, |p| p.max(next_until)),
                wifi_creds_sent: true,
            };
        } else if !matches!(st.hold, HoldMode::TargetedConnect { .. }) {
            st.hold = HoldMode::Open;
        }
        if arm_coex_handoff {
            Ok(Some(st.coex.begin_bootstrap_handoff()))
        } else {
            st.coex.clear_pending_bootstrap();
            Ok(None)
        }
    }

    pub fn on_session_live(&self, stop: &AtomicBool) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.bt_handoff_auth_until = None;
        st.explicit_pairing_until = None;
        st.hold = HoldMode::Open;
        st.bt_call_active = false;
        st.disconnect_cmd_active = false;
        st.suppressed_peers
            .retain(|p| matches!(p.kind, SuppressionKind::Forgotten));
        let pairing_active = st.is_bt_pairing(now);
        st.coex.enter_session_live(pairing_active, stop)
    }
}
