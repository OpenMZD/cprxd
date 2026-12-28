// SPDX-License-Identifier: GPL-3.0-or-later
//! Mutating lifecycle, IPC command, call-hijack, and radio-priority transitions on
//! [`ConnectionPolicy`].

use super::super::{BT_HANDOFF_AUTH_WINDOW, CONNECT_TARGET_WINDOW};
use super::{
    BootstrapCompleteOutcome, CallHijackEdge, CallHijackTransition, CoexEnterOutcome,
    ConnectionPolicy, DisplacedPeer, HoldMode, SuppressionKind,
};
use cprx_iap2::bt_cache::normalize_mac;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

impl ConnectionPolicy {
    pub fn set_audio_output_ready(&self, ready: bool) -> CallHijackTransition {
        let st = self.lock();
        let bt_call_active = st.bt_call_active;
        let prev_audio_ready = self.audio_output_ready.swap(ready, Ordering::AcqRel);
        CallHijackTransition {
            audio_ready_changed: prev_audio_ready != ready,
            audio_ready: ready,
            bt_call_active,
            edge: CallHijackEdge::from_flags(
                !prev_audio_ready && bt_call_active,
                !ready && bt_call_active,
            ),
        }
    }

    pub fn set_bt_call_active(&self, active: bool) -> CallHijackTransition {
        let mut st = self.lock();
        let audio_ready = self.audio_output_ready.load(Ordering::Acquire);
        let was_deferred = !audio_ready && st.bt_call_active;
        st.bt_call_active = active;
        CallHijackTransition {
            audio_ready_changed: false,
            audio_ready,
            bt_call_active: active,
            edge: CallHijackEdge::from_flags(was_deferred, !audio_ready && active),
        }
    }

    pub fn clear_bt_call_active(&self) {
        self.lock().bt_call_active = false;
    }

    pub fn take_disconnect_cmd_active(&self) -> bool {
        let mut st = self.lock();
        std::mem::replace(&mut st.disconnect_cmd_active, false)
    }

    pub fn set_adapter_pairing(&self, active: bool, stop: &AtomicBool) -> Option<bool> {
        let now = Instant::now();
        let mut st = self.lock();
        st.adapter_pairing = active;
        let pairing_active = st.is_bt_pairing(now);
        st.coex.on_pairing_changed(pairing_active, active, stop)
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
        let restore_user_disconnect = st.is_user_disconnected();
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
            st.hold = if restore_user_disconnect {
                HoldMode::UserDisconnected
            } else {
                HoldMode::Open
            };
        }
        let pairing_active = st.is_bt_pairing(now);
        st.coex.on_pairing_changed(pairing_active, false, stop)
    }

    pub fn on_disconnect_session(
        &self,
        now: Instant,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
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
        st.record_suppressed(bt_mac, controller_id, peer_ip, kind);
        if !in_pairing {
            st.hold = HoldMode::UserDisconnected;
        } else if !matches!(st.hold, HoldMode::PairingWindow { .. }) {
            st.hold = HoldMode::Open;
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
        session_active: bool,
    ) {
        let mut st = self.lock();
        st.prune_expired(now);
        st.bt_handoff_auth_until = None;
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
        st.record_suppressed(bt_mac, controller_id, peer_ip, SuppressionKind::Forgotten);
        if remaining_controllers == 0 {
            st.explicit_pairing_until = None;
            st.hold = HoldMode::Open;
        } else if let HoldMode::PairingWindow { until, .. } = st.hold
            && now < until
        {
            st.hold = HoldMode::PairingWindow {
                until,
                restore_user_disconnect: true,
            };
        } else {
            st.hold = HoldMode::UserDisconnected;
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

    #[cfg(test)]
    pub fn record_peer_disconnected(
        &self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        let now = Instant::now();
        let mut st = self.lock();
        st.prune_expired(now);
        st.bt_handoff_auth_until = None;
        if matches!(st.hold, HoldMode::TargetedConnect { .. }) {
            st.hold = HoldMode::Open;
        }
        st.record_suppressed(
            bt_mac,
            controller_id,
            peer_ip,
            SuppressionKind::Displaced {
                expires_with_pairing_until: None,
                persist_after_pairing_exit: true,
            },
        );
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
    ) -> Result<u32, String> {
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
        Ok(st.coex.begin_bootstrap_handoff())
    }

    pub fn on_bt_bootstrap_complete(
        &self,
        wifi_creds_sent: bool,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> BootstrapCompleteOutcome {
        let now = Instant::now();
        let mut st = self.lock();
        let audio_ready = self.audio_output_ready.load(Ordering::Acquire);
        let was_deferred = !audio_ready && st.bt_call_active;
        st.bt_call_active = false;
        let call_transition = CallHijackTransition {
            audio_ready_changed: false,
            audio_ready,
            bt_call_active: false,
            edge: CallHijackEdge::from_flags(was_deferred, false),
        };
        let pending_gen = st.coex.take_pending_bootstrap();
        let pairing_active = st.is_bt_pairing(now);
        let (run_wd, transitioned) = if wifi_creds_sent && let Some(my_gen) = pending_gen {
            st.coex
                .set_off_for_handoff(my_gen, "post_wifi_creds", pairing_active, stop, is_active)
        } else {
            (false, false)
        };
        BootstrapCompleteOutcome {
            call_transition,
            coex_transitioned_to_true: transitioned,
            watchdog_gen: if run_wd { pending_gen } else { None },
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

    pub fn enter_coex_off_if_needed(
        &self,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> CoexEnterOutcome {
        let now = Instant::now();
        let mut st = self.lock();
        if st.coex.is_bootstrap_in_flight() {
            return CoexEnterOutcome::DeferredForBootstrap;
        }
        let pairing_active = st.is_bt_pairing(now);
        let (wd_gen, transitioned) =
            st.coex
                .enter_off_if_needed(reason, pairing_active, stop, is_active);
        if transitioned {
            CoexEnterOutcome::Entered {
                watchdog_gen: wd_gen,
            }
        } else {
            CoexEnterOutcome::Unchanged
        }
    }

    #[cfg(test)]
    pub fn apply_post_creds_coex_off(
        &self,
        my_gen: u32,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (bool, bool) {
        let now = Instant::now();
        let mut st = self.lock();
        let pairing_active = st.is_bt_pairing(now);
        st.coex
            .set_off_for_handoff(my_gen, "post_wifi_creds", pairing_active, stop, is_active)
    }

    #[cfg(test)]
    pub fn allocate_handoff_gen_for_test(&self) -> u32 {
        let mut st = self.lock();
        let g = st.coex.begin_bootstrap_handoff();
        st.coex.clear_pending_bootstrap();
        g
    }

    #[cfg(test)]
    pub fn enter_coex_session_live_for_test(&self, stop: &AtomicBool) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        let pairing_active = st.is_bt_pairing(now);
        st.coex.enter_session_live(pairing_active, stop)
    }

    pub fn restore_coex_if_gen(
        &self,
        expected_gen: u32,
        reason: &str,
        is_active: impl FnOnce() -> bool,
    ) -> bool {
        self.lock()
            .coex
            .restore_if_gen(expected_gen, reason, is_active)
    }

    pub fn restore_coex_unconditional(&self, reason: &str) -> bool {
        self.lock().coex.restore_unconditional(reason)
    }

    #[cfg(test)]
    pub fn set_user_disconnected(&self, active: bool) {
        let mut st = self.lock();
        if active {
            st.hold = HoldMode::UserDisconnected;
        } else if matches!(st.hold, HoldMode::UserDisconnected) {
            st.hold = HoldMode::Open;
        } else if let HoldMode::PairingWindow {
            ref mut restore_user_disconnect,
            ..
        } = st.hold
        {
            *restore_user_disconnect = false;
        }
    }
}
