// SPDX-License-Identifier: GPL-3.0-or-later
//! Thin `BluezControl` transport handle for paging schedules, pauses, and ACL disconnects.
//!
//! All pairing/suppression/target-pinning policy lives in `BtTransportPolicy`; `BluezControl`
//! executes strictly transport-level actions against the shared BlueZ runtime.

use super::disconnect::dispatch_async_disconnect;
use super::shared::{BluezShared, DisconnectRequest};
use crate::bt_cache::normalize_mac;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Runtime handle allowing the AirPlay session to drive BT paging, pauses, and ACL teardown.
#[derive(Clone)]
pub struct BluezControl {
    shared: Arc<BluezShared>,
}

impl BluezControl {
    pub(super) fn new(shared: Arc<BluezShared>) -> Self {
        Self { shared }
    }

    pub fn set_wifi_carplay_active(&self, active: bool) {
        self.shared
            .wifi_carplay_active
            .store(active, Ordering::SeqCst);
        if active {
            self.shared.cancel_post_creds_rfcomm_hold();
            if let Ok(mut p) = self.shared.pause_paging.lock() {
                p.clear();
            }
        }
    }

    /// Releases any active unpaired post-`WifiCredentialsSent` RFCOMM hold so `cprx-iap2-bt`
    /// exits promptly (within `<= 50 ms`) once Wi-Fi CarPlay arrives or a control command preempts.
    pub fn cancel_post_creds_rfcomm_hold(&self) {
        self.shared.cancel_post_creds_rfcomm_hold();
    }

    /// Defers the next outbound BT page attempt by at least `dur` without altering policy.
    pub fn defer_paging(&self, dur: Duration) {
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.defer_at_least(Instant::now(), dur);
        }
    }

    /// Invalidates pre-pairing outbound page echo tracking and advances pager generation when an
    /// explicit pairing window opens so pre-pairing in-flight/failed pages cannot suppress or
    /// clobber a fresh re-pair.
    pub fn on_pairing_started(&self) {
        self.shared.cancel_post_creds_rfcomm_hold();
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.on_pairing_started();
        }
    }

    /// Clears any generic paging pause after exiting pairing mode and re-arms outbound paging
    /// when idle and not suppressed by `BtTransportPolicy`.
    pub fn resume_after_pairing_exit(&self) {
        let now = Instant::now();
        let cleared_pause = self
            .shared
            .pause_paging
            .lock()
            .map(|mut p| p.clear_generic(now))
            .unwrap_or(true);
        if cleared_pause
            && !self.shared.cfg.policy.is_paging_suppressed(now)
            && !self.shared.wifi_carplay_active.load(Ordering::Relaxed)
            && let Ok(mut pg) = self.shared.pager.lock()
        {
            pg.reset_and_arm(now, Duration::from_millis(300));
        }
    }

    /// Clears paging pauses and immediately arms an event-triggered outbound BT page.
    pub fn trigger_connect(&self, target_mac: Option<String>) {
        let now = Instant::now();
        let valid_target = target_mac.as_deref().and_then(normalize_mac);
        self.shared.cancel_post_creds_rfcomm_hold();
        if let Ok(mut p) = self.shared.pause_paging.lock() {
            p.clear();
        }
        if let Some(m) = valid_target {
            if let Ok(mut ad) = self.shared.acl_disconnected.lock() {
                ad.on_acl_connected(&m);
            }
            if let Ok(mut g) = self.shared.last_connected_mac.lock() {
                *g = Some(m);
            }
        } else if let Ok(mut ad) = self.shared.acl_disconnected.lock() {
            ad.clear();
        }
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.reset_and_arm_triggered(now, Duration::ZERO);
        }
    }

    /// Temporarily pauses outbound BT paging (monotonic extension; never shortens an active
    /// longer post-creds handoff pause).
    pub fn pause_paging_for(&self, dur: Duration) {
        if let Ok(mut g) = self.shared.pause_paging.lock() {
            g.pause_generic(Instant::now(), dur);
        }
    }

    /// Pauses outbound BT paging after `WifiCredentialsSent` for `peer_mac` (`30 s` unpaired /
    /// `20 s` paired), deferring `BtPagerState` and guarding the pause against same-MAC
    /// `Device1.Connected` / `ServicesResolved` churn while `"Use CarPlay?"` is displayed.
    pub fn pause_paging_for_post_creds(&self, peer_mac: Option<&str>, dur: Duration) {
        let now = Instant::now();
        if let Ok(mut g) = self.shared.pause_paging.lock() {
            g.pause_for_post_creds(peer_mac, now, dur);
        }
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.defer_at_least(now, dur);
        }
    }

    /// Clears any generic outbound BT paging pause while preserving any active
    /// post-`WifiCredentialsSent` handoff pause.
    pub fn clear_paging_pause(&self) {
        if let Ok(mut g) = self.shared.pause_paging.lock() {
            let _ = g.clear_generic(Instant::now());
        }
    }

    /// Resolves `target_mac` (falling back to in-memory `last_connected_mac` and cached
    /// `last_bt_mac`), optionally clears cached peer hints scoped to `mac` (or unconditionally
    /// when `mac` is `None`), and dispatches an async ACL teardown.
    pub fn request_disconnect(&self, mac: Option<String>, clear_cache: bool) {
        let norm_mac = match mac {
            None => None,
            Some(raw) => {
                let Some(valid) = normalize_mac(&raw) else {
                    return;
                };
                Some(valid)
            }
        };
        let targets_active_rfcomm = match norm_mac.as_deref() {
            None => true,
            Some(target) => self
                .shared
                .last_connected_mac
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .is_none_or(|active| active == target),
        };
        if targets_active_rfcomm {
            self.shared.cancel_post_creds_rfcomm_hold();
        }
        let resolved_before_clear = self.shared.resolve_target_mac(norm_mac.clone());
        if clear_cache {
            self.shared
                .cfg
                .peer_cache
                .clear_last_bt_mac_if_matches(norm_mac.as_deref());
            if let Some(ref peer) = resolved_before_clear
                && let Ok(mut rc) = self.shared.refused_rfcomm.lock()
            {
                rc.clear_peer(peer);
            }
            self.shared
                .clear_last_connected_mac_if_matches(norm_mac.as_deref());
            // Pause briefly so a forgotten phone is never re-paged before Disconnect completes.
            self.pause_paging_for(Duration::from_secs(2));
        }
        // If `dbus-daemon` / `bluetoothd` have not come online yet (early deferred boot),
        // fire immediate kernel `MGMT_OP_DISCONNECT` directly without waiting for BlueZ.
        if !self.shared.bluez_online.load(Ordering::Acquire) {
            if let Some(target_mac) = resolved_before_clear {
                dispatch_async_disconnect(&self.shared, target_mac);
            }
            return;
        }
        if let Ok(mut guard) = self.shared.disconnect_req.lock() {
            let req = DisconnectRequest {
                target_mac: resolved_before_clear,
                clear_scope: norm_mac,
                clear_cache,
            };
            if let Some(existing) = guard
                .iter_mut()
                .find(|r| r.target_mac == req.target_mac && r.clear_scope == req.clear_scope)
            {
                existing.clear_cache |= req.clear_cache;
            } else {
                guard.push(req);
            }
        }
    }

    /// Resolves the best known BT peer MAC (`explicit -> last_connected_mac -> peer_cache`)
    /// without mutating transport state.
    pub fn resolve_peer_mac(&self, explicit: Option<&str>) -> Option<String> {
        self.shared.resolve_target_mac(explicit.map(str::to_string))
    }

    /// Handles CarPlay `disableBluetooth` while a wireless session is active.
    pub fn disable_bluetooth_for_session(&self, mac: Option<String>, disconnect_acl: bool) {
        self.shared
            .wifi_carplay_active
            .store(true, Ordering::SeqCst);
        self.shared.cancel_post_creds_rfcomm_hold();
        self.pause_paging_for(Duration::from_secs(10));
        self.defer_paging(Duration::from_secs(10));
        if disconnect_acl {
            self.request_disconnect(mac, false);
        }
    }

    /// Resets transient transport caches and disconnects any active peer after `ClearPairings`
    /// or forgetting the last paired controller.
    pub fn reset_for_cleared_pairings(&self, target_mac: Option<String>) {
        let now = Instant::now();
        self.shared.cancel_post_creds_rfcomm_hold();
        let active_mac = self.shared.resolve_target_mac(target_mac);
        if let Ok(mut g) = self.shared.last_connected_mac.lock() {
            *g = None;
        }
        self.shared.cfg.peer_cache.clear_last_bt_mac();
        self.shared.cfg.peer_cache.clear_rfcomm_channels();
        if let Ok(mut rc) = self.shared.refused_rfcomm.lock() {
            rc.clear_all();
        }
        if let Ok(mut p) = self.shared.pause_paging.lock() {
            p.clear();
        }
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.reset_and_arm(now, Duration::from_secs(2));
        }
        self.request_disconnect(active_mac, true);
    }

    pub fn hci(&self) -> &str {
        &self.shared.cfg.hci
    }
}
