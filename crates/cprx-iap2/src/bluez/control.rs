// SPDX-License-Identifier: GPL-3.0-or-later
//! Public `BluezControl` runtime handle for pairing mode, paging pauses, and ACL disconnects.

use super::BT_CONNECT_TARGET_WINDOW;
use super::disconnect::{BtAclDisconnectResult, disconnect_peer_sync, dispatch_async_disconnect};
use super::shared::BluezShared;
use crate::bt_cache::{
    bt_rfcomm_channels_path, clear_bt_last, clear_bt_rfcomm_channels, parse_mac, read_bt_last,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Runtime handle allowing the AirPlay session to pause BT paging or disconnect BT ACL.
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
            if let Ok(mut p) = self.shared.pause_paging.lock() {
                p.clear();
            }
            if let Ok(mut h) = self.shared.hold.lock() {
                h.clear();
            }
        }
    }

    /// Enters bounded Bluetooth pairing mode (`SetPairingMode { active: true }`):
    /// suppresses unprompted background paging for `timeout`, disconnects any active BT ACL
    /// (preserving `bt-last.txt`), and holds off the previous peer while immediately allowing
    /// any newly paired peer (or user-initiated inbound same-phone tap) to connect.
    pub fn enter_pairing_mode(&self, timeout: Duration, displaced_mac: Option<String>) {
        let now = Instant::now();
        let valid_displaced = displaced_mac
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| parse_mac(m).is_some());
        let resolved_mac = self.shared.resolve_target_mac(valid_displaced.clone());
        if let Ok(mut h) = self.shared.hold.lock() {
            h.arm_pairing(resolved_mac.as_deref(), now, timeout);
        }
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.defer_at_least(now, Duration::from_millis(500));
        }
        self.request_disconnect(valid_displaced, false);
    }

    /// Exits Bluetooth pairing mode (`SetPairingMode { active: false }`), clearing the
    /// bounded pairing hold while preserving any pre-existing indefinite user-disconnect hold
    /// and keeping any pairing-displaced peer out of background paging until explicitly reconnected.
    pub fn exit_pairing_mode(&self) {
        let now = Instant::now();
        let still_user_disconnected = self
            .shared
            .hold
            .lock()
            .map(|mut h| {
                h.clear_pairing();
                h.is_user_disconnected()
            })
            .unwrap_or(false);
        let cleared_pause = self
            .shared
            .pause_paging
            .lock()
            .map(|mut p| p.clear_generic(now))
            .unwrap_or(true);
        if cleared_pause
            && !still_user_disconnected
            && !self.shared.wifi_carplay_active.load(Ordering::Relaxed)
            && let Ok(mut pg) = self.shared.pager.lock()
        {
            pg.reset_and_arm(now, Duration::from_millis(300));
        }
    }

    /// Clears suppression (`ConnectSession`) and immediately triggers active paging.
    /// When `mac` is `Some(valid_mac)`, pins outbound paging + inbound BT acceptance strictly
    /// to `valid_mac` for `BT_CONNECT_TARGET_WINDOW` (120 s) while preserving any OTHER phone's
    /// suppression so a displaced phone can never hijack a targeted 2-phone switch over BT.
    pub fn resume_connect(&self, mac: Option<String>) {
        let now = Instant::now();
        let valid_target = mac
            .map(|s| s.to_ascii_uppercase())
            .filter(|s| parse_mac(s).is_some());
        if let Ok(mut h) = self.shared.hold.lock() {
            if let Some(ref target) = valid_target {
                h.arm_connect_target(target, now, BT_CONNECT_TARGET_WINDOW);
            } else {
                h.clear();
            }
        }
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

    /// Refreshes the bounded `BT_CONNECT_TARGET_WINDOW` (120 s) deadline when `peer_mac`
    /// matches the currently targeted/pinned peer (e.g. on `AclConnected` / `WifiCredentialsSent`).
    pub fn refresh_connect_target(&self, peer_mac: &str) {
        if let Ok(mut h) = self.shared.hold.lock() {
            h.refresh_connect_target(peer_mac, Instant::now(), BT_CONNECT_TARGET_WINDOW);
        }
    }

    /// Clears explicit pairing and user-disconnect suppression once a newly bootstrapped peer
    /// finishes BT iAP2 `WifiCredentialsSent` (keeping any displaced phone suppressed and
    /// refreshing the target pin for `peer_mac` across the `"Use CarPlay?"` consent dwell).
    pub fn clear_explicit_pairing_mode_for_handoff(&self, peer_mac: Option<&str>) {
        if let Ok(mut h) = self.shared.hold.lock() {
            h.clear_for_handoff(peer_mac, Instant::now(), BT_CONNECT_TARGET_WINDOW);
        }
    }

    /// Temporarily pauses outbound BT paging (monotonic extension; never shortens an active
    /// longer post-creds handoff pause).
    pub fn pause_paging_for(&self, dur: Duration) {
        if let Ok(mut g) = self.shared.pause_paging.lock() {
            g.pause_generic(Instant::now(), dur);
        }
    }

    /// Pauses outbound BT paging after `WifiCredentialsSent` for `peer_mac` (`45 s` unpaired /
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

    pub fn request_disconnect(&self, mac: Option<String>, clear_cache: bool) {
        let resolved_before_clear = self.shared.resolve_target_mac(mac.clone());
        if clear_cache {
            clear_bt_last(&self.shared.cfg.bt_cache_path);
            if let Some(ref peer) = resolved_before_clear
                && let Ok(mut rc) = self.shared.refused_rfcomm.lock()
            {
                rc.clear_peer(peer);
            }
            if let Ok(mut g) = self.shared.last_connected_mac.lock() {
                *g = None;
            }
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
            *guard = Some(match guard.take() {
                Some((prev_mac, prev_clear)) => (mac.or(prev_mac), clear_cache || prev_clear),
                None => (mac, clear_cache),
            });
        }
    }

    /// Handles CarPlay `disableBluetooth` while a wireless session is active.
    pub fn disable_bluetooth_for_session(&self, mac: Option<String>, disconnect_acl: bool) {
        self.shared
            .wifi_carplay_active
            .store(true, Ordering::SeqCst);
        self.shared
            .disable_bt_for_session
            .store(true, Ordering::SeqCst);
        self.pause_paging_for(Duration::from_secs(10));
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.defer_at_least(Instant::now(), Duration::from_secs(10));
        }
        if disconnect_acl {
            self.request_disconnect(mac, false);
        }
    }

    /// Synchronously disconnects the target peer BT ACL (kernel MGMT primary, BlueZ D-Bus
    /// fallback) and waits up to `timeout` for disconnect confirmation.
    pub fn disconnect_and_wait(
        &self,
        mac: Option<String>,
        clear_cache: bool,
        timeout: Duration,
    ) -> BtAclDisconnectResult {
        if clear_cache {
            clear_bt_last(&self.shared.cfg.bt_cache_path);
            if let Ok(mut g) = self.shared.last_connected_mac.lock() {
                *g = None;
            }
            self.pause_paging_for(Duration::from_secs(2));
            if let Ok(mut pg) = self.shared.pager.lock() {
                pg.defer_at_least(Instant::now(), Duration::from_secs(2));
            }
        }
        let Some(peer_mac) = self.shared.resolve_target_mac(mac) else {
            return BtAclDisconnectResult {
                peer_mac: None,
                confirmed: true,
                elapsed_ms: 0,
                via: "none",
                error: None,
            };
        };
        let already_disc = self
            .shared
            .acl_disconnected
            .lock()
            .map(|ad| !ad.should_execute_disconnect(&peer_mac))
            .unwrap_or(false);
        if already_disc {
            return BtAclDisconnectResult {
                peer_mac: Some(peer_mac),
                confirmed: true,
                elapsed_ms: 0,
                via: "skipped_already_disconnected",
                error: None,
            };
        }
        let res = disconnect_peer_sync(&self.shared.cfg.hci, &peer_mac, timeout);
        if let Ok(mut ad) = self.shared.acl_disconnected.lock() {
            ad.record_disconnect_result(&peer_mac, res.confirmed, res.error.is_some());
        }
        res
    }

    /// Disconnects the target BT peer and arms explicit user-disconnect suppression.
    pub fn request_disconnect_user(
        &self,
        mac: Option<String>,
        clear_cache: bool,
        preserve_pairing_bound: bool,
    ) {
        let now = Instant::now();
        let resolved_mac = mac
            .clone()
            .or_else(|| {
                self.shared
                    .last_connected_mac
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
            })
            .or_else(|| read_bt_last(&self.shared.cfg.bt_cache_path));
        if let Ok(mut h) = self.shared.hold.lock() {
            h.arm_user_disconnect(resolved_mac.as_deref(), now, preserve_pairing_bound, true);
        }
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.defer_at_least(now, Duration::from_secs(2));
        }
        self.request_disconnect(mac, clear_cache);
    }

    /// Arms user-disconnect suppression & defers outbound paging WITHOUT issuing a blind
    /// `Device1.Disconnect()` against `last_connected_mac` / `bt-last.txt`.
    pub fn suppress_user_disconnect_without_acl_drop(&self, preserve_pairing_bound: bool) {
        let now = Instant::now();
        if let Ok(mut h) = self.shared.hold.lock() {
            h.arm_user_disconnect(None, now, preserve_pairing_bound, true);
        }
        if let Ok(mut pg) = self.shared.pager.lock() {
            pg.defer_at_least(now, Duration::from_secs(2));
        }
    }

    /// Handles `ClearPairings` (and `ForgetDevice` when removing the last remaining pairing).
    pub fn clear_all_pairings_disconnect(&self) {
        self.clear_all_pairings_disconnect_peer(None);
    }

    /// Variant of [`Self::clear_all_pairings_disconnect`] targeting an explicit `target_mac`
    /// when known (falling back to in-memory `last_connected_mac` / `bt-last.txt`).
    pub fn clear_all_pairings_disconnect_peer(&self, target_mac: Option<String>) {
        let now = Instant::now();
        let last_mem = self
            .shared
            .last_connected_mac
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let active_mac = target_mac
            .filter(|m| parse_mac(m).is_some())
            .or(last_mem)
            .or_else(|| read_bt_last(&self.shared.cfg.bt_cache_path));
        clear_bt_last(&self.shared.cfg.bt_cache_path);
        clear_bt_rfcomm_channels(&bt_rfcomm_channels_path(&self.shared.cfg.bt_cache_path));
        if let Ok(mut rc) = self.shared.refused_rfcomm.lock() {
            rc.clear_all();
        }
        if let Ok(mut p) = self.shared.pause_paging.lock() {
            p.clear();
        }
        if let Ok(mut h) = self.shared.hold.lock() {
            h.clear_all_pairings();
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
