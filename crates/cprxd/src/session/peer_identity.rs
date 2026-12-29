// SPDX-License-Identifier: GPL-3.0-or-later
//! Local adapter identity, active peer tracking, PairingStore lookups, and transport control handles.

use super::SharedRuntimeState;
use crate::{cprx_err, cprx_life};
use cprx_hap::store::is_read_only_fs_error;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::rtsp_wire::normalize_ip;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct AdapterMacs {
    wifi_mac_upper: String,
    wifi_bssid: [u8; 6],
    bt_mac_upper: String,
    bt_mac_bytes: [u8; 6],
}

/// Encapsulates local Wi-Fi and Bluetooth adapter MAC/BSSID identity under a single lock.
pub(super) struct AdapterIdentityState {
    macs: Mutex<AdapterMacs>,
}

impl AdapterIdentityState {
    pub(super) fn new(
        wifi_mac_upper: String,
        wifi_bssid: [u8; 6],
        bt_mac_upper: String,
        bt_mac_bytes: [u8; 6],
    ) -> Self {
        Self {
            macs: Mutex::new(AdapterMacs {
                wifi_mac_upper,
                wifi_bssid,
                bt_mac_upper,
                bt_mac_bytes,
            }),
        }
    }

    pub(super) fn macs_upper(&self) -> (String, String) {
        self.macs
            .lock()
            .map(|g| (g.wifi_mac_upper.clone(), g.bt_mac_upper.clone()))
            .unwrap_or_default()
    }

    pub(super) fn bssid_and_bt_bytes(&self) -> ([u8; 6], [u8; 6]) {
        const FALLBACK: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        self.macs
            .lock()
            .map(|g| (g.wifi_bssid, g.bt_mac_bytes))
            .unwrap_or((FALLBACK, FALLBACK))
    }

    pub(super) fn update_wifi(&self, mac_upper: String, bssid: [u8; 6]) {
        if let Ok(mut g) = self.macs.lock() {
            g.wifi_mac_upper = mac_upper;
            g.wifi_bssid = bssid;
        }
    }

    pub(super) fn update_bt(&self, mac_upper: String, bytes: [u8; 6]) {
        if let Ok(mut g) = self.macs.lock() {
            g.bt_mac_upper = mac_upper;
            g.bt_mac_bytes = bytes;
        }
    }
}

impl SharedRuntimeState {
    pub(super) fn adapter_macs_upper(&self) -> (String, String) {
        self.adapter.macs_upper()
    }

    pub(super) fn adapter_bssid_and_bt_bytes(&self) -> ([u8; 6], [u8; 6]) {
        self.adapter.bssid_and_bt_bytes()
    }

    #[allow(dead_code)]
    pub fn update_wifi_iface(&self, mac_upper: String, bssid: [u8; 6]) {
        self.adapter.update_wifi(mac_upper, bssid);
        self.info.invalidate_cache();
    }

    #[allow(dead_code)]
    pub fn update_bt_adapter_mac(&self, mac_upper: String, bytes: [u8; 6]) {
        self.adapter.update_bt(mac_upper, bytes);
        self.info.invalidate_cache();
    }

    /// Records the most recently active Bluetooth peer MAC so the subsequent HAP Pair-Verify
    /// can persist a 1:1 `bt_mac -> controller_id` mapping in unified `PairingStore`, AND arms
    /// the bounded BT handoff authorization window allowing `POST /pair-setup` for this phone.
    ///
    /// Defense-in-depth: if an explicit `TargetedConnect` is active for a *different* phone
    /// outside a pairing window, refuses to release the non-target phone or arm `pair-setup`.
    #[allow(dead_code)]
    pub fn record_bt_peer_mac(&self, peer_mac: &str) {
        let Some(norm) = normalize_mac(peer_mac) else {
            return;
        };
        let mapped_cid = self.lookup_controller_for_mac(&norm);
        if let Err(target_mac) =
            self.policy
                .on_bt_acl_connected(Instant::now(), &norm, mapped_cid.as_deref())
        {
            cprx_life!(
                "BT_PEER_MISMATCH_IGNORED",
                "peer_mac={norm} target_mac={target_mac} source=acl_connected"
            );
            return;
        }
        if let Ok(mut g) = self.last_bt_peer_mac.lock() {
            *g = Some((norm, Instant::now()));
        }
    }

    pub fn lookup_mac_for_controller(&self, controller_id: &str) -> Option<String> {
        let s = self.store.lock().ok()?;
        s.mac_for_controller(controller_id).map(ToOwned::to_owned)
    }

    pub fn lookup_controller_for_mac(&self, bt_mac: &str) -> Option<String> {
        let s = self.store.lock().ok()?;
        s.controller_for_mac(bt_mac).map(ToOwned::to_owned)
    }

    /// Resolves `bt_mac`'s mapped HAP `controller_id` only when that controller key still exists
    /// in `PairingStore` (fails closed to unpaired if a mapping is absent or stale).
    pub fn lookup_paired_controller_for_mac(&self, bt_mac: &str) -> Option<String> {
        let s = self.store.lock().ok()?;
        let cid = s.controller_for_mac(bt_mac)?;
        s.find_controller(cid).map(|_| cid.to_owned())
    }

    /// Returns `true` iff at least one paired controller in `PairingStore` is NOT currently
    /// suppressed (so displacing the sole paired phone via "Pair New Phone" leaves 0 eligible
    /// paired controllers until a fresh BT handoff arrives or the user explicitly reconnects it).
    pub fn has_eligible_paired_controllers(&self) -> bool {
        let cids = self
            .store
            .lock()
            .map(|s| s.controller_ids())
            .unwrap_or_default();
        self.policy.has_eligible_paired_controllers(&cids)
    }

    /// Returns `true` iff `POST /pair-setup` (creating a new HAP controller pairing) is authorized:
    /// requires an active fresh BT iAP2 handoff window and no active pairing/disconnect suppression.
    pub fn is_pair_setup_allowed(&self) -> bool {
        self.policy.is_pair_setup_allowed()
    }

    /// Returns `true` when `cprx-mdns` should actively advertise `_airplay._tcp` and browse for
    /// `_carplay-ctrl._tcp` peers: requires idle session, no global suppression, no pre-ACC
    /// active-call deferral, AND either at least one unsuppressed paired HAP controller or an
    /// active fresh BT iAP2 handoff window.
    #[allow(dead_code)]
    pub fn can_advertise_mdns(&self) -> bool {
        !self.session_ctl.is_active()
            && !self.policy.is_autoconnect_suppressed()
            && !self.policy.is_call_hijack_deferred()
            && (self.has_eligible_paired_controllers() || self.policy.is_pair_setup_allowed())
    }

    /// Returns `true` when `CarPlayCtrlInviter` MUST suppress outbound `/ctrl-int/1/connect`
    /// invitations (pairing/disconnect suppression, pre-ACC active-call deferral, or zero eligible
    /// paired controllers without a fresh BT handoff).
    #[allow(dead_code)]
    pub fn should_suppress_ctrl_invite(&self) -> bool {
        self.policy.is_autoconnect_suppressed()
            || self.policy.is_call_hijack_deferred()
            || (!self.has_eligible_paired_controllers() && !self.policy.is_pair_setup_allowed())
    }

    pub fn record_active_session_peer(&self, controller_id: &str, peer_ip: IpAddr) {
        if let Ok(mut g) = self.active_session_peer.lock() {
            *g = Some((controller_id.to_string(), normalize_ip(peer_ip)));
        }
    }

    pub fn active_session_peer(&self) -> Option<(String, IpAddr)> {
        self.active_session_peer.lock().ok().and_then(|g| g.clone())
    }

    /// Returns `(peer_ip, bt_mac)` for the active verified CarPlay session peer (head-unit-agnostic
    /// metadata surfaced in `SESSION_CONNECTED` and `ContinuityEvent::SessionState` so hosts can
    /// inspect active peer identity or clean up idle displaced Wi-Fi stations).
    pub fn active_session_peer_meta(&self) -> (Option<String>, Option<String>) {
        match self.active_session_peer() {
            Some((cid, ip)) => (Some(ip.to_string()), self.lookup_mac_for_controller(&cid)),
            None => (None, None),
        }
    }

    pub fn clear_active_session_peer(&self) {
        if let Ok(mut g) = self.active_session_peer.lock() {
            *g = None;
        }
    }

    #[cfg(test)]
    pub fn record_peer_disconnected(
        &self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        self.policy
            .record_peer_disconnected(bt_mac, controller_id, peer_ip);
    }

    #[cfg(test)]
    pub fn begin_targeted_connect(&self, norm_bt_mac: &str, mapped_cid: Option<&str>) {
        let _ =
            self.policy
                .begin_connect(Instant::now(), Some(norm_bt_mac), mapped_cid, &self.stop);
    }

    pub fn is_peer_ip_suppressed(&self, peer_ip: IpAddr) -> bool {
        self.policy.is_peer_ip_suppressed(peer_ip)
    }

    #[allow(dead_code)]
    pub fn has_suppressed_peers(&self) -> bool {
        self.policy.has_suppressed_peers()
    }

    #[allow(dead_code)]
    pub fn active_connect_target_bt_mac(&self) -> Option<String> {
        self.policy.active_connect_target_bt_mac()
    }

    /// Returns `true` iff `_carplay-ctrl._tcp` peer `peer` is permitted to trigger Wi-Fi coex
    /// transition and outbound `/ctrl-int/1/connect` invitation.
    #[allow(dead_code)]
    pub fn should_invite_mdns_peer(&self, peer: &CarPlayCtrlPeer) -> bool {
        let paired_cids = self
            .store
            .lock()
            .map(|s| s.controller_ids())
            .unwrap_or_default();
        self.policy
            .should_invite_mdns_peer(peer, &paired_cids, self.session_ctl.is_active())
    }

    /// Returns `true` when pre-auth RTSP radio switches (`bt_coex_state=0`, `pause_bt_paging`)
    /// MUST be deferred until `on_pair_verify_ok`.
    pub fn should_defer_preauth_rtsp_radio_switch(&self) -> bool {
        self.policy.should_defer_preauth_rtsp_radio_switch()
    }

    /// Validates a HAP Pair-Verify authenticated `controller_id` from `peer_ip` before M4 is sent.
    /// Rejects explicitly disconnected/forgotten controllers or non-target phones during a targeted
    /// `ConnectSession`, recording `peer_ip` as suppressed and restoring BT coex + paging if idle.
    pub fn should_allow_verified_controller(&self, controller_id: &str, peer_ip: IpAddr) -> bool {
        let norm_ip = normalize_ip(peer_ip);
        let mapped_mac = self.lookup_mac_for_controller(controller_id);
        if let Err(rej) = self.policy.should_allow_verified_controller(
            controller_id,
            mapped_mac.as_deref(),
            peer_ip,
        ) {
            cprx_life!(
                "PEER_RECONNECT_REJECTED",
                "controller_id={controller_id} peer_ip={norm_ip} mapped_mac={mapped_mac:?} target_mac={:?} mismatch_target={} suppressed_cid={} suppressed_mac={}",
                rej.target_mac,
                rej.mismatch_target,
                rej.suppressed_cid,
                rej.suppressed_mac
            );
            if !self.session_ctl.is_active() {
                self.restore_bt_coex("peer_suppressed");
                self.clear_bt_paging_pause();
            }
            return false;
        }
        true
    }

    /// Associates a HAP-verified `controller_id` with its Bluetooth peer MAC inside unified
    /// `PairingStore`.
    ///
    /// Uses a fresh (`<= 120 s`) BT ACL/iAP2 peer MAC when available, falling back to cached
    /// `last_bt_mac` ONLY when neither `controller_id` nor that cached MAC is already mapped
    /// to another phone (preventing cross-phone misattribution in multi-phone households).
    pub fn associate_verified_controller(&self, controller_id: &str) {
        let fresh_bt = self
            .last_bt_peer_mac
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .and_then(|(mac, ts)| (ts.elapsed() <= Duration::from_secs(120)).then_some(mac));

        let Ok(mut store) = self.store.lock() else {
            return;
        };
        let target_mac = if let Some(mac) = fresh_bt {
            Some(mac)
        } else if store.mac_for_controller(controller_id).is_none() {
            store
                .last_bt_mac()
                .filter(|mac| store.controller_for_mac(mac).is_none())
                .map(ToOwned::to_owned)
        } else {
            None
        };

        if let Some(mac) = target_mac {
            match store.associate_controller_mac(&mac, controller_id) {
                Ok(true) => cprx_life!(
                    "BT_CONTROLLER_MAP",
                    "action=upsert bt_mac={mac} controller_id={controller_id}"
                ),
                Ok(false) => {}
                Err(e) if is_read_only_fs_error(&e) => {}
                Err(e) => cprx_err!(
                    "BT_CONTROLLER_MAP save failed ({}): {e}",
                    store.path().display()
                ),
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn set_mdns_ctl(&self, ctl: cprx_rtsp::mdns::MdnsControl) {
        if let Ok(mut g) = self.mdns_ctl.lock() {
            *g = Some(ctl);
        }
    }

    pub fn boost_mdns_discovery(&self) {
        #[cfg(test)]
        self.mdns_boost_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.boost_discovery();
        }
    }

    pub fn send_mdns_goodbye(&self) {
        #[cfg(test)]
        self.mdns_goodbye_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.send_goodbye();
        }
    }

    pub fn clear_mdns_peer_cache(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_peer_cache();
        }
    }

    #[allow(dead_code)]
    pub fn set_ctrl_inviter(&self, inviter: CarPlayCtrlInviter) {
        if let Ok(mut g) = self.ctrl_inviter.lock() {
            *g = Some(inviter);
        }
    }

    pub fn clear_ctrl_inviter_peers(&self) {
        #[cfg(test)]
        self.ctrl_inviter_clear_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.clear_peers();
        }
    }

    pub fn pause_ctrl_inviter(&self, dur: Duration) {
        #[cfg(test)]
        self.ctrl_inviter_pause_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.pause_for(dur);
        }
    }

    pub fn clear_ctrl_inviter_pause(&self) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.clear_pause();
        }
    }

    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    pub fn set_bt_ctl(&self, ctl: cprx_iap2::bluez::dbus_impl::BluezControl) {
        if let Ok(mut g) = self.bt_ctl.lock() {
            *g = Some(ctl);
        }
    }

    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    pub(super) fn bt_ctl(&self) -> Option<cprx_iap2::bluez::dbus_impl::BluezControl> {
        self.bt_ctl.lock().ok().and_then(|g| g.clone())
    }

    pub fn pause_bt_paging(&self, dur: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.bt_ctl() {
            ctl.pause_paging_for(dur);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = dur;
    }

    pub fn pause_bt_paging_post_creds(&self, peer_mac: Option<&str>, dur: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.bt_ctl() {
            ctl.pause_paging_for_post_creds(peer_mac, dur);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = (peer_mac, dur);
    }

    pub fn clear_bt_paging_pause(&self) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.bt_ctl() {
            ctl.clear_paging_pause();
        }
    }

    /// Cancels any active first-time unpaired post-`WifiCredentialsSent` BT RFCOMM hold so
    /// `cprx-iap2-bt` exits within `<= 50 ms` once Wi-Fi CarPlay arrives.
    pub fn cancel_bt_post_creds_rfcomm_hold(&self) {
        #[cfg(test)]
        self.bt_rfcomm_hold_cancel_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.bt_ctl() {
            ctl.cancel_post_creds_rfcomm_hold();
        }
    }

    #[allow(dead_code)]
    pub fn disconnect_bt_acl_keep_cache(&self, peer_mac: Option<String>) {
        #[cfg(test)]
        if self.cfg.options.bt_disable_on_iap2
            && let Ok(mut calls) = self.bt_acl_disconnect_calls.lock()
        {
            calls.push(peer_mac.clone());
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if self.cfg.options.bt_disable_on_iap2
            && let Some(ctl) = self.bt_ctl()
        {
            ctl.request_disconnect(peer_mac, false);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = peer_mac;
    }
}
