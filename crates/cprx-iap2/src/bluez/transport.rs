// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean transport boundary traits separating BlueZ I/O (`cprx-iap2::bluez`) from daemon
//! connection/pairing policy and unified persistence (`cprxd`).

use crate::bt_cache::{
    bt_rfcomm_channels_path, clear_bt_last, clear_bt_rfcomm_channels, is_read_only_fs_err,
    normalize_mac, read_bt_last, read_bt_rfcomm_channel, remove_bt_rfcomm_channel, write_bt_last,
    write_bt_rfcomm_channel,
};
use std::path::PathBuf;
use std::time::Instant;

/// Authoritative connection/pairing policy queried by the BlueZ transport layer.
///
/// Implementations own all pairing-window, user-disconnect, target-pinning, and peer-suppression
/// decisions so `cprx-iap2::bluez` stays strictly a thin transport without duplicated state.
pub trait BtTransportPolicy: Send + Sync + 'static {
    /// Returns `true` while an explicit `SetPairingMode` window is active at `now`.
    fn is_explicit_pairing_active(&self, now: Instant) -> bool;

    /// Returns `true` when unprompted outbound BT paging must be suppressed at `now`.
    fn is_paging_suppressed(&self, now: Instant) -> bool;

    /// Filters outbound paging candidates according to active target pinning and peer suppression.
    fn filter_paging_candidates(&self, candidates: Vec<String>, now: Instant) -> Vec<String>;

    /// Evaluates an incoming `Device1.Connected=true` / `ServicesResolved=true` signal,
    /// returning `true` iff the peer is allowed to wake outbound paging.
    fn on_device_connected(
        &self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool;

    /// Evaluates an inbound `Profile1.NewConnection` RFCOMM request, returning `true` iff
    /// the peer is allowed to start BT iAP2 bootstrap.
    fn on_inbound_profile_connection(
        &self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool;

    /// Returns `true` when the daemon has armed a paired sequential BT bootstrap handoff
    /// (`pending_bootstrap_gen` in flight) and expects `cprx-iap2-bt` to fast-close RFCOMM and
    /// complete synchronous ACL teardown rather than entering a passive unpaired hold.
    fn is_bootstrap_handoff_in_flight(&self) -> bool {
        false
    }
}

/// Default permissive [`BtTransportPolicy`] for standalone `cprx-iap2` usage and unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllBtPolicy;

impl BtTransportPolicy for AllowAllBtPolicy {
    fn is_explicit_pairing_active(&self, _now: Instant) -> bool {
        false
    }

    fn is_paging_suppressed(&self, _now: Instant) -> bool {
        false
    }

    fn filter_paging_candidates(&self, candidates: Vec<String>, _now: Instant) -> Vec<String> {
        candidates
    }

    fn on_device_connected(
        &self,
        _peer_mac: Option<&str>,
        _now: Instant,
        _external_pairing_active: bool,
    ) -> bool {
        true
    }

    fn on_inbound_profile_connection(
        &self,
        _peer_mac: Option<&str>,
        _now: Instant,
        _external_pairing_active: bool,
    ) -> bool {
        true
    }
}

/// Persistent cache abstraction for `last_bt_mac` and learned outbound iAP2 RFCOMM channels.
///
/// `cprxd` backs this directly with its unified `PairingStore`; standalone callers can use
/// [`LegacyFileBtPeerCache`].
pub trait BtPeerCache: Send + Sync + 'static {
    fn last_bt_mac(&self) -> Option<String>;

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String>;

    fn clear_last_bt_mac(&self);

    /// Clears `last_bt_mac` when `target_mac` is `None` or matches the currently cached MAC.
    /// Malformed `Some(...)` targets are ignored fail-closed.
    fn clear_last_bt_mac_if_matches(&self, target_mac: Option<&str>) {
        match target_mac {
            None => self.clear_last_bt_mac(),
            Some(raw) => {
                let Some(target) = normalize_mac(raw) else {
                    return;
                };
                if self.last_bt_mac().as_deref() == Some(target.as_str()) {
                    self.clear_last_bt_mac();
                }
            }
        }
    }

    fn rfcomm_channel(&self, peer_mac: &str) -> Option<u8>;

    fn set_rfcomm_channel(&self, peer_mac: &str, channel: u8) -> Result<(), String>;

    fn remove_rfcomm_channel(&self, peer_mac: &str) -> Result<(), String>;

    fn clear_rfcomm_channels(&self);

    /// Returns `true` when `peer_mac` is already associated with a persisted HAP controller
    /// pairing (fast reconnect path). Standalone/legacy caches default to `true`; `cprxd`'s
    /// unified `PairingStore` overrides this per peer so first-time unpaired phones keep RFCOMM
    /// and the BR/EDR ACL alive while the user completes iOS's `"Use CarPlay?"` prompts.
    fn is_peer_hap_paired(&self, _peer_mac: &str) -> bool {
        true
    }
}

/// Standalone file-backed [`BtPeerCache`] (`bt-last.txt` + sibling `bt-rfcomm-channels.txt`)
/// for unit tests and non-daemon callers.
#[derive(Debug, Clone)]
pub struct LegacyFileBtPeerCache {
    bt_cache_path: PathBuf,
}

impl LegacyFileBtPeerCache {
    pub fn new(bt_cache_path: PathBuf) -> Self {
        Self { bt_cache_path }
    }
}

impl BtPeerCache for LegacyFileBtPeerCache {
    fn last_bt_mac(&self) -> Option<String> {
        read_bt_last(&self.bt_cache_path)
    }

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String> {
        match write_bt_last(&self.bt_cache_path, peer_mac) {
            Ok(()) => Ok(()),
            Err(e) if is_read_only_fs_err(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear_last_bt_mac(&self) {
        clear_bt_last(&self.bt_cache_path);
    }

    fn rfcomm_channel(&self, peer_mac: &str) -> Option<u8> {
        let ch_path = bt_rfcomm_channels_path(&self.bt_cache_path);
        read_bt_rfcomm_channel(&ch_path, peer_mac)
    }

    fn set_rfcomm_channel(&self, peer_mac: &str, channel: u8) -> Result<(), String> {
        let ch_path = bt_rfcomm_channels_path(&self.bt_cache_path);
        match write_bt_rfcomm_channel(&ch_path, peer_mac, channel) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_err(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn remove_rfcomm_channel(&self, peer_mac: &str) -> Result<(), String> {
        let ch_path = bt_rfcomm_channels_path(&self.bt_cache_path);
        match remove_bt_rfcomm_channel(&ch_path, peer_mac) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_err(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear_rfcomm_channels(&self) {
        let ch_path = bt_rfcomm_channels_path(&self.bt_cache_path);
        clear_bt_rfcomm_channels(&ch_path);
    }
}
