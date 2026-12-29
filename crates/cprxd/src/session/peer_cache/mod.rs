// SPDX-License-Identifier: GPL-3.0-or-later
//! Unified `PairingStore`-backed implementation of `cprx_iap2::bluez::BtPeerCache`.
//!
//! Eliminates fragmented `bt-last.txt` and `bt-rfcomm-channels.txt` writes by storing
//! `last_bt_mac` and learned outbound RFCOMM channels atomically inside `PairingStore`.

use crate::{cprx_err, cprx_life};
use cprx_hap::HapError;
use cprx_hap::store::{PairingStore, is_read_only_fs_error};
use cprx_iap2::bluez::BtPeerCache;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Loads the persistent [`PairingStore`] (respecting opt-in `CPRX_BENCH_KEYS=1` override),
/// runs one-time migration of legacy fragmented BT sidecar files when using the primary path,
/// and logs lifecycle readiness.
pub fn load_and_migrate_pairing_store(
    homekit_path: &Path,
    bt_cache_path: &Path,
) -> Result<Arc<Mutex<PairingStore>>, HapError> {
    let mut store = PairingStore::load_with_bench_override(homekit_path)?;
    if store.path() == homekit_path {
        let report = store.migrate_legacy_bt_files(bt_cache_path);
        if report.migrated {
            cprx_life!(
                "PAIRING_STORE_MIGRATED",
                "persisted={} maps={} channels={} last_mac={} removed_files={} deferred_err={:?}",
                report.persisted,
                report.imported_controller_mappings,
                report.imported_rfcomm_channels,
                report.imported_last_bt_mac,
                report.removed_legacy_files,
                report.deferred_err
            );
        }
        for link in &report.skipped_symlinks {
            cprx_err!(
                "PAIRING_STORE_MIGRATE_SYMLINK_SKIPPED: refusing symlink {}",
                link.display()
            );
        }
        for err in &report.read_errors {
            cprx_err!("PAIRING_STORE_MIGRATE_READ_ERR: {err}");
        }
    }
    cprx_life!(
        "PAIRING_STORE_READY",
        "format={:?} device_id={} paired_controllers={} bt_peers={}",
        store.format(),
        store.device_id(),
        store.paired_count(),
        store.bt_peers().len()
    );
    Ok(Arc::new(Mutex::new(store)))
}

/// Adapter exposing `Arc<Mutex<PairingStore>>` as [`BtPeerCache`] for `cprx-iap2::bluez`.
pub struct PairingStoreBtPeerCache {
    store: Arc<Mutex<PairingStore>>,
}

impl PairingStoreBtPeerCache {
    #[allow(dead_code)]
    pub fn new(store: Arc<Mutex<PairingStore>>) -> Self {
        Self { store }
    }
}

impl BtPeerCache for PairingStoreBtPeerCache {
    fn last_bt_mac(&self) -> Option<String> {
        self.store
            .lock()
            .ok()
            .and_then(|s| s.last_bt_mac().map(ToOwned::to_owned))
    }

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String> {
        let mut s = self
            .store
            .lock()
            .map_err(|_| "PairingStore lock poisoned".to_string())?;
        match s.set_last_bt_mac(peer_mac) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_error(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear_last_bt_mac(&self) {
        if let Ok(mut s) = self.store.lock() {
            let _ = s.clear_last_bt_mac();
        }
    }

    fn clear_last_bt_mac_if_matches(&self, target_mac: Option<&str>) {
        if let Ok(mut s) = self.store.lock() {
            let _ = s.clear_last_bt_mac_if_matches(target_mac);
        }
    }

    fn rfcomm_channel(&self, peer_mac: &str) -> Option<u8> {
        self.store.lock().ok()?.rfcomm_channel(peer_mac)
    }

    fn set_rfcomm_channel(&self, peer_mac: &str, channel: u8) -> Result<(), String> {
        let mut s = self
            .store
            .lock()
            .map_err(|_| "PairingStore lock poisoned".to_string())?;
        match s.set_rfcomm_channel(peer_mac, channel) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_error(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn remove_rfcomm_channel(&self, peer_mac: &str) -> Result<(), String> {
        let mut s = self
            .store
            .lock()
            .map_err(|_| "PairingStore lock poisoned".to_string())?;
        match s.remove_rfcomm_channel(peer_mac) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_error(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear_rfcomm_channels(&self) {
        if let Ok(mut s) = self.store.lock() {
            let _ = s.clear_rfcomm_channels();
        }
    }

    fn is_peer_hap_paired(&self, peer_mac: &str) -> bool {
        self.store
            .lock()
            .ok()
            .and_then(|s| {
                s.controller_for_mac(peer_mac)
                    .map(|cid| s.find_controller(cid).is_some())
            })
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests;
