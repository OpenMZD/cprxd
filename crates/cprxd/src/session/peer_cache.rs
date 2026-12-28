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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ContinuityCommand;

    #[test]
    fn forget_other_phone_preserves_primary_last_bt_mac_and_peer_cache_uses_atomic_writes() {
        let (dir, st, _stop) = super::super::continuity_tests::make_test_state("forget-2phone");
        let mac_a = "AA:BB:CC:DD:EE:01";
        let mac_b = "AA:BB:CC:DD:EE:02";
        let cid_a = "11111111-1111-4111-8111-111111111111";
        let cid_b = "22222222-2222-4222-8222-222222222222";
        {
            let mut s = st.store.lock().unwrap();
            s.upsert_controller(cid_a.into(), [0x11; 32]).unwrap();
            s.upsert_controller(cid_b.into(), [0x22; 32]).unwrap();
            s.associate_controller_mac(mac_a, cid_a).unwrap();
            s.associate_controller_mac(mac_b, cid_b).unwrap();
            s.set_rfcomm_channel(mac_a, 1).unwrap();
            s.set_rfcomm_channel(mac_b, 5).unwrap();
            s.set_last_bt_mac(mac_a).unwrap();
        }

        // Forgetting Phone B must remove only Phone B and leave Phone A's last_bt_mac intact.
        st.handle_continuity_command(ContinuityCommand::ForgetDevice {
            bt_mac: Some(mac_b.into()),
            controller_id: None,
        });
        let homekit_path = st.cfg.homekit_path.clone();
        #[cfg(unix)]
        let ino_after_forget = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&homekit_path).unwrap().ino()
        };

        let cache = PairingStoreBtPeerCache::new(Arc::clone(&st.store));
        assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));
        assert_eq!(cache.rfcomm_channel(mac_a), Some(1));
        assert_eq!(cache.rfcomm_channel(mac_b), None);

        // MAC-scoped clear targeting Phone B leaves Phone A's last_bt_mac intact with 0 writes.
        cache.clear_last_bt_mac_if_matches(Some(mac_b));
        assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&homekit_path).unwrap().ino(),
                ino_after_forget
            );
        }

        // MAC-scoped clear targeting Phone A clears it once; repeating performs 0 extra writes.
        cache.clear_last_bt_mac_if_matches(Some(mac_a));
        assert_eq!(cache.last_bt_mac(), None);
        #[cfg(unix)]
        let ino_after_a_clear = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&homekit_path).unwrap().ino()
        };
        cache.clear_last_bt_mac_if_matches(Some(mac_a));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&homekit_path).unwrap().ino(),
                ino_after_a_clear
            );
        }

        // Batch clear_rfcomm_channels wipes all peers in one atomic write; second call does 0 writes.
        cache.set_rfcomm_channel(mac_a, 2).unwrap();
        cache.set_rfcomm_channel(mac_b, 6).unwrap();
        cache.clear_rfcomm_channels();
        assert_eq!(cache.rfcomm_channel(mac_a), None);
        assert_eq!(cache.rfcomm_channel(mac_b), None);
        #[cfg(unix)]
        let ino_after_ch_clear = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&homekit_path).unwrap().ino()
        };
        cache.clear_rfcomm_channels();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&homekit_path).unwrap().ino(),
                ino_after_ch_clear
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disconnect_session_clear_bt_last_scopes_to_target_phone_and_preserves_other_phone() {
        let (dir, st, _stop) = super::super::continuity_tests::make_test_state("disc-2phone");
        let mac_a = "AA:BB:CC:DD:EE:01";
        let mac_b = "AA:BB:CC:DD:EE:02";
        {
            let mut s = st.store.lock().unwrap();
            s.set_last_bt_mac(mac_a).unwrap();
        }
        let homekit_path = st.cfg.homekit_path.clone();
        #[cfg(unix)]
        let ino_before = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&homekit_path).unwrap().ino()
        };

        // DisconnectSession targeting Phone B with clear_bt_last=true must preserve Phone A.
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: true,
            bt_mac: Some(mac_b.into()),
        });
        assert_eq!(st.store.lock().unwrap().last_bt_mac(), Some(mac_a));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&homekit_path).unwrap().ino(), ino_before);
        }

        // DisconnectSession targeting Phone A with clear_bt_last=true clears Phone A cleanly.
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: true,
            bt_mac: Some(mac_a.into()),
        });
        assert_eq!(st.store.lock().unwrap().last_bt_mac(), None);

        // Unscoped DisconnectSession (bt_mac=None) with clear_bt_last=true clears any last_bt_mac.
        st.store.lock().unwrap().set_last_bt_mac(mac_a).unwrap();
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: true,
            bt_mac: None,
        });
        assert_eq!(st.store.lock().unwrap().last_bt_mac(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
