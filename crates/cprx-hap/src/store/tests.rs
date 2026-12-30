// SPDX-License-Identifier: GPL-3.0-or-later

use super::format::{PKCS8_V2_DER_PREFIX, PKCS8_V2_DER_PUB_TAG};
use super::*;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn fresh_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cprx-hap-store-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn atomic_save_reload_corrupt_backup_and_debug_redaction() {
    let dir = fresh_test_dir("json");
    let path = dir.join("homekit.json");

    let mut store = PairingStore::load_or_init(&path).unwrap();
    assert_eq!(store.format(), StoreFormat::Json);
    let id = store.device_id().to_string();
    let pk = store.public_key_bytes();

    let peer_sk = SigningKey::from_bytes(&[0x55; 32]);
    let peer_pk = peer_sk.verifying_key().to_bytes();
    store
        .upsert_controller("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(), peer_pk)
        .unwrap();

    let dbg = format!("{store:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&to_hex(&store.seed.0)));

    let reloaded = PairingStore::load_or_init(&path).unwrap();
    assert_eq!(reloaded.device_id(), id);
    assert_eq!(reloaded.public_key_bytes(), pk);
    // Case-insensitive lookup works for uppercase iOS UUIDs too!
    assert!(
        reloaded
            .find_controller("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
            .is_some()
    );

    // Corrupt file is backed up rather than silently clobbered.
    fs::write(&path, b"not-json").unwrap();
    let recovered = PairingStore::load_or_init(&path).unwrap();
    assert_ne!(recovered.device_id(), id);
    assert!(dir.join("homekit.json.corrupt").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exact_151_byte_binary_homekit_bin_roundtrip() {
    let dir = fresh_test_dir("bin");
    let path = dir.join("homekit.bin");

    let mut store = PairingStore::load_or_init(&path).unwrap();
    assert_eq!(store.format(), StoreFormat::BinaryHomekitBin);
    assert_eq!(fs::read(&path).unwrap().len(), 102);

    let peer_sk = SigningKey::from_bytes(&[0x66; 32]);
    let peer_pk = peer_sk.verifying_key().to_bytes();
    store
        .upsert_controller("11223344-5566-4777-8888-99aabbccddee".into(), peer_pk)
        .unwrap();

    let raw = fs::read(&path).unwrap();
    assert_eq!(
        raw.len(),
        151,
        "1 controller homekit.bin MUST be exact 151 bytes"
    );
    assert_eq!(raw[0], 0x53);
    assert_eq!(&raw[1..17], &PKCS8_V2_DER_PREFIX);
    assert_eq!(&raw[49..52], &PKCS8_V2_DER_PUB_TAG);
    assert_eq!(raw[84], 0x10);
    assert_eq!(raw[101], 1);
    assert_eq!(raw[102], 0x10);
    assert_eq!(&raw[119..151], &peer_pk);

    let reloaded = PairingStore::load_existing(&path).unwrap();
    assert_eq!(reloaded.format(), StoreFormat::BinaryHomekitBin);
    assert_eq!(reloaded.device_id(), store.device_id());
    assert_eq!(reloaded.public_key_bytes(), store.public_key_bytes());
    assert!(
        reloaded
            .find_controller("11223344-5566-4777-8888-99AABBCCDDEE")
            .is_some()
    );

    // External ClearAllPairings removing homekit.bin on disk clears in-memory controllers
    fs::remove_file(&path).unwrap();
    store.sync_from_disk();
    assert_eq!(store.paired_count(), 0);
    assert!(
        store
            .find_controller("11223344-5566-4777-8888-99aabbccddee")
            .is_none()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_four_file_migration_converges_atomically() {
    let dir = fresh_test_dir("migrate-4file");
    let homekit_path = dir.join("homekit.bin");
    let map_path = dir.join("bt-controller-map.txt");
    let bt_last_path = dir.join("bt-last.txt");
    let channels_path = dir.join("bt-rfcomm-channels.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";

    // Build legacy 200-byte binary homekit.bin + all 3 legacy sidecar files.
    let mut legacy = PairingStore::load_or_init(&homekit_path).unwrap();
    let pk_a = SigningKey::from_bytes(&[0x11; 32])
        .verifying_key()
        .to_bytes();
    let pk_b = SigningKey::from_bytes(&[0x22; 32])
        .verifying_key()
        .to_bytes();
    legacy.upsert_controller(cid_a.into(), pk_a).unwrap();
    legacy.upsert_controller(cid_b.into(), pk_b).unwrap();
    assert_eq!(legacy.format(), StoreFormat::BinaryHomekitBin);
    assert_eq!(fs::read(&homekit_path).unwrap().len(), 200);

    fs::write(
        &map_path,
        format!("aa:bb:cc:dd:ee:01 {cid_a}\n{mac_b} {cid_b}\nbad line\n"),
    )
    .unwrap();
    fs::write(&bt_last_path, "aa:bb:cc:dd:ee:01\n").unwrap();
    fs::write(
        &channels_path,
        "# comment\naa:bb:cc:dd:ee:01=19\nAA:BB:CC:DD:EE:02=1\nAA:BB:CC:DD:EE:03=99\n",
    )
    .unwrap();

    let mut store = PairingStore::load_or_init(&homekit_path).unwrap();
    let report = store.migrate_legacy_bt_files(&bt_last_path);
    assert!(report.migrated && report.persisted);
    assert_eq!(report.imported_controller_mappings, 2);
    assert_eq!(report.imported_rfcomm_channels, 2);
    assert!(report.imported_last_bt_mac);
    assert_eq!(report.removed_legacy_files, 3);
    assert!(report.skipped_symlinks.is_empty() && report.deferred_err.is_none());

    assert!(!map_path.exists() && !bt_last_path.exists() && !channels_path.exists());
    assert_eq!(store.format(), StoreFormat::Json);
    #[cfg(unix)]
    assert_eq!(
        fs::symlink_metadata(&homekit_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let reloaded = PairingStore::load_existing(&homekit_path).unwrap();
    assert_eq!(reloaded.format(), StoreFormat::Json);
    assert_eq!(reloaded.paired_count(), 2);
    assert!(reloaded.find_controller(cid_a).is_some() && reloaded.find_controller(cid_b).is_some());
    assert_eq!(reloaded.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(reloaded.controller_for_mac(mac_b), Some(cid_b));
    assert_eq!(reloaded.mac_for_controller(cid_a), Some(mac_a));
    assert_eq!(reloaded.mac_for_controller(cid_b), Some(mac_b));
    assert_eq!(reloaded.rfcomm_channel(mac_a), Some(19));
    assert_eq!(reloaded.rfcomm_channel(mac_b), Some(1));
    assert_eq!(reloaded.last_bt_mac(), Some(mac_a));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn steady_state_unchanged_setters_and_repeat_migration_perform_zero_disk_writes() {
    let dir = fresh_test_dir("zero-write");
    let homekit_path = dir.join("homekit.bin");
    let bt_last_path = dir.join("bt-last.txt");
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "AA:BB:CC:DD:EE:01";

    let mut store = PairingStore::load_or_init(&homekit_path).unwrap();
    let pk_a = SigningKey::from_bytes(&[0x11; 32])
        .verifying_key()
        .to_bytes();
    store.upsert_controller(cid_a.into(), pk_a).unwrap();
    assert!(store.set_last_bt_mac(mac_a).unwrap());
    assert!(store.set_rfcomm_channel(mac_a, 19).unwrap());
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap(),
        BindControllerMacOutcome::Bound
    );

    #[cfg(unix)]
    let ino_before = fs::symlink_metadata(&homekit_path).unwrap().ino();
    assert!(!store.migrate_legacy_bt_files(&bt_last_path).migrated);
    assert!(!store.set_last_bt_mac("aa:bb:cc:dd:ee:01").unwrap());
    assert!(!store.set_rfcomm_channel(mac_a, 19).unwrap());
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap(),
        BindControllerMacOutcome::Unchanged
    );
    assert!(!store.try_flush_pending().unwrap());
    #[cfg(unix)]
    assert_eq!(
        fs::symlink_metadata(&homekit_path).unwrap().ino(),
        ino_before,
        "unchanged steady-state operations must never rewrite the store file"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atomic_forget_peer_preserves_other_phone_and_blocks_other_phone_wipe() {
    let dir = fresh_test_dir("forget-atomic");
    let path = dir.join("homekit.bin");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let mac_c = "AA:BB:CC:DD:EE:03";
    let pk_a = SigningKey::from_bytes(&[0x31; 32])
        .verifying_key()
        .to_bytes();
    let pk_b = SigningKey::from_bytes(&[0x32; 32])
        .verifying_key()
        .to_bytes();

    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(cid_a.into(), pk_a).unwrap();
    store.upsert_controller(cid_b.into(), pk_b).unwrap();
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap(),
        BindControllerMacOutcome::Bound
    );
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_b, cid_b).unwrap(),
        BindControllerMacOutcome::Bound
    );
    assert!(store.set_rfcomm_channel(mac_a, 19).unwrap());
    assert!(store.set_rfcomm_channel(mac_b, 5).unwrap());
    assert!(store.set_last_bt_mac(mac_a).unwrap());

    let out_a = store.forget_peer(Some("aa:bb:cc:dd:ee:01"), None).unwrap();
    assert!(out_a.removed_controller && out_a.cleared_last_bt_mac);
    assert_eq!(out_a.removed_controller_id.as_deref(), Some(cid_a));
    assert_eq!(out_a.matched, ForgetMatchSource::PeerMap);
    assert_eq!(out_a.remaining_controllers, 1);

    let reloaded = PairingStore::load_existing(&path).unwrap();
    assert_eq!(reloaded.paired_count(), 1);
    assert!(reloaded.find_controller(cid_a).is_none() && reloaded.find_controller(cid_b).is_some());
    assert_eq!(reloaded.controller_for_mac(mac_a), None);
    assert_eq!(reloaded.rfcomm_channel(mac_a), None);
    assert_eq!(reloaded.controller_for_mac(mac_b), Some(cid_b));
    assert_eq!(reloaded.rfcomm_channel(mac_b), Some(5));
    assert_eq!(reloaded.last_bt_mac(), None);

    // Forgetting unmapped Phone C must NOT delete Phone B when sole controller is mapped to B.
    let out_c = store.forget_peer(Some(mac_c), None).unwrap();
    assert!(!out_c.removed_controller);
    assert_eq!(out_c.matched, ForgetMatchSource::OtherPhoneMapped);
    assert_eq!(out_c.remaining_controllers, 1);
    assert!(store.find_controller(cid_b).is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn forget_by_controller_id_single_fallback_and_clear_all_pairings() {
    let dir = fresh_test_dir("forget-clear");
    let path = dir.join("homekit.bin");
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let pk_a = SigningKey::from_bytes(&[0x31; 32])
        .verifying_key()
        .to_bytes();
    let pk_b = SigningKey::from_bytes(&[0x32; 32])
        .verifying_key()
        .to_bytes();

    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(cid_b.into(), pk_b).unwrap();
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_b, cid_b).unwrap(),
        BindControllerMacOutcome::Bound
    );
    assert!(store.set_last_bt_mac(mac_b).unwrap());

    let out_b = store.forget_peer(None, Some(cid_b)).unwrap();
    assert!(out_b.removed_controller && out_b.cleared_last_bt_mac);
    assert_eq!(out_b.resolved_bt_mac.as_deref(), Some(mac_b));
    assert_eq!(out_b.remaining_controllers, 0);
    assert!(store.bt_peers().is_empty());

    // Single-controller fallback works when sole controller has no MAC mapping yet.
    store.upsert_controller(cid_a.into(), pk_a).unwrap();
    let out_fallback = store.forget_peer(Some(mac_a), None).unwrap();
    assert!(out_fallback.removed_controller);
    assert_eq!(
        out_fallback.matched,
        ForgetMatchSource::SingleControllerFallback
    );
    assert_eq!(out_fallback.remaining_controllers, 0);

    // Clear all wipes controllers, peers, and last_bt_mac atomically.
    store.upsert_controller(cid_b.into(), pk_b).unwrap();
    assert!(store.set_last_bt_mac(mac_b).unwrap());
    assert!(store.set_rfcomm_channel(mac_b, 7).unwrap());
    assert!(store.clear_all_pairings().unwrap());
    let after_clear = PairingStore::load_existing(&path).unwrap();
    assert_eq!(after_clear.paired_count(), 0);
    assert!(after_clear.bt_peers().is_empty());
    assert_eq!(after_clear.last_bt_mac(), None);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn symlink_refusal_and_deferred_readonly_migration_flush_cleanly() {
    let dir = fresh_test_dir("symlink-ro");
    let homekit_path = dir.join("homekit.bin");
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, b"untouched").unwrap();

    // Symlink at primary homekit path is refused fail-closed.
    std::os::unix::fs::symlink(&decoy, &homekit_path).unwrap();
    assert!(PairingStore::load_or_init(&homekit_path).is_err());
    assert_eq!(fs::read(&decoy).unwrap(), b"untouched");
    fs::remove_file(&homekit_path).unwrap();

    // Symlinks at legacy sidecar paths are skipped without reading or unlinking.
    let mut store = PairingStore::load_or_init(&homekit_path).unwrap();
    let map_link = dir.join("bt-controller-map.txt");
    let last_link = dir.join("bt-last.txt");
    let ch_link = dir.join("bt-rfcomm-channels.txt");
    std::os::unix::fs::symlink(&decoy, &map_link).unwrap();
    std::os::unix::fs::symlink(&decoy, &last_link).unwrap();
    std::os::unix::fs::symlink(&decoy, &ch_link).unwrap();

    let report = store.migrate_legacy_bt_files(&last_link);
    assert!(!report.migrated);
    assert_eq!(report.skipped_symlinks.len(), 3);
    assert!(
        map_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&decoy).unwrap(), b"untouched");
    fs::remove_file(&map_link).unwrap();
    fs::remove_file(&last_link).unwrap();
    fs::remove_file(&ch_link).unwrap();

    // Deferred read-only migration: test only when non-root (root bypasses 0500 mode).
    // SAFETY: `geteuid` has no preconditions and returns the current process effective UID.
    if unsafe { libc::geteuid() } != 0 {
        let ro_dir = dir.join("ro");
        fs::create_dir_all(&ro_dir).unwrap();
        let ro_homekit = ro_dir.join("homekit.bin");
        let ro_last = ro_dir.join("bt-last.txt");
        let ro_ch = ro_dir.join("bt-rfcomm-channels.txt");
        let mut ro_store = PairingStore::load_or_init(&ro_homekit).unwrap();
        let pk_a = SigningKey::from_bytes(&[0x44; 32])
            .verifying_key()
            .to_bytes();
        ro_store
            .upsert_controller("11111111-1111-4111-8111-111111111111".into(), pk_a)
            .unwrap();
        fs::write(&ro_last, "AA:BB:CC:DD:EE:09\n").unwrap();
        fs::write(&ro_ch, "AA:BB:CC:DD:EE:09=12\n").unwrap();

        // Make directory read-only so save fails, simulating early-boot EROFS.
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let deferred = ro_store.migrate_legacy_bt_files(&ro_last);
        assert!(deferred.migrated);
        assert!(!deferred.persisted);
        assert!(deferred.deferred_err.is_some());
        assert!(ro_store.has_pending_flush());
        // Live in memory immediately, legacy files untouched on disk!
        assert_eq!(ro_store.last_bt_mac(), Some("AA:BB:CC:DD:EE:09"));
        assert_eq!(ro_store.rfcomm_channel("AA:BB:CC:DD:EE:09"), Some(12));
        assert!(ro_last.exists());
        assert!(ro_ch.exists());
        // sync_from_disk() must NOT wipe unflushed in-memory BT state!
        ro_store.sync_from_disk();
        assert_eq!(ro_store.last_bt_mac(), Some("AA:BB:CC:DD:EE:09"));
        assert_eq!(ro_store.rfcomm_channel("AA:BB:CC:DD:EE:09"), Some(12));

        // Storage remounts RW -> try_flush_pending persists JSON & unlinks legacy files.
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ro_store.try_flush_pending().unwrap());
        assert!(!ro_store.has_pending_flush());
        assert!(!ro_last.exists());
        assert!(!ro_ch.exists());
        let final_disk = PairingStore::load_existing(&ro_homekit).unwrap();
        assert_eq!(final_disk.format(), StoreFormat::Json);
        assert_eq!(final_disk.last_bt_mac(), Some("AA:BB:CC:DD:EE:09"));
        assert_eq!(final_disk.rfcomm_channel("AA:BB:CC:DD:EE:09"), Some(12));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clear_last_bt_mac_if_matches_preserves_other_phone_without_writing() {
    let dir = fresh_test_dir("scoped-last-mac-clear");
    let path = dir.join("homekit.bin");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";

    let mut store = PairingStore::load_or_init(&path).unwrap();
    assert!(store.set_last_bt_mac(mac_a).unwrap());

    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&path).unwrap().ino()
    };

    // Non-matching or malformed target must preserve Phone A's last_bt_mac with zero writes.
    assert!(!store.clear_last_bt_mac_if_matches(Some(mac_b)).unwrap());
    assert!(
        !store
            .clear_last_bt_mac_if_matches(Some("not-a-mac"))
            .unwrap()
    );
    assert_eq!(store.last_bt_mac(), Some(mac_a));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino_before);
    }

    // Matching MAC (case-insensitive) clears once; repeat is a zero-write no-op.
    assert!(
        store
            .clear_last_bt_mac_if_matches(Some("aa:bb:cc:dd:ee:01"))
            .unwrap()
    );
    assert_eq!(store.last_bt_mac(), None);
    #[cfg(unix)]
    let ino_after_clear = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&path).unwrap().ino()
    };
    assert!(!store.clear_last_bt_mac_if_matches(Some(mac_a)).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino_after_clear);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clear_rfcomm_channels_batches_into_one_write_and_skips_when_empty() {
    let dir = fresh_test_dir("batch-clear-rfcomm-ch");
    let path = dir.join("homekit.bin");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let mac_c = "AA:BB:CC:DD:EE:03";
    let cid_a = "11111111-1111-4111-8111-111111111111";

    let pk_a = SigningKey::from_bytes(&[0x41; 32])
        .verifying_key()
        .to_bytes();
    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(cid_a.into(), pk_a).unwrap();
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap(),
        BindControllerMacOutcome::Bound
    );
    assert!(store.set_rfcomm_channel(mac_a, 1).unwrap());
    assert!(store.set_rfcomm_channel(mac_b, 5).unwrap());
    assert!(store.set_rfcomm_channel(mac_c, 9).unwrap());

    // Batch clear_rfcomm_channels wipes all 3 channels atomically in one write, prunes empty
    // peers (B, C), and preserves Phone A's controller_id mapping.
    assert!(store.clear_rfcomm_channels().unwrap());
    assert_eq!(store.rfcomm_channel(mac_a), None);
    assert_eq!(store.rfcomm_channel(mac_b), None);
    assert_eq!(store.rfcomm_channel(mac_c), None);
    assert_eq!(store.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(store.bt_peers().len(), 1);

    #[cfg(unix)]
    let ino_after_ch_clear = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&path).unwrap().ino()
    };
    assert!(!store.clear_rfcomm_channels().unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino_after_ch_clear);
    }

    let reloaded = PairingStore::load_existing(&path).unwrap();
    assert_eq!(reloaded.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(reloaded.rfcomm_channel(mac_a), None);
    assert_eq!(reloaded.bt_peers().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn try_flush_pending_retries_legacy_cleanup_without_rewriting_homekit_bin() {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: `geteuid` has no preconditions and returns the current process effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let dir = fresh_test_dir("cleanup-only-flush");
    let rw_dir = dir.join("rw");
    let ro_sidecar_dir = dir.join("ro-sidecars");
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_sidecar_dir).unwrap();

    let homekit_path = rw_dir.join("homekit.bin");
    let ro_last = ro_sidecar_dir.join("bt-last.txt");
    let ro_ch = ro_sidecar_dir.join("bt-rfcomm-channels.txt");
    fs::write(&ro_last, "AA:BB:CC:DD:EE:09\n").unwrap();
    fs::write(&ro_ch, "AA:BB:CC:DD:EE:09=12\n").unwrap();

    let mut store = PairingStore::load_or_init(&homekit_path).unwrap();
    // Make the sidecar directory non-writable while homekit.bin's directory stays writable.
    fs::set_permissions(&ro_sidecar_dir, fs::Permissions::from_mode(0o500)).unwrap();

    let report = store.migrate_legacy_bt_files(&ro_last);
    assert!(report.migrated);
    assert!(report.persisted);
    assert_eq!(report.removed_legacy_files, 0);
    assert!(store.has_pending_flush());
    let ino_before = fs::metadata(&homekit_path).unwrap().ino();

    // Repeated try_flush_pending retries (and no-op forget_peer) must NOT rewrite homekit.bin.
    assert!(!store.try_flush_pending().unwrap());
    assert!(!store.try_flush_pending().unwrap());
    assert!(store.has_pending_flush());
    assert_eq!(fs::metadata(&homekit_path).unwrap().ino(), ino_before);

    let noop = store.forget_peer(Some("AA:BB:CC:DD:EE:FF"), None).unwrap();
    assert!(!noop.removed_controller && !noop.removed_peer_metadata);
    assert_eq!(fs::metadata(&homekit_path).unwrap().ino(), ino_before);

    // sync_from_disk() while homekit.bin is unchanged must preserve pending_legacy_cleanup.
    store.sync_from_disk();
    assert!(store.has_pending_flush());
    assert_eq!(fs::metadata(&homekit_path).unwrap().ino(), ino_before);

    // Once the sidecar directory becomes writable, try_flush_pending unlinks legacy files
    // without touching homekit.bin.
    fs::set_permissions(&ro_sidecar_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(store.try_flush_pending().unwrap());
    assert!(!store.has_pending_flush());
    assert!(!ro_last.exists());
    assert!(!ro_ch.exists());
    assert_eq!(fs::metadata(&homekit_path).unwrap().ino(), ino_before);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sync_from_disk_preserves_ro_controller_mutations_until_flush_or_external_change() {
    // SAFETY: `geteuid` has no preconditions and returns the current process effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let dir = fresh_test_dir("sync-ro-controllers");
    let path = dir.join("homekit.bin");
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let cid_c = "33333333-3333-4333-8333-333333333333";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let pk_a = SigningKey::from_bytes(&[0x51; 32])
        .verifying_key()
        .to_bytes();
    let pk_b = SigningKey::from_bytes(&[0x52; 32])
        .verifying_key()
        .to_bytes();
    let pk_c = SigningKey::from_bytes(&[0x53; 32])
        .verifying_key()
        .to_bytes();

    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(cid_a.into(), pk_a).unwrap();
    store.upsert_controller(cid_b.into(), pk_b).unwrap();
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap(),
        BindControllerMacOutcome::Bound
    );

    // Simulate read-only storage: forget_peer and upsert_controller mutate in-memory state and
    // leave dirty=true while disk still holds the pre-RO file bytes.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let (forget_out, forget_err) = store.forget_peer_with_persist_status(Some(mac_a), None);
    assert!(forget_err.is_some());
    assert!(forget_out.removed_controller);
    assert_eq!(forget_out.removed_controller_id.as_deref(), Some(cid_a));
    assert_eq!(forget_out.resolved_bt_mac.as_deref(), Some(mac_a));
    assert_eq!(forget_out.remaining_controllers, 1);
    assert!(store.has_pending_flush());
    assert!(store.find_controller(cid_a).is_none());
    assert!(store.upsert_controller(cid_c.into(), pk_c).is_err());
    assert!(store.find_controller(cid_c).is_some());

    // sync_from_disk() must NOT resurrect forgotten Phone A or wipe pending Phone C while
    // on-disk bytes match our last loaded/saved SHA-256 fingerprint.
    store.sync_from_disk();
    assert!(store.has_pending_flush());
    assert!(store.find_controller(cid_a).is_none());
    assert!(store.find_controller(cid_b).is_some());
    assert!(store.find_controller(cid_c).is_some());

    // Remount RW -> try_flush_pending persists the exact deferred mutations durably.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(store.try_flush_pending().unwrap());
    assert!(!store.has_pending_flush());
    let reloaded = PairingStore::load_existing(&path).unwrap();
    assert!(reloaded.find_controller(cid_a).is_none());
    assert!(reloaded.find_controller(cid_b).is_some());
    assert!(reloaded.find_controller(cid_c).is_some());

    // External deletion (ClearAllPairings) still clears in-memory state immediately.
    fs::remove_file(&path).unwrap();
    store.sync_from_disk();
    assert_eq!(store.paired_count(), 0);
    assert!(store.bt_peers().is_empty());
    assert_eq!(store.last_bt_mac(), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn forget_unmapped_controller_id_preserves_other_mapped_peer_rfcomm_and_last_bt_mac() {
    let dir = fresh_test_dir("forget-unmapped-cid");
    let path = dir.join("homekit.bin");
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_unmapped = "AA:BB:CC:DD:EE:09";
    let pk_a = SigningKey::from_bytes(&[0x61; 32])
        .verifying_key()
        .to_bytes();
    let pk_b = SigningKey::from_bytes(&[0x62; 32])
        .verifying_key()
        .to_bytes();

    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(cid_a.into(), pk_a).unwrap();
    store.upsert_controller(cid_b.into(), pk_b).unwrap();
    assert_eq!(
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap(),
        BindControllerMacOutcome::Bound
    );
    store.set_rfcomm_channel(mac_a, 7).unwrap();
    store.set_rfcomm_channel(mac_unmapped, 11).unwrap();
    store.set_last_bt_mac(mac_a).unwrap();

    // Forgetting unmapped cid_b must drop cid_b and clear unmapped RFCOMM entries while
    // preserving mapped Peer A's controller mapping, RFCOMM channel, and last_bt_mac.
    let out = store.forget_peer(None, Some(cid_b)).unwrap();
    assert!(out.removed_controller);
    assert_eq!(out.removed_controller_id.as_deref(), Some(cid_b));
    assert_eq!(out.resolved_bt_mac, None);
    assert_eq!(out.remaining_controllers, 1);
    assert!(!out.cleared_last_bt_mac);
    assert!(store.find_controller(cid_a).is_some());
    assert!(store.find_controller(cid_b).is_none());
    assert_eq!(store.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(store.rfcomm_channel(mac_a), Some(7));
    assert_eq!(store.rfcomm_channel(mac_unmapped), None);
    assert_eq!(store.last_bt_mac(), Some(mac_a));

    // Malformed bt_mac without a controller_id must be a strict no-op.
    let bad = store.forget_peer(Some("not-a-valid-mac"), None).unwrap();
    assert!(!bad.removed_controller);
    assert!(!bad.removed_peer_metadata);
    assert!(!bad.cleared_last_bt_mac);
    assert_eq!(bad.remaining_controllers, 1);
    assert_eq!(store.rfcomm_channel(mac_a), Some(7));
    assert_eq!(store.last_bt_mac(), Some(mac_a));

    let _ = fs::remove_dir_all(&dir);
}
