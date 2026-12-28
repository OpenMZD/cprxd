// SPDX-License-Identifier: GPL-3.0-or-later

use super::format::{PKCS8_V2_DER_PREFIX, PKCS8_V2_DER_PUB_TAG};
use super::*;

#[test]
fn atomic_save_reload_corrupt_backup_and_debug_redaction() {
    let dir = std::env::temp_dir().join(format!("cprx-hap-store-json-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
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
    let dir = std::env::temp_dir().join(format!("cprx-hap-store-bin-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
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
