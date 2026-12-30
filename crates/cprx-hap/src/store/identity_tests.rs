// SPDX-License-Identifier: GPL-3.0-or-later
//! Provenance-typed 1:1 `bt_mac <-> controller_id` bijection, authoritative self-heal,
//! and on-load orphan/duplicate sanitization tests for [`PairingStore`].

use super::*;
use crate::pair_setup::{PairSetupCompleted, PairSetupSession};
use crate::srp::{CARPLAY_SETUP_PIN, test_client};
use crate::{aead, hkdf, tlv8};
use ed25519_dalek::{Signer, SigningKey};
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

const MAC_A: &str = "58:E2:8F:45:90:A9";
const MAC_B: &str = "E4:53:41:B8:C2:05";
const MAC_C: &str = "02:AA:BB:CC:DD:03";
const CID_A: &str = "00000000-0000-0000-0000-58e28f4590aa";
const CID_B: &str = "510daff8-c835-484e-98e6-ef6f3bf89479";
const CID_ORPHAN: &str = "99999999-9999-4999-8999-999999999999";

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let dir =
        std::env::temp_dir().join(format!("cprx-hap-id-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn bind_unmapped_refuses_conflicts_without_mutating_or_writing_disk() {
    let dir = tmp_dir("bind-conflict");
    let path = dir.join("homekit.json");
    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(CID_A.into(), [0x11; 32]).unwrap();
    store.upsert_controller(CID_B.into(), [0x22; 32]).unwrap();

    // Invalid inputs are refused cleanly.
    assert_eq!(
        store
            .bind_unmapped_controller_mac("bad-mac", CID_A)
            .unwrap(),
        BindControllerMacOutcome::Invalid
    );
    assert_eq!(
        store
            .bind_unmapped_controller_mac(MAC_A, CID_ORPHAN)
            .unwrap(),
        BindControllerMacOutcome::Invalid
    );

    // Initial unmapped bind succeeds (unverified) and repeats are Unchanged.
    assert_eq!(
        store.bind_unmapped_controller_mac(MAC_A, CID_A).unwrap(),
        BindControllerMacOutcome::Bound
    );
    assert!(!store.is_controller_mac_verified(CID_A));
    assert_eq!(
        store.bind_unmapped_controller_mac(MAC_A, CID_A).unwrap(),
        BindControllerMacOutcome::Unchanged
    );

    // Corrupting attempt (Bug #2 style: trying to rebind MAC_A -> CID_B or MAC_B -> CID_A)
    // MUST return Conflict with zero disk write and zero in-memory mutation!
    let snap_before = fs::read(&path).unwrap();
    assert_eq!(
        store.bind_unmapped_controller_mac(MAC_A, CID_B).unwrap(),
        BindControllerMacOutcome::Conflict {
            existing_controller_for_mac: true,
            existing_mac_for_controller: false,
        }
    );
    assert_eq!(
        store.bind_unmapped_controller_mac(MAC_B, CID_A).unwrap(),
        BindControllerMacOutcome::Conflict {
            existing_controller_for_mac: false,
            existing_mac_for_controller: true,
        }
    );
    assert_eq!(fs::read(&path).unwrap(), snap_before);
    assert_eq!(store.controller_for_mac(MAC_A), Some(CID_A));
    assert_eq!(store.controller_for_mac(MAC_B), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reconcile_authoritative_heals_precorrupted_store_and_skips_steady_state_writes() {
    let dir = tmp_dir("reconcile-heal");
    let path = dir.join("homekit.json");
    let mut store = PairingStore::load_or_init(&path).unwrap();
    store.upsert_controller(CID_A.into(), [0x11; 32]).unwrap();
    store.upsert_controller(CID_B.into(), [0x22; 32]).unwrap();

    // Simulate pre-corrupted store on disk: MAC_A was mistakenly bound to CID_B (unverified).
    assert_eq!(
        store.bind_unmapped_controller_mac(MAC_A, CID_B).unwrap(),
        BindControllerMacOutcome::Bound
    );
    assert!(!store.is_controller_mac_verified(CID_B));

    // Authoritative disableBluetooth from Phone B (MAC_B, CID_B) self-heals MAC_A -> None and
    // binds MAC_B -> CID_B with bt_mac_verified = true!
    let out = store
        .reconcile_authoritative_controller_mac(
            MAC_B,
            CID_B,
            AuthoritativeBtProof::VerifiedSessionDisableBluetooth,
        )
        .unwrap();
    assert_eq!(
        out,
        ReconcileControllerMacOutcome {
            changed: true,
            healed_prev_mac_for_controller: Some(MAC_A.to_string()),
            displaced_controller_from_mac: None,
        }
    );
    assert_eq!(store.controller_for_mac(MAC_A), None);
    assert_eq!(store.controller_for_mac(MAC_B), Some(CID_B));
    assert!(store.is_controller_mac_verified(CID_B));

    // Repeat steady-state reconcile is a pure in-memory no-op (changed=false, 0 disk bytes rewritten).
    let snap = fs::read(&path).unwrap();
    let noop = store
        .reconcile_authoritative_controller_mac(
            MAC_B,
            CID_B,
            AuthoritativeBtProof::VerifiedSessionDisableBluetooth,
        )
        .unwrap();
    assert_eq!(noop, ReconcileControllerMacOutcome::default());
    assert_eq!(fs::read(&path).unwrap(), snap);

    // Reloading from disk preserves bt_mac_verified = true and the healed bijection.
    let reloaded = PairingStore::load_existing(&path).unwrap();
    assert_eq!(reloaded.controller_for_mac(MAC_A), None);
    assert_eq!(reloaded.controller_for_mac(MAC_B), Some(CID_B));
    assert!(reloaded.is_controller_mac_verified(CID_B));

    // Now suppose MAC_A was still pointing to CID_B and Phone A sends authoritative
    // disableBluetooth(MAC_A) with CID_A -> displaces CID_B cleanly.
    let mut store2 = PairingStore::load_or_init(&dir.join("homekit2.json")).unwrap();
    store2.upsert_controller(CID_A.into(), [0x11; 32]).unwrap();
    store2.upsert_controller(CID_B.into(), [0x22; 32]).unwrap();
    store2.bind_unmapped_controller_mac(MAC_A, CID_B).unwrap();
    let out2 = store2
        .reconcile_authoritative_controller_mac(
            MAC_A,
            CID_A,
            AuthoritativeBtProof::VerifiedSessionDisableBluetooth,
        )
        .unwrap();
    assert_eq!(
        out2,
        ReconcileControllerMacOutcome {
            changed: true,
            healed_prev_mac_for_controller: None,
            displaced_controller_from_mac: Some(CID_B.to_string()),
        }
    );
    assert_eq!(store2.controller_for_mac(MAC_A), Some(CID_A));
    assert_eq!(store2.mac_for_controller(CID_B), None);
    assert!(store2.is_controller_mac_verified(CID_A));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_on_load_prunes_orphan_cids_and_prefers_verified_duplicates() {
    let dir = tmp_dir("sanitize-load");
    let path = dir.join("homekit.json");
    let mut seed_store = PairingStore::load_or_init(&path).unwrap();
    seed_store
        .upsert_controller(CID_A.into(), [0x11; 32])
        .unwrap();
    seed_store
        .bind_unmapped_controller_mac(MAC_A, CID_A)
        .unwrap();

    // Inject malformed/duplicate/orphan bt_peers directly into the JSON on disk.
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    v["bt_peers"] = serde_json::json!([
        {
            "bt_mac": MAC_A,
            "controller_id": CID_A,
            "bt_mac_verified": true,
            "rfcomm_channel": 7
        },
        {
            "bt_mac": MAC_B,
            "controller_id": CID_A,
            "bt_mac_verified": false,
            "rfcomm_channel": 9
        },
        {
            "bt_mac": MAC_A,
            "controller_id": CID_ORPHAN,
            "bt_mac_verified": false
        },
        {
            "bt_mac": MAC_C,
            "controller_id": CID_ORPHAN,
            "bt_mac_verified": true
        }
    ]);
    fs::write(&path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();

    let loaded = PairingStore::load_existing(&path).unwrap();
    assert_eq!(loaded.controller_for_mac(MAC_A), Some(CID_A));
    assert!(loaded.is_controller_mac_verified(CID_A));
    assert_eq!(loaded.rfcomm_channel(MAC_A), Some(7));
    // Unverified duplicate CID_A on MAC_B was stripped while preserving its rfcomm_channel.
    assert_eq!(loaded.controller_for_mac(MAC_B), None);
    assert_eq!(loaded.rfcomm_channel(MAC_B), Some(9));
    // Orphan CID_ORPHAN on MAC_C was pruned completely.
    assert_eq!(loaded.controller_for_mac(MAC_C), None);
    assert!(loaded.bt_peers().iter().all(|p| p.bt_mac != MAC_C));

    // Removing CID_A also clears its bt_peers binding cleanly while preserving rfcomm_channel.
    let mut loaded_mut = loaded;
    assert!(loaded_mut.remove_controller(CID_A).unwrap());
    assert_eq!(loaded_mut.controller_for_mac(MAC_A), None);
    assert!(!loaded_mut.is_controller_mac_verified(CID_A));
    assert_eq!(loaded_mut.rfcomm_channel(MAC_A), Some(7));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pair_setup_completed_reports_newly_added_true_then_false_on_rekey() {
    let dir = tmp_dir("ps-newly-added");
    let path = dir.join("homekit.json");
    let mut store = PairingStore::load_or_init(&path).unwrap();

    let run_once = |store: &mut PairingStore, seed: u8| -> PairSetupCompleted {
        let mut sess = PairSetupSession::new();
        let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_METHOD, &[0])]);
        let (m2_wire, done) = sess.handle(&m1, store).unwrap();
        assert!(done.is_none());
        let m2 = tlv8::decode(&m2_wire).unwrap();
        let salt: [u8; 16] = tlv8::find(&m2, tlv8::TAG_SALT).unwrap().try_into().unwrap();
        let b_pub = tlv8::find(&m2, tlv8::TAG_PUBLIC_KEY).unwrap();
        let (a_pub, proof_m1, _, cli_k) =
            test_client::client_exchange(&salt, b_pub, CARPLAY_SETUP_PIN, &[seed; 64]);
        let m3 = tlv8::encode(&[
            (tlv8::TAG_STATE, &[3]),
            (tlv8::TAG_PUBLIC_KEY, &a_pub),
            (tlv8::TAG_PROOF, &proof_m1),
        ]);
        let (_, done) = sess.handle(&m3, store).unwrap();
        assert!(done.is_none());

        let ios_sk = SigningKey::from_bytes(&[seed; 32]);
        let ios_pk = ios_sk.verifying_key().to_bytes();
        let ios_id = CID_A.as_bytes();
        let ios_x = hkdf::hkdf_sha512_32(
            &cli_k,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        );
        let mut ios_info = Vec::new();
        ios_info.extend_from_slice(&ios_x);
        ios_info.extend_from_slice(ios_id);
        ios_info.extend_from_slice(&ios_pk);
        let ios_sig = ios_sk.sign(&ios_info).to_bytes();
        let sub_m5 = tlv8::encode(&[
            (tlv8::TAG_IDENTIFIER, ios_id),
            (tlv8::TAG_PUBLIC_KEY, &ios_pk),
            (tlv8::TAG_SIGNATURE, &ios_sig),
        ]);
        let enc_key = hkdf::hkdf_sha512_32(
            &cli_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        );
        let enc_m5 = aead::seal_vec(&enc_key, &aead::hap_label_nonce(b"PS-Msg05"), &[], &sub_m5);
        let m5 = tlv8::encode(&[(tlv8::TAG_STATE, &[5]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m5)]);
        let (_, done) = sess.handle(&m5, store).unwrap();
        done.expect("M6 completion")
    };

    let first_pk = SigningKey::from_bytes(&[0x31; 32])
        .verifying_key()
        .to_bytes();
    assert_eq!(
        run_once(&mut store, 0x31),
        PairSetupCompleted {
            controller_id: CID_A.into(),
            previous_ltpk: None,
        }
    );
    assert_eq!(
        run_once(&mut store, 0x42),
        PairSetupCompleted {
            controller_id: CID_A.into(),
            previous_ltpk: Some(first_pk),
        }
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_on_load_preserves_verified_record_and_siblings_against_duplicate_unverified_entries() {
    let dir = tmp_dir("sanitize-dup-verified");
    let path = dir.join("homekit.json");
    let mut seed = PairingStore::load_or_init(&path).unwrap();
    seed.upsert_controller(CID_A.into(), [0x11; 32]).unwrap();
    seed.upsert_controller(CID_B.into(), [0x22; 32]).unwrap();
    seed.reconcile_authoritative_controller_mac(
        MAC_A,
        CID_A,
        AuthoritativeBtProof::VerifiedSessionDisableBluetooth,
    )
    .unwrap();

    // Case 1: Verified (MAC_A, CID_A, verified=true) followed by duplicate unverified
    // (MAC_A, CID_A, verified=false) MUST NOT downgrade bt_mac_verified to false.
    // Case 2: Valid sibling (MAC_B, CID_B, verified=false) followed by unverified conflicting
    // (MAC_A, CID_B, verified=false) MUST NOT wipe sibling (MAC_B, CID_B) or overwrite MAC_A.
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    v["bt_peers"] = serde_json::json!([
        {
            "bt_mac": MAC_A,
            "controller_id": CID_A,
            "bt_mac_verified": true,
            "rfcomm_channel": 7
        },
        {
            "bt_mac": MAC_B,
            "controller_id": CID_B,
            "bt_mac_verified": false,
            "rfcomm_channel": 9
        },
        {
            "bt_mac": MAC_A,
            "controller_id": CID_A,
            "bt_mac_verified": false
        },
        {
            "bt_mac": MAC_A,
            "controller_id": CID_B,
            "bt_mac_verified": false
        }
    ]);
    fs::write(&path, serde_json::to_vec_pretty(&v).unwrap()).unwrap();

    let loaded = PairingStore::load_existing(&path).unwrap();
    assert_eq!(loaded.controller_for_mac(MAC_A), Some(CID_A));
    assert!(loaded.is_controller_mac_verified(CID_A));
    assert_eq!(loaded.controller_for_mac(MAC_B), Some(CID_B));
    assert!(!loaded.is_controller_mac_verified(CID_B));
    assert_eq!(loaded.rfcomm_channel(MAC_A), Some(7));
    assert_eq!(loaded.rfcomm_channel(MAC_B), Some(9));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pair_setup_prepare_step_leaves_store_untouched_when_caller_denies_before_commit() {
    use crate::pair_setup::PairSetupAction;

    let dir = tmp_dir("ps-prepare-deny");
    let path = dir.join("homekit.json");
    let mut store = PairingStore::load_or_init(&path).unwrap();
    let orig_pk = [0xAA; 32];
    store.upsert_controller(CID_A.into(), orig_pk).unwrap();
    let disk_before = fs::read(&path).unwrap();

    let mut sess = PairSetupSession::new();
    let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_METHOD, &[0])]);
    let PairSetupAction::Respond(m2_wire) = sess.prepare_step(&m1, &store).unwrap() else {
        panic!("expected M2 Respond");
    };
    let m2 = tlv8::decode(&m2_wire).unwrap();
    let salt: [u8; 16] = tlv8::find(&m2, tlv8::TAG_SALT).unwrap().try_into().unwrap();
    let b_pub = tlv8::find(&m2, tlv8::TAG_PUBLIC_KEY).unwrap();
    let (a_pub, proof_m1, _, cli_k) =
        test_client::client_exchange(&salt, b_pub, CARPLAY_SETUP_PIN, &[0x77; 64]);
    let m3 = tlv8::encode(&[
        (tlv8::TAG_STATE, &[3]),
        (tlv8::TAG_PUBLIC_KEY, &a_pub),
        (tlv8::TAG_PROOF, &proof_m1),
    ]);
    assert!(matches!(
        sess.prepare_step(&m3, &store).unwrap(),
        PairSetupAction::Respond(_)
    ));

    let attacker_sk = SigningKey::from_bytes(&[0x55; 32]);
    let attacker_pk = attacker_sk.verifying_key().to_bytes();
    let ios_x = hkdf::hkdf_sha512_32(
        &cli_k,
        b"Pair-Setup-Controller-Sign-Salt",
        b"Pair-Setup-Controller-Sign-Info",
    );
    let mut ios_info = Vec::new();
    ios_info.extend_from_slice(&ios_x);
    ios_info.extend_from_slice(CID_A.as_bytes());
    ios_info.extend_from_slice(&attacker_pk);
    let sig = attacker_sk.sign(&ios_info).to_bytes();
    let sub_m5 = tlv8::encode(&[
        (tlv8::TAG_IDENTIFIER, CID_A.as_bytes()),
        (tlv8::TAG_PUBLIC_KEY, &attacker_pk),
        (tlv8::TAG_SIGNATURE, &sig),
    ]);
    let enc_key = hkdf::hkdf_sha512_32(
        &cli_k,
        b"Pair-Setup-Encrypt-Salt",
        b"Pair-Setup-Encrypt-Info",
    );
    let enc_m5 = aead::seal_vec(&enc_key, &aead::hap_label_nonce(b"PS-Msg05"), &[], &sub_m5);
    let m5 = tlv8::encode(&[(tlv8::TAG_STATE, &[5]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m5)]);

    // M5 verifies cleanly without mutating store; dropping VerifyReady leaves disk + key intact!
    let PairSetupAction::VerifyReady(pending) = sess.prepare_step(&m5, &store).unwrap() else {
        panic!("expected VerifyReady");
    };
    assert_eq!(pending.controller_id(), CID_A);
    drop(pending);
    assert_eq!(
        store.find_controller(CID_A).map(|k| k.to_bytes()),
        Some(orig_pk)
    );
    assert_eq!(fs::read(&path).unwrap(), disk_before);

    let _ = fs::remove_dir_all(&dir);
}
