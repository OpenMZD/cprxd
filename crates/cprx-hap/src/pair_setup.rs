// SPDX-License-Identifier: GPL-3.0-or-later
//! HAP `POST /pair-setup` (M1..M6) server state machine (`docs/WIRE_SPEC.md` §6.2).

use crate::HapError;
use crate::aead::{self, hap_label_nonce};
use crate::hkdf::hkdf_sha512_32;
use crate::srp::{CARPLAY_SETUP_PIN, SrpServerState};
use crate::store::{PairingStore, is_valid_controller_id};
use crate::tlv8::{
    self, ERR_AUTHENTICATION, ERR_UNAVAILABLE, ERR_UNKNOWN, TAG_ENCRYPTED_DATA, TAG_IDENTIFIER,
    TAG_METHOD, TAG_PROOF, TAG_PUBLIC_KEY, TAG_SALT, TAG_SIGNATURE, TAG_STATE,
};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Completed HAP Pair-Setup M6 identity returned to the RTSP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairSetupCompleted {
    pub controller_id: String,
    /// Previous Ed25519 LTPK if `controller_id` already existed in `PairingStore` before M6.
    pub previous_ltpk: Option<[u8; 32]>,
}

/// Cryptographically verified Pair-Setup M5 credentials ready for policy authorization and
/// atomic commit into `PairingStore` (secret material zeroizes automatically on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VerifiedPairSetupM5 {
    #[zeroize(skip)]
    controller_id: String,
    ltpk: [u8; 32],
    enc_key: [u8; 32],
    srp_k: [u8; 64],
}

impl VerifiedPairSetupM5 {
    pub fn controller_id(&self) -> &str {
        &self.controller_id
    }
}

/// Two-phase result of [`PairSetupSession::prepare_step`] allowing callers to authorize M5
/// strictly before mutating `PairingStore` (and without holding the store lock across callbacks).
pub enum PairSetupAction {
    /// Wire TLV response ready to send (M2, M4, or cryptographic error; zero store mutation).
    Respond(Vec<u8>),
    /// M5 signature verified; authorize `VerifiedPairSetupM5::controller_id()` then call
    /// [`PairSetupSession::commit_m6`], or drop to abort with zero store writes.
    VerifyReady(VerifiedPairSetupM5),
}

#[derive(Default)]
pub struct PairSetupSession {
    srp: Option<SrpServerState>,
    session_key: Option<[u8; 64]>,
    expected_state: u8,
}

impl Drop for PairSetupSession {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.session_key {
            k.zeroize();
        }
    }
}

impl PairSetupSession {
    pub fn new() -> Self {
        Self {
            srp: None,
            session_key: None,
            expected_state: 1,
        }
    }

    /// Precomputes the SRP-6a `(salt, v, b, B)` state ahead of M1.
    pub fn with_precomputed(srp: SrpServerState) -> Self {
        Self {
            srp: Some(srp),
            session_key: None,
            expected_state: 1,
        }
    }

    /// Processes an incoming Pair-Setup TLV8 request (M1, M3, or M5), immediately committing M6
    /// into `store`, and returns `(response_tlv8, completed_identity)`.
    pub fn handle(
        &mut self,
        req_tlv: &[u8],
        store: &mut PairingStore,
    ) -> Result<(Vec<u8>, Option<PairSetupCompleted>), HapError> {
        match self.prepare_step(req_tlv, store)? {
            PairSetupAction::Respond(body) => Ok((body, None)),
            PairSetupAction::VerifyReady(pending) => {
                let (body, done) = Self::commit_m6(pending, store)?;
                Ok((body, Some(done)))
            }
        }
    }

    /// Processes an incoming Pair-Setup TLV8 request (M1, M3, or M5) WITHOUT mutating `store`.
    /// On M5 signature verification success, returns [`PairSetupAction::VerifyReady`] so the
    /// caller can run authorization policy before calling [`Self::commit_m6`].
    pub fn prepare_step(
        &mut self,
        req_tlv: &[u8],
        _store: &PairingStore,
    ) -> Result<PairSetupAction, HapError> {
        let items = tlv8::decode(req_tlv)?;
        let state =
            tlv8::find_u8(&items, TAG_STATE).ok_or(HapError::Tlv("missing kTLVType_State"))?;
        match state {
            1 => Ok(PairSetupAction::Respond(self.handle_m1(&items)?.0)),
            3 => Ok(PairSetupAction::Respond(self.handle_m3(&items)?.0)),
            5 => self.prepare_m5(&items),
            other => Ok(PairSetupAction::Respond(tlv8::encode_error(
                other.saturating_add(1),
                ERR_UNKNOWN,
            ))),
        }
    }

    fn handle_m1(
        &mut self,
        items: &[tlv8::TlvItem],
    ) -> Result<(Vec<u8>, Option<PairSetupCompleted>), HapError> {
        if let Some(method) = tlv8::find_u8(items, TAG_METHOD) {
            if method == tlv8::METHOD_PAIR_SETUP_AUTH {
                // Reject Method=1 (MFi-in-M4) with ERR_UNAVAILABLE so iOS cleanly falls back to
                // Method=0 (PIN "3939") followed by encrypted POST /auth-setup!
                return Ok((tlv8::encode_error(2, ERR_UNAVAILABLE), None));
            }
            if method != tlv8::METHOD_PAIR_SETUP {
                return Ok((tlv8::encode_error(2, ERR_UNKNOWN), None));
            }
        }

        let srp = match self.srp.take() {
            Some(pre) if self.expected_state == 1 => pre,
            _ => SrpServerState::new(CARPLAY_SETUP_PIN)?,
        };
        let salt = *srp.salt();
        let pub_b = srp.public_b_bytes();
        self.srp = Some(srp);
        self.session_key = None;
        self.expected_state = 3;

        let resp = tlv8::encode(&[
            (TAG_STATE, &[2]),
            (TAG_PUBLIC_KEY, &pub_b),
            (TAG_SALT, &salt),
        ]);
        Ok((resp, None))
    }

    fn handle_m3(
        &mut self,
        items: &[tlv8::TlvItem],
    ) -> Result<(Vec<u8>, Option<PairSetupCompleted>), HapError> {
        if self.expected_state != 3 {
            return Ok((tlv8::encode_error(4, ERR_UNKNOWN), None));
        }
        let Some(srp) = self.srp.take() else {
            return Ok((tlv8::encode_error(4, ERR_UNKNOWN), None));
        };
        let Some(client_a) = tlv8::find(items, TAG_PUBLIC_KEY) else {
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };
        let Some(client_m1) = tlv8::find(items, TAG_PROOF) else {
            return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
        };

        let (k, m2) = match srp.verify_client(client_a, client_m1) {
            Ok(v) => v,
            Err(_) => {
                self.expected_state = 1;
                return Ok((tlv8::encode_error(4, ERR_AUTHENTICATION), None));
            }
        };
        self.session_key = Some(k);
        self.expected_state = 5;

        let resp = tlv8::encode(&[(TAG_STATE, &[4]), (TAG_PROOF, &m2)]);
        Ok((resp, None))
    }

    fn prepare_m5(&mut self, items: &[tlv8::TlvItem]) -> Result<PairSetupAction, HapError> {
        if self.expected_state != 5 {
            return Ok(PairSetupAction::Respond(tlv8::encode_error(6, ERR_UNKNOWN)));
        }
        let Some(mut k) = self.session_key.take() else {
            return Ok(PairSetupAction::Respond(tlv8::encode_error(6, ERR_UNKNOWN)));
        };
        self.expected_state = 1;
        let Some(enc_data) = tlv8::find(items, TAG_ENCRYPTED_DATA) else {
            k.zeroize();
            return Ok(PairSetupAction::Respond(tlv8::encode_error(
                6,
                ERR_AUTHENTICATION,
            )));
        };

        let mut enc_key =
            hkdf_sha512_32(&k, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
        let Ok(plaintext) = aead::open_vec(&enc_key, &hap_label_nonce(b"PS-Msg05"), &[], enc_data)
        else {
            enc_key.zeroize();
            k.zeroize();
            return Ok(PairSetupAction::Respond(tlv8::encode_error(
                6,
                ERR_AUTHENTICATION,
            )));
        };

        let Some((controller_id, ltpk)) = verify_m5_sub_tlv(&plaintext, &k) else {
            enc_key.zeroize();
            k.zeroize();
            return Ok(PairSetupAction::Respond(tlv8::encode_error(
                6,
                ERR_AUTHENTICATION,
            )));
        };

        Ok(PairSetupAction::VerifyReady(VerifiedPairSetupM5 {
            controller_id,
            ltpk,
            enc_key,
            srp_k: k,
        }))
    }

    /// Commits a previously verified and policy-authorized M5 controller into `store` and builds
    /// the encrypted M6 response TLV.
    pub fn commit_m6(
        pending: VerifiedPairSetupM5,
        store: &mut PairingStore,
    ) -> Result<(Vec<u8>, PairSetupCompleted), HapError> {
        let previous_ltpk = store
            .find_controller(&pending.controller_id)
            .map(|k| k.to_bytes());
        store.upsert_controller(pending.controller_id.clone(), pending.ltpk)?;

        let mut acc_x = hkdf_sha512_32(
            &pending.srp_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        );
        let acc_id = store.device_id().as_bytes();
        let acc_pk = store.public_key_bytes();
        let mut acc_info = Vec::with_capacity(32 + acc_id.len() + 32);
        acc_info.extend_from_slice(&acc_x);
        acc_info.extend_from_slice(acc_id);
        acc_info.extend_from_slice(&acc_pk);
        acc_x.zeroize();

        let signing_key = store.signing_key();
        let acc_sig = signing_key.sign(&acc_info).to_bytes();

        let sub_m6 = tlv8::encode(&[
            (TAG_IDENTIFIER, acc_id),
            (TAG_PUBLIC_KEY, &acc_pk),
            (TAG_SIGNATURE, &acc_sig),
        ]);
        let enc_m6 = aead::seal_vec(
            &pending.enc_key,
            &hap_label_nonce(b"PS-Msg06"),
            &[],
            &sub_m6,
        );

        let resp = tlv8::encode(&[(TAG_STATE, &[6]), (TAG_ENCRYPTED_DATA, &enc_m6)]);
        Ok((
            resp,
            PairSetupCompleted {
                controller_id: pending.controller_id.clone(),
                previous_ltpk,
            },
        ))
    }
}

fn verify_m5_sub_tlv(plaintext: &[u8], srp_k: &[u8; 64]) -> Option<(String, [u8; 32])> {
    let sub = tlv8::decode(plaintext).ok()?;
    let ios_id_bytes = tlv8::find(&sub, TAG_IDENTIFIER)?;
    let ios_ltpk_bytes = tlv8::find(&sub, TAG_PUBLIC_KEY)?;
    let ios_sig_bytes = tlv8::find(&sub, TAG_SIGNATURE)?;
    let ios_id = std::str::from_utf8(ios_id_bytes).ok()?;
    if !is_valid_controller_id(ios_id) {
        return None;
    }
    let ios_ltpk: [u8; 32] = ios_ltpk_bytes.try_into().ok()?;
    let ios_sig: [u8; 64] = ios_sig_bytes.try_into().ok()?;
    let vk = VerifyingKey::from_bytes(&ios_ltpk).ok()?;

    let mut ios_x = hkdf_sha512_32(
        srp_k,
        b"Pair-Setup-Controller-Sign-Salt",
        b"Pair-Setup-Controller-Sign-Info",
    );
    let mut ios_info = Vec::with_capacity(32 + ios_id_bytes.len() + 32);
    ios_info.extend_from_slice(&ios_x);
    ios_info.extend_from_slice(ios_id_bytes);
    ios_info.extend_from_slice(&ios_ltpk);
    ios_x.zeroize();

    let sig = Signature::from_bytes(&ios_sig);
    vk.verify(&ios_info, &sig).ok()?;
    Some((ios_id.to_string(), ios_ltpk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::srp::test_client;
    use ed25519_dalek::SigningKey;

    #[test]
    fn full_pair_setup_m1_through_m6_persists_controller() {
        let dir = std::env::temp_dir().join(format!("cprx-ps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("homekit.json");
        let mut store = PairingStore::load_or_init(&path).unwrap();

        let mut sess = PairSetupSession::new();
        let m1 = tlv8::encode(&[(TAG_STATE, &[1]), (TAG_METHOD, &[0])]);
        let (m2_wire, done) = sess.handle(&m1, &mut store).unwrap();
        assert!(done.is_none());
        let m2 = tlv8::decode(&m2_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m2, TAG_STATE), Some(2));
        let salt: [u8; 16] = tlv8::find(&m2, TAG_SALT).unwrap().try_into().unwrap();
        let b_pub = tlv8::find(&m2, TAG_PUBLIC_KEY).unwrap();
        assert_eq!(b_pub.len(), 384);

        let (a_pub, proof_m1, expected_m2, cli_k) =
            test_client::client_exchange(&salt, b_pub, CARPLAY_SETUP_PIN, &[0x77; 64]);
        let m3 = tlv8::encode(&[
            (TAG_STATE, &[3]),
            (TAG_PUBLIC_KEY, &a_pub),
            (TAG_PROOF, &proof_m1),
        ]);
        let (m4_wire, done) = sess.handle(&m3, &mut store).unwrap();
        assert!(done.is_none());
        let m4 = tlv8::decode(&m4_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m4, TAG_STATE), Some(4));
        assert_eq!(tlv8::find(&m4, TAG_PROOF), Some(expected_m2.as_slice()));

        // Client M5
        let ios_sk = SigningKey::from_bytes(&[0x99; 32]);
        let ios_pk = ios_sk.verifying_key().to_bytes();
        let ios_id = b"12345678-1234-4123-8123-1234567890ab";
        let ios_x = hkdf_sha512_32(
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
            (TAG_IDENTIFIER, ios_id),
            (TAG_PUBLIC_KEY, &ios_pk),
            (TAG_SIGNATURE, &ios_sig),
        ]);
        let enc_key = hkdf_sha512_32(
            &cli_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        );
        let enc_m5 = aead::seal_vec(&enc_key, &hap_label_nonce(b"PS-Msg05"), &[], &sub_m5);
        let m5 = tlv8::encode(&[(TAG_STATE, &[5]), (TAG_ENCRYPTED_DATA, &enc_m5)]);

        let (m6_wire, done) = sess.handle(&m5, &mut store).unwrap();
        assert_eq!(
            done,
            Some(PairSetupCompleted {
                controller_id: "12345678-1234-4123-8123-1234567890ab".into(),
                previous_ltpk: None,
            })
        );
        let m6 = tlv8::decode(&m6_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m6, TAG_STATE), Some(6));
        let enc_m6 = tlv8::find(&m6, TAG_ENCRYPTED_DATA).unwrap();
        let dec_m6 = aead::open_vec(&enc_key, &hap_label_nonce(b"PS-Msg06"), &[], enc_m6).unwrap();
        let sub_m6 = tlv8::decode(&dec_m6).unwrap();
        assert_eq!(
            tlv8::find(&sub_m6, TAG_IDENTIFIER),
            Some(store.device_id().as_bytes())
        );
        assert_eq!(
            tlv8::find(&sub_m6, TAG_PUBLIC_KEY),
            Some(store.public_key_bytes().as_slice())
        );

        // Verify persisted on disk
        let reloaded = PairingStore::load_or_init(&path).unwrap();
        assert!(
            reloaded
                .find_controller("12345678-1234-4123-8123-1234567890ab")
                .is_some()
        );

        // Method=1 (Pair-Setup with MFi in M4) must return State=2, Error=ERR_UNAVAILABLE (0x06)
        let mut sess_m1 = PairSetupSession::new();
        let m1_auth = tlv8::encode(&[
            (TAG_STATE, &[1]),
            (TAG_METHOD, &[tlv8::METHOD_PAIR_SETUP_AUTH]),
        ]);
        let (m2_err_wire, done_err) = sess_m1.handle(&m1_auth, &mut store).unwrap();
        assert!(done_err.is_none());
        let m2_err = tlv8::decode(&m2_err_wire).unwrap();
        assert_eq!(tlv8::find_u8(&m2_err, TAG_STATE), Some(2));
        assert_eq!(
            tlv8::find_u8(&m2_err, tlv8::TAG_ERROR),
            Some(ERR_UNAVAILABLE)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
