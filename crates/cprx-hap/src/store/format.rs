// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialization, parsing, UUID, Bluetooth MAC, and hex helpers for unified `PairingStore`
//! JSON and legacy binary `homekit.bin`.

use super::{
    BtPeerRecord, KEY_FILE_VERSION, MAX_PAIRED_CONTROLLERS, MAX_RFCOMM_CHANNEL, MIN_RFCOMM_CHANNEL,
    PairedController, SecretSeed, StoreFormat,
};
use crate::HapError;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub(super) const PKCS8_V2_ED25519_LEN: u8 = 0x53; // 83 bytes
pub(super) const PKCS8_V2_DER_PREFIX: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
pub(super) const PKCS8_V2_DER_PUB_TAG: [u8; 3] = [0x81, 0x21, 0x00];

#[derive(Serialize, Deserialize)]
struct KeyFileDisk {
    version: u32,
    device_id: String,
    ed25519_seed_hex: String,
    ed25519_public_hex: String,
    #[serde(default)]
    paired_controllers: Vec<PairedController>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_bt_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bt_peers: Vec<BtPeerRecord>,
}

pub(super) struct ParsedStoreData {
    pub format: StoreFormat,
    pub device_id: String,
    pub seed: SecretSeed,
    pub public_key: [u8; 32],
    pub controllers: Vec<(String, [u8; 32])>,
    pub last_bt_mac: Option<String>,
    pub bt_peers: Vec<BtPeerRecord>,
}

fn copy_array<const N: usize>(slice: &[u8]) -> Result<[u8; N], HapError> {
    slice
        .try_into()
        .map_err(|_| HapError::InvalidFormat(format!("expected {N}-byte slice")))
}

pub fn is_valid_controller_id(cid: &str) -> bool {
    !cid.is_empty() && cid.len() <= 128 && cid.bytes().all(|b| b.is_ascii_graphic())
}

/// Validates and normalizes `"aa:bb:cc:dd:ee:ff"` into canonical uppercase `"AA:BB:CC:DD:EE:FF"`.
pub fn normalize_bt_mac(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let mut bytes = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(':') {
        if count >= 6 || part.len() != 2 {
            return None;
        }
        bytes[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count != 6 {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn sanitize_bt_peers(
    raw_peers: Vec<BtPeerRecord>,
    controllers: &[(String, [u8; 32])],
) -> Vec<BtPeerRecord> {
    let mut peers: Vec<BtPeerRecord> = Vec::new();
    for raw in raw_peers {
        let Some(bt_mac) = normalize_bt_mac(&raw.bt_mac) else {
            continue;
        };
        let controller_id = raw
            .controller_id
            .as_deref()
            .map(str::trim)
            .filter(|cid| {
                is_valid_controller_id(cid)
                    && controllers
                        .iter()
                        .any(|(paired, _)| paired.eq_ignore_ascii_case(cid))
            })
            .map(ToOwned::to_owned);
        let mut bt_mac_verified = controller_id.is_some() && raw.bt_mac_verified;
        let rfcomm_channel = raw
            .rfcomm_channel
            .filter(|ch| (MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(ch));
        let last_used_seq = raw.last_used_seq;
        if controller_id.is_none() && rfcomm_channel.is_none() && last_used_seq.is_none() {
            continue;
        }
        let mut effective_cid = controller_id;
        if let Some(ref cid) = effective_cid {
            let target_mac_already_verified = peers
                .iter()
                .any(|existing| existing.bt_mac == bt_mac && existing.bt_mac_verified);
            let cid_already_verified_elsewhere = peers.iter().any(|existing| {
                existing.bt_mac != bt_mac
                    && existing.bt_mac_verified
                    && existing
                        .controller_id
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(cid))
            });
            if !bt_mac_verified && (target_mac_already_verified || cid_already_verified_elsewhere) {
                effective_cid = None;
                bt_mac_verified = false;
            } else {
                for existing in &mut peers {
                    if existing
                        .controller_id
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(cid))
                    {
                        existing.controller_id = None;
                        existing.bt_mac_verified = false;
                    }
                }
            }
        }
        if let Some(existing) = peers.iter_mut().find(|p| p.bt_mac == bt_mac) {
            if effective_cid.is_some() && !(existing.bt_mac_verified && !bt_mac_verified) {
                existing.controller_id = effective_cid;
                existing.bt_mac_verified = bt_mac_verified;
            }
            if rfcomm_channel.is_some() {
                existing.rfcomm_channel = rfcomm_channel;
            }
            if let Some(seq) = last_used_seq {
                existing.last_used_seq = Some(existing.last_used_seq.map_or(seq, |v| v.max(seq)));
            }
        } else if peers.len() < MAX_PAIRED_CONTROLLERS {
            peers.push(BtPeerRecord {
                bt_mac,
                controller_id: effective_cid,
                bt_mac_verified,
                rfcomm_channel,
                last_used_seq,
            });
        }
    }
    peers.retain(|p| {
        p.controller_id.is_some() || p.rfcomm_channel.is_some() || p.last_used_seq.is_some()
    });
    peers.sort_by(|a, b| a.bt_mac.cmp(&b.bt_mac));
    peers
}

pub(super) fn parse_json(raw: &[u8]) -> Result<ParsedStoreData, HapError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| HapError::InvalidFormat("non-utf8 JSON key file".into()))?;
    let disk: KeyFileDisk = serde_json::from_str(text)
        .map_err(|e| HapError::InvalidFormat(format!("invalid key JSON: {e}")))?;
    if disk.version != KEY_FILE_VERSION {
        return Err(HapError::InvalidFormat(format!(
            "unsupported key file version {}",
            disk.version
        )));
    }
    if disk.device_id.trim().is_empty() || disk.device_id.len() > 64 {
        return Err(HapError::InvalidFormat("invalid device_id".into()));
    }
    let mut seed_bytes = from_hex_32(&disk.ed25519_seed_hex)?;
    let expected_pub = from_hex_32(&disk.ed25519_public_hex)?;
    let signing = SigningKey::from_bytes(&seed_bytes);
    let derived_pub = signing.verifying_key().to_bytes();
    if derived_pub != expected_pub {
        seed_bytes.zeroize();
        return Err(HapError::InvalidFormat(
            "ed25519_public_hex does not match ed25519_seed_hex".into(),
        ));
    }

    let mut controllers = Vec::new();
    for c in disk
        .paired_controllers
        .into_iter()
        .take(MAX_PAIRED_CONTROLLERS)
    {
        if c.id.is_empty() || c.id.len() > 128 {
            continue;
        }
        let pk = from_hex_32(&c.ltpk_hex)?;
        controllers.push((c.id, pk));
    }

    let last_bt_mac = disk.last_bt_mac.as_deref().and_then(normalize_bt_mac);
    let bt_peers = sanitize_bt_peers(disk.bt_peers, &controllers);

    let secret = SecretSeed(seed_bytes);
    seed_bytes.zeroize();

    Ok(ParsedStoreData {
        format: StoreFormat::Json,
        device_id: disk.device_id,
        seed: secret,
        public_key: derived_pub,
        controllers,
        last_bt_mac,
        bt_peers,
    })
}

/// Parses exact `102 + 49 * N`-byte legacy binary `homekit.bin` (`docs/IPC_V1.md` §7.3).
pub(super) fn parse_homekit_bin(raw: &[u8]) -> Result<ParsedStoreData, HapError> {
    if raw.len() < 102 {
        return Err(HapError::InvalidFormat(format!(
            "homekit.bin too short ({} < 102)",
            raw.len()
        )));
    }
    if raw[0] != PKCS8_V2_ED25519_LEN {
        return Err(HapError::InvalidFormat("bad pkcs8_len byte".into()));
    }
    if raw[1..17] != PKCS8_V2_DER_PREFIX || raw[49..52] != PKCS8_V2_DER_PUB_TAG {
        return Err(HapError::InvalidFormat(
            "invalid PKCS#8v2 Ed25519 DER structure".into(),
        ));
    }
    let mut seed_bytes: [u8; 32] = copy_array(&raw[17..49])?;
    let stored_pub: [u8; 32] = copy_array(&raw[52..84])?;
    let signing = SigningKey::from_bytes(&seed_bytes);
    let derived_pub = signing.verifying_key().to_bytes();
    if derived_pub != stored_pub {
        seed_bytes.zeroize();
        return Err(HapError::InvalidFormat(
            "homekit.bin Ed25519 public key mismatch".into(),
        ));
    }
    if raw[84] != 0x10 {
        seed_bytes.zeroize();
        return Err(HapError::InvalidFormat("bad acc_uuid_len byte".into()));
    }
    let acc_uuid: [u8; 16] = copy_array(&raw[85..101])?;
    let device_id = format_uuid_bytes(&acc_uuid);

    let count = usize::from(raw[101]);
    if count > 127 {
        seed_bytes.zeroize();
        return Err(HapError::InvalidFormat(
            "unsupported multi-byte controller count".into(),
        ));
    }
    let expected_len = 102 + 49 * count;
    if raw.len() != expected_len {
        seed_bytes.zeroize();
        return Err(HapError::InvalidFormat(format!(
            "homekit.bin length mismatch: got {}, expected {expected_len} for {count} controllers",
            raw.len()
        )));
    }

    let mut controllers = Vec::with_capacity(count.min(MAX_PAIRED_CONTROLLERS));
    for i in 0..count {
        let off = 102 + 49 * i;
        if raw[off] != 0x10 {
            seed_bytes.zeroize();
            return Err(HapError::InvalidFormat("bad ctrl uuid_len byte".into()));
        }
        let cid_bytes: [u8; 16] = copy_array(&raw[off + 1..off + 17])?;
        let ltpk: [u8; 32] = copy_array(&raw[off + 17..off + 49])?;
        if controllers.len() < MAX_PAIRED_CONTROLLERS {
            controllers.push((format_uuid_bytes(&cid_bytes), ltpk));
        }
    }

    let secret = SecretSeed(seed_bytes);
    seed_bytes.zeroize();

    Ok(ParsedStoreData {
        format: StoreFormat::BinaryHomekitBin,
        device_id,
        seed: secret,
        public_key: derived_pub,
        controllers,
        last_bt_mac: None,
        bt_peers: Vec::new(),
    })
}

pub(super) fn serialize_homekit_bin(
    device_id: &str,
    seed: &[u8; 32],
    public_key: &[u8; 32],
    controllers: &[(String, [u8; 32])],
) -> Result<Vec<u8>, HapError> {
    let acc_uuid = parse_uuid_bytes(device_id)?;
    let mut valid_ctrls: Vec<([u8; 16], [u8; 32])> = Vec::with_capacity(controllers.len());
    for (id, pk) in controllers {
        if let Ok(u) = parse_uuid_bytes(id) {
            valid_ctrls.push((u, *pk));
        }
    }
    let n = valid_ctrls.len().min(127);
    let mut out = Vec::with_capacity(102 + 49 * n);
    out.push(PKCS8_V2_ED25519_LEN);
    out.extend_from_slice(&PKCS8_V2_DER_PREFIX);
    out.extend_from_slice(seed);
    out.extend_from_slice(&PKCS8_V2_DER_PUB_TAG);
    out.extend_from_slice(public_key);
    out.push(0x10);
    out.extend_from_slice(&acc_uuid);
    out.push(n as u8);
    for (u, pk) in valid_ctrls.into_iter().take(n) {
        out.push(0x10);
        out.extend_from_slice(&u);
        out.extend_from_slice(&pk);
    }
    Ok(out)
}

pub(super) fn serialize_json(
    device_id: &str,
    seed: &[u8; 32],
    public_key: &[u8; 32],
    controllers: &[(String, [u8; 32])],
    last_bt_mac: Option<&str>,
    bt_peers: &[BtPeerRecord],
) -> Result<Vec<u8>, HapError> {
    let mut disk = KeyFileDisk {
        version: KEY_FILE_VERSION,
        device_id: device_id.to_string(),
        ed25519_seed_hex: to_hex(seed),
        ed25519_public_hex: to_hex(public_key),
        paired_controllers: controllers
            .iter()
            .map(|(id, pk)| PairedController {
                id: id.clone(),
                ltpk_hex: to_hex(pk),
            })
            .collect(),
        last_bt_mac: last_bt_mac.map(ToOwned::to_owned),
        bt_peers: bt_peers.to_vec(),
    };
    let encoded = serde_json::to_string_pretty(&disk)
        .map_err(|e| HapError::InvalidFormat(format!("serialize key JSON: {e}")));
    disk.ed25519_seed_hex.zeroize();
    let mut s = encoded?;
    s.push('\n');
    Ok(s.into_bytes())
}

pub fn format_uuid_bytes(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub fn parse_uuid_bytes(s: &str) -> Result<[u8; 16], HapError> {
    let hex: Vec<u8> = s.bytes().filter(|&b| b != b'-').collect();
    if hex.len() != 32 {
        return Err(HapError::InvalidFormat(format!("invalid UUID '{s}'")));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hex_nibble(hex[2 * i])? << 4) | hex_nibble(hex[2 * i + 1])?;
    }
    Ok(out)
}

pub fn generate_uuid_v4() -> Result<String, HapError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| HapError::Crypto("CSPRNG uuid failed"))?;
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    Ok(format_uuid_bytes(&b))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}

pub fn from_hex_32(hex: &str) -> Result<[u8; 32], HapError> {
    let b = hex.trim().as_bytes();
    if b.len() != 64 {
        return Err(HapError::InvalidFormat(format!(
            "expected 64 hex chars, got {}",
            b.len()
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[2 * i])?;
        let lo = hex_nibble(b[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, HapError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(HapError::InvalidFormat("non-hex character".into())),
    }
}

pub(super) fn sha256_bytes(raw: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(raw);
    hasher.finalize().into()
}

pub(super) fn parse_raw_store(raw: &[u8]) -> Result<ParsedStoreData, HapError> {
    let first_non_ws = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
    match first_non_ws {
        Some(b'{') => parse_json(raw),
        _ if raw.first() == Some(&PKCS8_V2_ED25519_LEN) => parse_homekit_bin(raw),
        _ => Err(HapError::InvalidFormat(
            "unrecognized pairing store header (expected '{' JSON or 0x53 homekit.bin)".into(),
        )),
    }
}
