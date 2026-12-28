// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic persistent HAP identity and paired-controllers store supporting BOTH:
//! - Drop-in 151-byte binary `homekit.bin` (`docs/IPC_V1.md` §7.3)
//! - UTF-8 JSON `homekit.json` / `/tmp/cprxd-bench-keys.json` (`docs/WIRE_SPEC.md` §7.5)

mod format;
#[cfg(test)]
mod tests;

pub use format::{format_uuid_bytes, from_hex_32, generate_uuid_v4, parse_uuid_bytes, to_hex};

use crate::HapError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use format::{
    PKCS8_V2_ED25519_LEN, ParsedStoreData, parse_homekit_bin, parse_json, serialize_homekit_bin,
    serialize_json,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const KEY_FILE_VERSION: u32 = 1;
pub const DEFAULT_BENCH_KEYS_PATH: &str = "/tmp/cprxd-bench-keys.json";
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_PAIRED_CONTROLLERS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFormat {
    Json,
    BinaryHomekitBin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedController {
    pub id: String,
    pub ltpk_hex: String,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(super) struct SecretSeed(pub(super) [u8; 32]);

/// Persistent HAP identity and paired iOS controllers with automatic secret zeroization.
pub struct PairingStore {
    path: PathBuf,
    format: StoreFormat,
    device_id: String,
    pub(super) seed: SecretSeed,
    public_key: [u8; 32],
    controllers: Vec<(String, [u8; 32])>,
}

impl fmt::Debug for PairingStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingStore")
            .field("path", &self.path)
            .field("format", &self.format)
            .field("device_id", &self.device_id)
            .field("ed25519_seed", &"[REDACTED]")
            .field("ed25519_public_hex", &to_hex(&self.public_key))
            .field("paired_count", &self.controllers.len())
            .finish()
    }
}

fn default_format_for_path(path: &Path) -> StoreFormat {
    match path.extension().and_then(|e| e.to_str()) {
        Some("bin") => StoreFormat::BinaryHomekitBin,
        _ => StoreFormat::Json,
    }
}

impl PairingStore {
    fn from_parsed(path: &Path, parsed: ParsedStoreData) -> Self {
        Self {
            path: path.to_path_buf(),
            format: parsed.format,
            device_id: parsed.device_id,
            seed: parsed.seed,
            public_key: parsed.public_key,
            controllers: parsed.controllers,
        }
    }

    /// Loads bench override (`/tmp/cprxd-bench-keys.json`) ONLY when fail-closed opt-in
    /// `CPRX_BENCH_KEYS=1` is set and the file exists; otherwise loads or initializes
    /// `primary_path` (auto-detecting JSON `'{'` vs binary `0x53`).
    pub fn load_with_bench_override(primary_path: &Path) -> Result<Self, HapError> {
        if std::env::var("CPRX_BENCH_KEYS").ok().as_deref() == Some("1") {
            let bench = Path::new(DEFAULT_BENCH_KEYS_PATH);
            if bench.is_file() {
                return Self::load_existing(bench);
            }
        }
        Self::load_or_init(primary_path)
    }

    pub fn load_or_init(path: &Path) -> Result<Self, HapError> {
        match fs::metadata(path) {
            Ok(_) => match Self::load_existing(path) {
                Ok(store) => Ok(store),
                Err(_) => {
                    let mut backup = path.as_os_str().to_os_string();
                    backup.push(".corrupt");
                    let _ = fs::rename(path, PathBuf::from(backup));
                    let store = Self::generate_fresh(path.to_path_buf())?;
                    store.save()?;
                    Ok(store)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let store = Self::generate_fresh(path.to_path_buf())?;
                store.save()?;
                Ok(store)
            }
            Err(e) => Err(HapError::Io(e)),
        }
    }

    /// Auto-detects format by peeking first byte: `'{'` -> JSON, `0x53` -> binary `homekit.bin`.
    pub fn load_existing(path: &Path) -> Result<Self, HapError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(HapError::InvalidFormat(
                "key file is not a regular file".into(),
            ));
        }
        if meta.len() > MAX_KEY_FILE_BYTES as u64 {
            return Err(HapError::InvalidFormat("key file exceeds 64 KiB".into()));
        }
        let mut raw = Vec::with_capacity((meta.len() as usize).min(MAX_KEY_FILE_BYTES));
        file.take((MAX_KEY_FILE_BYTES as u64) + 1)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_KEY_FILE_BYTES {
            raw.zeroize();
            return Err(HapError::InvalidFormat("key file exceeds 64 KiB".into()));
        }
        let first_non_ws = raw.iter().copied().find(|b| !b.is_ascii_whitespace());
        let parsed = match first_non_ws {
            Some(b'{') => parse_json(&raw),
            _ if raw.first() == Some(&PKCS8_V2_ED25519_LEN) => parse_homekit_bin(&raw),
            _ => Err(HapError::InvalidFormat(
                "unrecognized pairing store header (expected '{' JSON or 0x53 homekit.bin)".into(),
            )),
        };
        raw.zeroize();
        parsed.map(|data| Self::from_parsed(path, data))
    }

    pub fn generate_fresh(path: PathBuf) -> Result<Self, HapError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| HapError::Crypto("CSPRNG seed failed"))?;
        let signing = SigningKey::from_bytes(&seed);
        let public_key = signing.verifying_key().to_bytes();
        let device_id = generate_uuid_v4()?;
        let format = default_format_for_path(&path);
        let secret = SecretSeed(seed);
        seed.zeroize();
        Ok(Self {
            path,
            format,
            device_id,
            seed: secret,
            public_key,
            controllers: Vec::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn format(&self) -> StoreFormat {
        self.format
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn public_key_hex(&self) -> String {
        to_hex(&self.public_key)
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.seed.0)
    }

    pub fn paired_count(&self) -> usize {
        self.controllers.len()
    }

    /// Returns all paired controller IDs currently in the store.
    pub fn controller_ids(&self) -> Vec<String> {
        self.controllers
            .iter()
            .map(|(cid, _)| cid.clone())
            .collect()
    }

    /// Returns the sole paired controller ID when exactly one controller is stored.
    pub fn single_controller_id(&self) -> Option<&str> {
        if self.controllers.len() == 1 {
            Some(self.controllers[0].0.as_str())
        } else {
            None
        }
    }

    /// Case-insensitive controller ID lookup (iOS may send uppercase or lowercase RFC 4122 UUIDs).
    pub fn find_controller(&self, id: &str) -> Option<VerifyingKey> {
        let (_, pk) = self
            .controllers
            .iter()
            .find(|(cid, _)| cid.eq_ignore_ascii_case(id))?;
        VerifyingKey::from_bytes(pk).ok()
    }

    pub fn upsert_controller(&mut self, id: String, ltpk: [u8; 32]) -> Result<(), HapError> {
        VerifyingKey::from_bytes(&ltpk).map_err(|_| HapError::Crypto("invalid Ed25519 LTPK"))?;
        if let Some((_, existing)) = self
            .controllers
            .iter_mut()
            .find(|(cid, _)| cid.eq_ignore_ascii_case(&id))
        {
            *existing = ltpk;
        } else {
            if self.controllers.len() >= MAX_PAIRED_CONTROLLERS {
                self.controllers.remove(0);
            }
            self.controllers.push((id, ltpk));
        }
        self.save()
    }

    pub fn remove_controller(&mut self, id: &str) -> Result<bool, HapError> {
        let before = self.controllers.len();
        self.controllers
            .retain(|(cid, _)| !cid.eq_ignore_ascii_case(id));
        if self.controllers.len() != before {
            self.save()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn clear_controllers(&mut self) -> Result<(), HapError> {
        self.controllers.clear();
        self.save()
    }

    /// Re-synchronizes in-memory pairing state with disk so an external `ClearAllPairings`
    /// (removing `homekit.bin` on disk) takes effect immediately without restarting `cprxd`
    /// and never resurrects deleted controllers on the next `upsert_controller`.
    pub fn sync_from_disk(&mut self) {
        if !self.path.exists() {
            self.controllers.clear();
            return;
        }
        if let Ok(disk) = Self::load_existing(&self.path) {
            self.format = disk.format;
            self.device_id = disk.device_id;
            self.seed = disk.seed;
            self.public_key = disk.public_key;
            self.controllers = disk.controllers;
        }
    }

    /// Atomic durable persistence preserving format: serialize -> `.tmp` (`0600`) -> `fsync` -> `rename` -> dir `fsync`.
    pub fn save(&self) -> Result<(), HapError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut payload: Vec<u8> = match self.format {
            StoreFormat::BinaryHomekitBin => serialize_homekit_bin(
                &self.device_id,
                &self.seed.0,
                &self.public_key,
                &self.controllers,
            )?,
            StoreFormat::Json => serialize_json(
                &self.device_id,
                &self.seed.0,
                &self.public_key,
                &self.controllers,
            )?,
        };

        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        let _ = fs::remove_file(&tmp_path);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let write_res = (|| -> std::io::Result<()> {
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&payload)?;
            f.sync_all()?;
            Ok(())
        })();
        payload.zeroize();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(HapError::Io(e));
        }

        fs::rename(&tmp_path, &self.path)?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}
