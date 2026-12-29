// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic persistent HAP identity, paired-controllers, and Bluetooth peer metadata store.
//!
//! Reads BOTH:
//! - Unified UTF-8 JSON v1 (`homekit.bin` / `homekit.json` / `/tmp/cprxd-bench-keys.json`)
//! - Legacy 102 + 49*N-byte binary `homekit.bin` (`docs/IPC_V1.md` §7.3)
//!
//! And transparently migrates legacy fragmented BT sidecar files (`bt-controller-map.txt`,
//! `bt-last.txt`, `bt-rfcomm-channels.txt`) into ONE single atomic persisted file.

mod forget;
mod format;
mod migrate;
mod peers;
#[cfg(test)]
mod tests;

pub use forget::{ForgetMatchSource, ForgetPeerOutcome};
pub use format::{
    format_uuid_bytes, from_hex_32, generate_uuid_v4, is_valid_controller_id, normalize_bt_mac,
    parse_uuid_bytes, to_hex,
};
pub use migrate::MigrationReport;
pub use peers::BtPeerRecord;

use crate::HapError;
use ed25519_dalek::{SigningKey, VerifyingKey};
use format::{
    ParsedStoreData, parse_raw_store, serialize_homekit_bin, serialize_json, sha256_bytes,
};
use migrate::unlink_legacy_regular_file;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub const KEY_FILE_VERSION: u32 = 1;
pub const DEFAULT_BENCH_KEYS_PATH: &str = "/tmp/cprxd-bench-keys.json";
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_PAIRED_CONTROLLERS: usize = 32;
pub const MIN_RFCOMM_CHANNEL: u8 = 1;
pub const MAX_RFCOMM_CHANNEL: u8 = 30;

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

/// Persistent HAP identity, paired iOS controllers, and Bluetooth peer metadata with
/// automatic secret zeroization and single-file atomic persistence.
pub struct PairingStore {
    path: PathBuf,
    format: StoreFormat,
    device_id: String,
    pub(super) seed: SecretSeed,
    public_key: [u8; 32],
    controllers: Vec<(String, [u8; 32])>,
    last_bt_mac: Option<String>,
    bt_peers: Vec<BtPeerRecord>,
    dirty: bool,
    migration_pending: bool,
    pending_legacy_cleanup: Vec<PathBuf>,
    last_cleanup_removed: usize,
    last_disk_sha256: Option<[u8; 32]>,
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
            .field("bt_peer_count", &self.bt_peers.len())
            .field("has_last_bt_mac", &self.last_bt_mac.is_some())
            .finish()
    }
}

fn default_format_for_path(path: &Path) -> StoreFormat {
    match path.extension().and_then(|e| e.to_str()) {
        Some("bin") => StoreFormat::BinaryHomekitBin,
        _ => StoreFormat::Json,
    }
}

fn refuse_non_regular_if_present(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write non-regular file or symlink",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn read_store_bytes(path: &Path) -> Result<Vec<u8>, HapError> {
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
    Ok(raw)
}

/// Returns `true` iff `err` is an `EROFS` read-only filesystem error.
pub fn is_read_only_fs_error(err: &HapError) -> bool {
    #[cfg(unix)]
    {
        matches!(err, HapError::Io(e) if e.raw_os_error() == Some(libc::EROFS))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

impl PairingStore {
    fn from_parsed(path: &Path, parsed: ParsedStoreData, disk_sha256: [u8; 32]) -> Self {
        Self {
            path: path.to_path_buf(),
            format: parsed.format,
            device_id: parsed.device_id,
            seed: parsed.seed,
            public_key: parsed.public_key,
            controllers: parsed.controllers,
            last_bt_mac: parsed.last_bt_mac,
            bt_peers: parsed.bt_peers,
            dirty: false,
            migration_pending: false,
            pending_legacy_cleanup: Vec::new(),
            last_cleanup_removed: 0,
            last_disk_sha256: Some(disk_sha256),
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
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(HapError::InvalidFormat(
                "refusing to follow symlink key file".into(),
            )),
            Ok(_) => match Self::load_existing(path) {
                Ok(store) => Ok(store),
                Err(_) => {
                    let mut backup = path.as_os_str().to_os_string();
                    backup.push(".corrupt");
                    let _ = fs::rename(path, PathBuf::from(backup));
                    let mut store = Self::generate_fresh(path.to_path_buf())?;
                    store.last_disk_sha256 = Some(store.save_returning_sha256()?);
                    Ok(store)
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut store = Self::generate_fresh(path.to_path_buf())?;
                store.last_disk_sha256 = Some(store.save_returning_sha256()?);
                Ok(store)
            }
            Err(e) => Err(HapError::Io(e)),
        }
    }

    /// Auto-detects format by peeking first byte: `'{'` -> JSON, `0x53` -> binary `homekit.bin`.
    pub fn load_existing(path: &Path) -> Result<Self, HapError> {
        let mut raw = read_store_bytes(path)?;
        let disk_sha256 = sha256_bytes(&raw);
        let parsed = parse_raw_store(&raw);
        raw.zeroize();
        parsed.map(|data| Self::from_parsed(path, data, disk_sha256))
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
            last_bt_mac: None,
            bt_peers: Vec::new(),
            dirty: false,
            migration_pending: false,
            pending_legacy_cleanup: Vec::new(),
            last_cleanup_removed: 0,
            last_disk_sha256: None,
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

    pub fn has_pending_flush(&self) -> bool {
        self.dirty || self.migration_pending || !self.pending_legacy_cleanup.is_empty()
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
        self.save_and_finalize()
    }

    pub fn remove_controller(&mut self, id: &str) -> Result<bool, HapError> {
        let before = self.controllers.len();
        self.controllers
            .retain(|(cid, _)| !cid.eq_ignore_ascii_case(id));
        if self.controllers.len() != before {
            for peer in &mut self.bt_peers {
                if peer
                    .controller_id
                    .as_deref()
                    .is_some_and(|cid| cid.eq_ignore_ascii_case(id))
                {
                    peer.controller_id = None;
                }
            }
            self.prune_empty_peers();
            self.save_and_finalize()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn clear_controllers(&mut self) -> Result<(), HapError> {
        self.controllers.clear();
        self.save_and_finalize()
    }

    /// Re-synchronizes in-memory pairing state with disk so an external `ClearAllPairings`
    /// (removing `homekit.bin` on disk) or external file edit takes effect immediately without
    /// restarting `cprxd` and never resurrects externally deleted controllers.
    ///
    /// Skips reloading whenever on-disk raw bytes still match our last loaded/saved SHA-256
    /// fingerprint, preserving unflushed early-boot `EROFS` mutations (`dirty`,
    /// `migration_pending`) and remaining `pending_legacy_cleanup` entries.
    pub fn sync_from_disk(&mut self) {
        let mut raw = match read_store_bytes(&self.path) {
            Ok(bytes) => bytes,
            Err(HapError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                if self.last_disk_sha256.is_some() || (!self.dirty && !self.migration_pending) {
                    self.controllers.clear();
                    self.bt_peers.clear();
                    self.last_bt_mac = None;
                    self.dirty = false;
                    self.migration_pending = false;
                    self.pending_legacy_cleanup.clear();
                    self.last_disk_sha256 = None;
                }
                return;
            }
            Err(_) => return,
        };
        let disk_sha256 = sha256_bytes(&raw);
        if self.last_disk_sha256 == Some(disk_sha256) {
            raw.zeroize();
            return;
        }
        let parsed = parse_raw_store(&raw);
        raw.zeroize();
        if let Ok(disk) = parsed {
            self.format = disk.format;
            self.device_id = disk.device_id;
            self.seed = disk.seed;
            self.public_key = disk.public_key;
            self.controllers = disk.controllers;
            self.last_bt_mac = disk.last_bt_mac;
            self.bt_peers = disk.bt_peers;
            self.dirty = false;
            self.migration_pending = false;
            self.pending_legacy_cleanup.clear();
            self.last_disk_sha256 = Some(disk_sha256);
        }
    }

    /// Flushes deferred read-only early-boot migration or BT cache mutations once storage becomes
    /// writable, removing legacy sidecar files ONLY after the unified store write succeeds.
    /// Returns `Ok(false)` with zero disk I/O when nothing is pending; when only legacy sidecar
    /// cleanup remains, retries unlinking without rewriting `homekit.bin`.
    pub fn try_flush_pending(&mut self) -> Result<bool, HapError> {
        if !self.has_pending_flush() {
            return Ok(false);
        }
        if !self.dirty && !self.migration_pending {
            return Ok(self.cleanup_pending_legacy_files() > 0);
        }
        self.save_and_finalize()?;
        Ok(true)
    }

    pub(super) fn cleanup_pending_legacy_files(&mut self) -> usize {
        self.last_cleanup_removed = 0;
        if !self.pending_legacy_cleanup.is_empty() {
            let paths = std::mem::take(&mut self.pending_legacy_cleanup);
            for path in paths {
                match unlink_legacy_regular_file(&path) {
                    Ok(true) => self.last_cleanup_removed += 1,
                    Ok(false) => {}
                    Err(_) => self.pending_legacy_cleanup.push(path),
                }
            }
        }
        self.last_cleanup_removed
    }

    pub(super) fn save_and_finalize(&mut self) -> Result<(), HapError> {
        let saved_sha256 = match self.save_returning_sha256() {
            Ok(hash) => hash,
            Err(e) => {
                self.dirty = true;
                return Err(e);
            }
        };
        self.last_disk_sha256 = Some(saved_sha256);
        self.dirty = false;
        self.migration_pending = false;
        let _ = self.cleanup_pending_legacy_files();
        Ok(())
    }

    /// Atomic durable persistence preserving format: serialize -> `.tmp` (`0600`) -> `fsync` -> `rename` -> dir `fsync`.
    pub fn save(&self) -> Result<(), HapError> {
        self.save_returning_sha256().map(|_| ())
    }

    fn save_returning_sha256(&self) -> Result<[u8; 32], HapError> {
        refuse_non_regular_if_present(&self.path)?;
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
                self.last_bt_mac.as_deref(),
                &self.bt_peers,
            )?,
        };
        let payload_sha256 = sha256_bytes(&payload);

        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        refuse_non_regular_if_present(&tmp_path)?;
        let _ = fs::remove_file(&tmp_path);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let write_res = (|| -> io::Result<()> {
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
        Ok(payload_sha256)
    }
}
