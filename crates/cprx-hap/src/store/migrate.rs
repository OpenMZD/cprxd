// SPDX-License-Identifier: GPL-3.0-or-later
//! Automatic one-time migration from legacy fragmented pairing/BT sidecar files
//! (`bt-controller-map.txt`, `bt-last.txt`, `bt-rfcomm-channels.txt`) into unified `PairingStore`.

use super::format::normalize_bt_mac;
use super::{MAX_RFCOMM_CHANNEL, MIN_RFCOMM_CHANNEL, PairingStore, StoreFormat};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const MAX_LEGACY_FILE_BYTES: u64 = 16 * 1024;

/// Summary of a startup legacy 4-file migration attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub migrated: bool,
    pub persisted: bool,
    pub imported_controller_mappings: usize,
    pub imported_rfcomm_channels: usize,
    pub imported_last_bt_mac: bool,
    pub removed_legacy_files: usize,
    pub skipped_symlinks: Vec<PathBuf>,
    pub read_errors: Vec<String>,
    pub deferred_err: Option<String>,
}

#[derive(Debug)]
enum LegacyReadOutcome {
    Missing,
    Symlink,
    Ok(String),
    Err(io::Error),
}

fn read_legacy_regular_file(path: &Path) -> LegacyReadOutcome {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return LegacyReadOutcome::Missing,
        Err(e) => return LegacyReadOutcome::Err(e),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return LegacyReadOutcome::Symlink;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) => return LegacyReadOutcome::Err(e),
    };
    let mut raw = String::new();
    if let Err(e) = file.take(MAX_LEGACY_FILE_BYTES).read_to_string(&mut raw) {
        return LegacyReadOutcome::Err(e);
    }
    LegacyReadOutcome::Ok(raw)
}

fn legacy_rfcomm_channels_path(bt_cache_path: &Path) -> PathBuf {
    match bt_cache_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("bt-rfcomm-channels.txt"),
        _ => PathBuf::from("bt-rfcomm-channels.txt"),
    }
}

pub(super) fn unlink_legacy_regular_file(path: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && let Ok(dir) = fs::File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

impl PairingStore {
    /// Imports any legacy sidecar files (`bt-controller-map.txt` alongside `homekit.bin`,
    /// `bt_cache_path` / `bt-last.txt`, and sibling `bt-rfcomm-channels.txt`) into this unified
    /// `PairingStore`, persists atomically as JSON, and deletes the imported legacy files ONLY
    /// after the unified store write succeeds.
    ///
    /// On read-only early-boot filesystems (`EROFS`), all imported data remains immediately live
    /// in memory while `pending_legacy_cleanup` defers persistence & cleanup until storage is
    /// writable (`try_flush_pending()` or the next mutating save). On steady-state boots with no
    /// legacy files present, performs zero disk writes.
    pub fn migrate_legacy_bt_files(&mut self, bt_cache_path: &Path) -> MigrationReport {
        let mut report = MigrationReport::default();
        let map_path = self.path.with_file_name("bt-controller-map.txt");
        let last_path = bt_cache_path.to_path_buf();
        let channels_path = legacy_rfcomm_channels_path(bt_cache_path);
        let mut imported_paths: Vec<PathBuf> = Vec::new();

        // 1. `bt-controller-map.txt`: `<BT_MAC> <controller_id>` lines.
        match read_legacy_regular_file(&map_path) {
            LegacyReadOutcome::Missing => {}
            LegacyReadOutcome::Symlink => report.skipped_symlinks.push(map_path),
            LegacyReadOutcome::Err(e) => {
                report
                    .read_errors
                    .push(format!("{}: {e}", map_path.display()));
            }
            LegacyReadOutcome::Ok(raw) => {
                for line in raw.lines() {
                    let mut parts = line.split_whitespace();
                    let (Some(mac), Some(cid), None) = (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };
                    if self.controller_for_mac(mac).is_none()
                        && self.mac_for_controller(cid).is_none()
                        && self.associate_controller_mac_in_mem(mac, cid)
                    {
                        report.imported_controller_mappings += 1;
                    }
                }
                imported_paths.push(map_path);
            }
        }

        // 2. `bt-rfcomm-channels.txt`: `<BT_MAC>=<1..=30>` lines.
        match read_legacy_regular_file(&channels_path) {
            LegacyReadOutcome::Missing => {}
            LegacyReadOutcome::Symlink => report.skipped_symlinks.push(channels_path),
            LegacyReadOutcome::Err(e) => {
                report
                    .read_errors
                    .push(format!("{}: {e}", channels_path.display()));
            }
            LegacyReadOutcome::Ok(raw) => {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let Some((mac_raw, ch_raw)) = trimmed.split_once('=') else {
                        continue;
                    };
                    let Ok(ch) = ch_raw.trim().parse::<u8>() else {
                        continue;
                    };
                    if (MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&ch)
                        && self.rfcomm_channel(mac_raw).is_none()
                        && self.set_rfcomm_channel_in_mem(mac_raw, ch)
                    {
                        report.imported_rfcomm_channels += 1;
                    }
                }
                imported_paths.push(channels_path);
            }
        }

        // 3. `bt-last.txt`: single `<BT_MAC>` line.
        match read_legacy_regular_file(&last_path) {
            LegacyReadOutcome::Missing => {}
            LegacyReadOutcome::Symlink => report.skipped_symlinks.push(last_path),
            LegacyReadOutcome::Err(e) => {
                report
                    .read_errors
                    .push(format!("{}: {e}", last_path.display()));
            }
            LegacyReadOutcome::Ok(raw) => {
                if self.last_bt_mac.is_none()
                    && let Some(norm) = normalize_bt_mac(&raw)
                {
                    let seq = self.next_last_used_seq();
                    self.last_bt_mac = Some(norm.clone());
                    let slot = self.ensure_peer_slot(&norm);
                    if slot.last_used_seq.is_none() {
                        slot.last_used_seq = Some(seq);
                    }
                    report.imported_last_bt_mac = true;
                }
                imported_paths.push(last_path);
            }
        }

        if imported_paths.is_empty() {
            return report;
        }

        report.migrated = true;
        self.format = StoreFormat::Json;
        self.migration_pending = true;
        self.dirty = true;
        for path in imported_paths {
            if !self.pending_legacy_cleanup.contains(&path) {
                self.pending_legacy_cleanup.push(path);
            }
        }

        match self.save_and_finalize() {
            Ok(()) => {
                report.persisted = true;
                report.removed_legacy_files = self.last_cleanup_removed;
            }
            Err(e) => {
                report.deferred_err = Some(e.to_string());
            }
        }
        report
    }
}
