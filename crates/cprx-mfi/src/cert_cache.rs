// SPDX-License-Identifier: GPL-3.0-or-later
//! CRC-32-verified atomic disk cache for the immutable factory MFi DER X.509 certificate.

use crate::{MFI_CERT_MAX_BYTES, MFI_CERT_MIN_BYTES, MfiChipInfo};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MFI_CERT_CACHE_MAGIC: &[u8; 4] = b"MFI1";
const MFI_CERT_CACHE_HDR_LEN: usize = 4 + 4 + 4 + 2 + 4; // 18 bytes
const MFI_CERT_CACHE_MAX_FILE_BYTES: u64 = 4096;

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn encode_mfi_cert_cache(info: &MfiChipInfo, cert_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MFI_CERT_CACHE_HDR_LEN + cert_der.len());
    out.extend_from_slice(MFI_CERT_CACHE_MAGIC);
    out.push(info.device_version);
    out.push(info.firmware_version);
    out.push(info.proto_major);
    out.push(info.proto_minor);
    out.extend_from_slice(&info.device_id.to_be_bytes());
    out.extend_from_slice(&info.cert_len.to_be_bytes());
    let mut crc_input = Vec::with_capacity(10 + cert_der.len());
    crc_input.extend_from_slice(&out[4..14]);
    crc_input.extend_from_slice(cert_der);
    let crc = crc32_ieee(&crc_input);
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(cert_der);
    out
}

/// Validates and loads a disk-cached factory MFi DER certificate iff its chip identity
/// (`device_version`, `firmware_version`, `proto_major`, `proto_minor`, `device_id`, `cert_len`),
/// ASN.1 DER leading byte (`0x30`), and IEEE CRC-32 all match `info`.
pub fn load_cached_mfi_cert(path: &Path, info: &MfiChipInfo) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);
    let f = opts.open(path).ok()?;
    let mut raw = Vec::new();
    f.take(MFI_CERT_CACHE_MAX_FILE_BYTES)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() < MFI_CERT_CACHE_HDR_LEN || &raw[0..4] != MFI_CERT_CACHE_MAGIC {
        return None;
    }
    let dev_ver = raw[4];
    let fw_ver = raw[5];
    let proto_maj = raw[6];
    let proto_min = raw[7];
    let dev_id = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let cert_len = u16::from_be_bytes([raw[12], raw[13]]);
    let stored_crc = u32::from_be_bytes([raw[14], raw[15], raw[16], raw[17]]);
    let cert = &raw[MFI_CERT_CACHE_HDR_LEN..];

    if dev_ver != info.device_version
        || fw_ver != info.firmware_version
        || proto_maj != info.proto_major
        || proto_min != info.proto_minor
        || dev_id != info.device_id
        || cert_len != info.cert_len
        || cert.len() != usize::from(info.cert_len)
        || !(MFI_CERT_MIN_BYTES..=MFI_CERT_MAX_BYTES).contains(&cert.len())
        || cert.first() != Some(&0x30)
    {
        return None;
    }

    let mut crc_input = Vec::with_capacity(10 + cert.len());
    crc_input.extend_from_slice(&raw[4..14]);
    crc_input.extend_from_slice(cert);
    if crc32_ieee(&crc_input) != stored_crc {
        return None;
    }
    Some(cert.to_vec())
}

/// Atomically persists the immutable factory MFi DER certificate (`0600`, symlink-rejecting).
/// Returns `Ok(false)` without touching disk if the identical verified cache already exists.
pub fn save_cached_mfi_cert(path: &Path, info: &MfiChipInfo, cert_der: &[u8]) -> io::Result<bool> {
    if cert_der.len() != usize::from(info.cert_len)
        || !(MFI_CERT_MIN_BYTES..=MFI_CERT_MAX_BYTES).contains(&cert_der.len())
        || cert_der.first() != Some(&0x30)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid MFi DER certificate",
        ));
    }
    if load_cached_mfi_cert(path, info).as_deref() == Some(cert_der) {
        return Ok(false);
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write non-regular MFi cert cache",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    if let Ok(meta) = fs::symlink_metadata(&tmp_path)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write non-regular MFi cert cache tmp",
        ));
    }
    let encoded = encode_mfi_cert_cache(info, cert_der);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(&tmp_path)?;
    f.write_all(&encoded)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_fd) = File::open(parent)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(true)
}
