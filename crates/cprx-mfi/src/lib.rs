// SPDX-License-Identifier: GPL-3.0-or-later
//! Hardware Apple MFi 2.0C Authentication Coprocessor driver (`/dev/i2c-2 @ 0x10`).
//!
//! Implements the exact wire protocol specified in `docs/WIRE_SPEC.md` §3:
//! - Wake/reset pulse on `GPIO1_IO16` (`0` for 30 ms, then `1` for 35 ms).
//! - Separate STOP-START single-message `I2C_RDWR` transactions with fast retry-on-NACK
//!   (`1 ms`), stepped bus-busy backoff (`2 -> 5 -> 10 ms` on `EAGAIN`/`EBUSY`/`ETIMEDOUT`
//!   up to `600 ms`), and automatic register re-select on bus-busy errors or persistent read
//!   NACKs for embedded I2C controller compatibility.
//! - Bounded multi-attempt `open_cached` initialization (up to 3 attempts with fresh wake
//!   pulses on failure; zero extra overhead when attempt #1 succeeds).
//! - Boot-once cached DER X.509 certificate read (128-byte page reads `0x31..=0x3A`) behind
//!   a non-poisoning `LazyMfiProvider` that recovers lazily after transient boot failures.
//! - Mutex-serialized hardware RSA challenge signing (`0x20`/`0x21`/`0x10`/`0x11`/`0x12`).

mod cert_cache;
#[cfg(any(target_os = "linux", test))]
mod i2c;
mod lazy;
#[cfg(target_os = "linux")]
pub mod linux;
mod mock;
mod protocol;
#[cfg(test)]
mod tests;

pub use cert_cache::{load_cached_mfi_cert, save_cached_mfi_cert};
pub use lazy::{DEFAULT_LAZY_RETRY_COOLDOWN, LazyMfiProvider};
pub use mock::MockMfiProvider;
pub use protocol::{
    CachedMfi, MAX_OPEN_INIT_ATTEMPTS, open_cached_with_retries,
    open_cached_with_retries_and_cert_cache,
};

use std::fmt;
use std::thread;
use std::time::Duration;

pub const DEFAULT_MFI_I2C_DEV: &str = "/dev/i2c-2";
pub const MFI_I2C_ADDR: u16 = 0x10;
pub const MFI_RESET_GPIO: u32 = 16;

pub const REG_DEVICE_VERSION: u8 = 0x00;
pub const REG_FIRMWARE_VERSION: u8 = 0x01;
pub const REG_AUTH_PROTO_MAJOR: u8 = 0x02;
pub const REG_AUTH_PROTO_MINOR: u8 = 0x03;
pub const REG_DEVICE_ID: u8 = 0x04;
pub const REG_ERROR_CODE: u8 = 0x05;
pub const REG_AUTH_CTRL_STATUS: u8 = 0x10;
pub const REG_CHALLENGE_RESP_LEN: u8 = 0x11;
pub const REG_CHALLENGE_RESP_DATA: u8 = 0x12;
pub const REG_CHALLENGE_LEN: u8 = 0x20;
pub const REG_CHALLENGE_DATA: u8 = 0x21;
pub const REG_CERT_DATA_LEN: u8 = 0x30;
pub const REG_CERT_DATA_PAGE0: u8 = 0x31;

pub const MFI_CERT_PAGE_BYTES: usize = 128;
pub const MFI_CERT_MIN_BYTES: usize = 64;
pub const MFI_CERT_MAX_BYTES: usize = 1280;
pub const MFI_SIG_MAX_BYTES: usize = 256;
pub const MFI_CHALLENGE_MAX_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfiChipInfo {
    pub device_version: u8,
    pub firmware_version: u8,
    pub proto_major: u8,
    pub proto_minor: u8,
    pub device_id: u32,
    pub cert_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MfiError {
    Io(String),
    InvalidCertificateLength(usize),
    InvalidChallengeLength(usize),
    InvalidSignatureLength(usize),
    CoprocessorError { status: u8, error_code: u8 },
    SignTimeout { last_status: u8 },
}

impl fmt::Display for MfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "MFi I/O error: {msg}"),
            Self::InvalidCertificateLength(n) => {
                write!(f, "invalid MFi certificate length {n} (expected 64..=1280)")
            }
            Self::InvalidChallengeLength(n) => {
                write!(f, "invalid MFi challenge length {n} (expected 1..=128)")
            }
            Self::InvalidSignatureLength(n) => {
                write!(f, "invalid MFi signature length {n} (expected 1..=256)")
            }
            Self::CoprocessorError { status, error_code } => {
                write!(
                    f,
                    "MFi coprocessor error: status=0x{status:02x} error_code=0x{error_code:02x}"
                )
            }
            Self::SignTimeout { last_status } => {
                write!(
                    f,
                    "MFi signature timed out (last_status=0x{last_status:02x})"
                )
            }
        }
    }
}

impl std::error::Error for MfiError {}

/// Low-level register bus abstraction for MFi 2.0C (real Linux I2C or deterministic mock).
pub trait MfiBus: Send {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError>;
    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError>;
    /// Wait between initiating RSA signing (`0x10 = 0x01`) and polling status.
    fn sign_wait(&self, dur: Duration) {
        thread::sleep(dur);
    }
}

/// High-level MFi authentication provider consumed by `cprx-iap2` and `cprx-hap`.
pub trait MfiProvider: Send + Sync {
    fn chip_info(&self) -> MfiChipInfo;
    fn certificate_der(&self) -> &[u8];
    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError>;
    /// Lock-free fast-path retry to persist the hardware-verified DER cert cache (`mfi-cert.bin`)
    /// once persistent storage transitions from early-boot read-only (`EROFS`) to read-write.
    /// Returns `true` iff the cache file was newly persisted on this call; no-op once persisted.
    fn try_persist_cert_cache(&self) -> bool {
        false
    }
}
