// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room HomeKit Accessory Protocol (HAP) cryptography, pairing, and framing for `cprxd`.
//!
//! Zero OpenSSL dependency; 100% GPL-3.0-or-later compatible crates + dedicated
//! 2-block-interleaved ARMv7 NEON ChaCha20-Poly1305 AEAD.

pub mod aead;
pub mod auth_setup;
pub mod hkdf;
pub mod pair_setup;
pub mod pair_verify;
pub mod srp;
pub mod store;
pub mod stream;
pub mod tlv8;

#[derive(Debug, thiserror::Error)]
pub enum HapError {
    #[error("HAP TLV8 error: {0}")]
    Tlv(&'static str),
    #[error("HAP crypto error: {0}")]
    Crypto(&'static str),
    #[error("HAP authentication failed")]
    Authentication,
    #[error("HAP invalid state: expected M{expected}, got M{actual}")]
    InvalidState { expected: u8, actual: u8 },
    #[error("HAP unknown controller id: {0}")]
    UnknownController(String),
    #[error("HAP invalid format: {0}")]
    InvalidFormat(String),
    #[error("HAP I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HAP MFi error: {0}")]
    Mfi(#[from] cprx_mfi::MfiError),
}
