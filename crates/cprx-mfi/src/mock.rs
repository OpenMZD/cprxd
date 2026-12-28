// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic in-memory MFi coprocessor mock for host unit tests.

use crate::{MFI_CHALLENGE_MAX_BYTES, MfiChipInfo, MfiError, MfiProvider};
use std::sync::{Arc, Mutex};

/// Deterministic in-memory MFi coprocessor mock for host unit tests.
#[derive(Debug, Clone)]
pub struct MockMfiProvider {
    pub info: MfiChipInfo,
    pub cert_der: Vec<u8>,
    pub fixed_sig: Vec<u8>,
    pub sign_calls: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockMfiProvider {
    pub fn new(cert_der: Vec<u8>, fixed_sig: Vec<u8>) -> Self {
        Self {
            info: MfiChipInfo {
                device_version: 0x05,
                firmware_version: 0x01,
                proto_major: 0x02,
                proto_minor: 0x00,
                device_id: 0x0000_0200,
                cert_len: cert_der.len() as u16,
            },
            cert_der,
            fixed_sig,
            sign_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl MfiProvider for MockMfiProvider {
    fn chip_info(&self) -> MfiChipInfo {
        self.info.clone()
    }

    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        if challenge.is_empty() || challenge.len() > MFI_CHALLENGE_MAX_BYTES {
            return Err(MfiError::InvalidChallengeLength(challenge.len()));
        }
        self.sign_calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(challenge.to_vec());
        Ok(self.fixed_sig.clone())
    }
}
