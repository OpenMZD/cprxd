// SPDX-License-Identifier: GPL-3.0-or-later
//! iAP2 Control Session Message (`0x40 0x40`) binary framing and typed parameter accessors.

use super::{CSM_START, MAX_RAW_PARAM_SUMMARY};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsmMessage {
    pub msg_id: u16,
    pub params: Vec<(u16, Vec<u8>)>,
}

impl CsmMessage {
    pub fn new(msg_id: u16) -> Self {
        Self {
            msg_id,
            params: Vec::new(),
        }
    }

    pub fn push_raw(&mut self, param_id: u16, data: &[u8]) {
        self.params.push((param_id, data.to_vec()));
    }

    pub fn push_flag(&mut self, param_id: u16) {
        self.params.push((param_id, Vec::new()));
    }

    pub fn push_u8(&mut self, param_id: u16, v: u8) {
        self.params.push((param_id, vec![v]));
    }

    pub fn push_u16(&mut self, param_id: u16, v: u16) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_i16(&mut self, param_id: u16, v: i16) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u32(&mut self, param_id: u16, v: u32) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u64(&mut self, param_id: u16, v: u64) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u16_list(&mut self, param_id: u16, ids: &[u16]) {
        let mut buf = Vec::with_capacity(ids.len() * 2);
        for &id in ids {
            buf.extend_from_slice(&id.to_be_bytes());
        }
        self.params.push((param_id, buf));
    }

    pub fn push_cstr(&mut self, param_id: u16, s: &str) {
        let raw = s.as_bytes();
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        let mut buf = Vec::with_capacity(trimmed.len() + 1);
        buf.extend_from_slice(trimmed);
        buf.push(0);
        self.params.push((param_id, buf));
    }

    pub fn push_group(&mut self, param_id: u16, sub_params: &[(u16, Vec<u8>)]) {
        let mut buf = Vec::new();
        for (pid, val) in sub_params {
            let plen = (4 + val.len()) as u16;
            buf.extend_from_slice(&plen.to_be_bytes());
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.extend_from_slice(val);
        }
        self.params.push((param_id, buf));
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (pid, val) in &self.params {
            let plen = (4 + val.len()) as u16;
            body.extend_from_slice(&plen.to_be_bytes());
            body.extend_from_slice(&pid.to_be_bytes());
            body.extend_from_slice(val);
        }
        let total = (6 + body.len()) as u16;
        let mut out = Vec::with_capacity(usize::from(total));
        out.extend_from_slice(&CSM_START);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 6 || raw[0..2] != CSM_START {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if total < 6 || total > raw.len() {
            return None;
        }
        let msg_id = u16::from_be_bytes([raw[4], raw[5]]);
        let mut params = Vec::new();
        let mut off = 6usize;
        while off < total {
            if off + 4 > total {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([raw[off], raw[off + 1]]));
            if plen < 4 || off + plen > total {
                return None;
            }
            let pid = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
            params.push((pid, raw[off + 4..off + plen].to_vec()));
            off += plen;
        }
        Some(Self { msg_id, params })
    }

    pub fn find(&self, param_id: u16) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(id, _)| *id == param_id)
            .map(|(_, v)| v.as_slice())
    }

    pub fn find_str(&self, param_id: u16) -> Option<String> {
        let b = self.find(param_id)?;
        let trimmed = b.strip_suffix(&[0]).unwrap_or(b);
        std::str::from_utf8(trimmed).ok().map(String::from)
    }

    pub fn find_u8(&self, param_id: u16) -> Option<u8> {
        let b = self.find(param_id)?;
        if b.len() == 1 { Some(b[0]) } else { None }
    }

    pub fn find_u16(&self, param_id: u16) -> Option<u16> {
        let b = self.find(param_id)?;
        if b.len() == 2 {
            Some(u16::from_be_bytes([b[0], b[1]]))
        } else {
            None
        }
    }

    pub fn find_u32(&self, param_id: u16) -> Option<u32> {
        let b = self.find(param_id)?;
        if b.len() == 4 {
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        } else {
            None
        }
    }

    /// Reads an unsigned big-endian integer encoded as 1, 2, 4, or 8 bytes.
    pub fn find_u64_flex(&self, param_id: u16) -> Option<u64> {
        let b = self.find(param_id)?;
        match b.len() {
            8 => Some(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])),
            4 => Some(u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))),
            2 => Some(u64::from(u16::from_be_bytes([b[0], b[1]]))),
            1 => Some(u64::from(b[0])),
            _ => None,
        }
    }

    /// Reads a `u16` encoded as either 2 bytes (big-endian) or 1 byte.
    pub fn find_u16_flex(&self, param_id: u16) -> Option<u16> {
        let b = self.find(param_id)?;
        match b.len() {
            2 => Some(u16::from_be_bytes([b[0], b[1]])),
            1 => Some(u16::from(b[0])),
            _ => None,
        }
    }

    /// Reads a signed `i16` encoded as either 2 bytes (big-endian) or 1 signed byte.
    pub fn find_i16_flex(&self, param_id: u16) -> Option<i16> {
        let b = self.find(param_id)?;
        match b.len() {
            2 => Some(i16::from_be_bytes([b[0], b[1]])),
            1 => Some(i16::from(b[0] as i8)),
            _ => None,
        }
    }

    /// Extracts all big-endian `u16` values across repeated `param_id` entries AND/OR packed
    /// multi-`u16` parameter payloads (`len >= 2 && len % 2 == 0`).
    pub fn find_all_u16_list(&self, param_id: u16) -> Vec<u16> {
        let mut out = Vec::new();
        for (id, v) in &self.params {
            if *id == param_id && v.len() >= 2 && v.len().is_multiple_of(2) {
                for chunk in v.as_chunks::<2>().0 {
                    out.push(u16::from_be_bytes(*chunk));
                }
            }
        }
        out
    }

    /// Returns up to [`MAX_RAW_PARAM_SUMMARY`] `(param_id, byte_len)` pairs for wire diagnostics.
    pub fn param_summary(&self) -> Vec<(u16, usize)> {
        self.params
            .iter()
            .take(MAX_RAW_PARAM_SUMMARY)
            .map(|(id, v)| (*id, v.len()))
            .collect()
    }
}
