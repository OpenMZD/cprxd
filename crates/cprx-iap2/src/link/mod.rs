// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Apple iAP2 Link Layer (`0xFF 0x5A`, `docs/WIRE_SPEC.md` §5.2).

mod engine;
#[cfg(test)]
mod tests;

pub use engine::{Iap2Link, LinkPhase};

pub const IAP2_DETECT: [u8; 6] = [0xFF, 0x55, 0x02, 0x00, 0xEE, 0x10];
pub const IAP2_SOP: [u8; 2] = [0xFF, 0x5A];

pub const CTRL_SYN: u8 = 0x80;
pub const CTRL_ACK: u8 = 0x40;
pub const CTRL_EAK: u8 = 0x20;
pub const CTRL_RST: u8 = 0x10;
pub const CTRL_SLP: u8 = 0x08;

pub const DEFAULT_CONTROL_SESSION_ID: u8 = 0x0A;
pub const SESSION_TYPE_CONTROL: u8 = 0x00;

/// Two's-complement checksum (`-(sum mod 256) mod 256`).
#[inline]
pub fn twos_complement_checksum(bytes: &[u8]) -> u8 {
    let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

#[inline]
pub fn verify_checksum(bytes_with_ck: &[u8]) -> bool {
    bytes_with_ck
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b))
        == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSessionDesc {
    pub id: u8,
    pub session_type: u8,
    pub version: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSyncPayload {
    pub link_version: u8,
    pub max_outstanding: u8,
    pub max_packet_len: u16,
    pub retransmit_timeout_ms: u16,
    pub cumulative_ack_timeout_ms: u16,
    pub max_retransmissions: u8,
    pub max_cumulative_acks: u8,
    pub sessions: Vec<LinkSessionDesc>,
}

impl Default for LinkSyncPayload {
    fn default() -> Self {
        Self {
            link_version: 1,
            max_outstanding: 5,
            max_packet_len: 0x4000,
            retransmit_timeout_ms: 2000,
            cumulative_ack_timeout_ms: 100,
            max_retransmissions: 5,
            max_cumulative_acks: 3,
            sessions: vec![LinkSessionDesc {
                id: DEFAULT_CONTROL_SESSION_ID,
                session_type: SESSION_TYPE_CONTROL,
                version: 1,
            }],
        }
    }
}

impl LinkSyncPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.sessions.len() * 3);
        out.push(self.link_version);
        out.push(self.max_outstanding);
        out.extend_from_slice(&self.max_packet_len.to_be_bytes());
        out.extend_from_slice(&self.retransmit_timeout_ms.to_be_bytes());
        out.extend_from_slice(&self.cumulative_ack_timeout_ms.to_be_bytes());
        out.push(self.max_retransmissions);
        out.push(self.max_cumulative_acks);
        for s in &self.sessions {
            out.push(s.id);
            out.push(s.session_type);
            out.push(s.version);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 10 {
            return None;
        }
        let mut sessions = Vec::new();
        let mut off = 10usize;
        while off + 3 <= data.len() {
            sessions.push(LinkSessionDesc {
                id: data[off],
                session_type: data[off + 1],
                version: data[off + 2],
            });
            off += 3;
        }
        Some(Self {
            link_version: data[0],
            max_outstanding: data[1],
            max_packet_len: u16::from_be_bytes([data[2], data[3]]),
            retransmit_timeout_ms: u16::from_be_bytes([data[4], data[5]]),
            cumulative_ack_timeout_ms: u16::from_be_bytes([data[6], data[7]]),
            max_retransmissions: data[8],
            max_cumulative_acks: data[9],
            sessions,
        })
    }

    pub fn control_session_id(&self) -> Option<u8> {
        self.sessions
            .iter()
            .find(|s| s.session_type == SESSION_TYPE_CONTROL)
            .map(|s| s.id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPacket {
    pub control: u8,
    pub seq: u8,
    pub ack: u8,
    pub session_id: u8,
    pub payload: Vec<u8>,
}

impl LinkPacket {
    pub fn encode(&self) -> Vec<u8> {
        let total_len: u16 = if self.payload.is_empty() {
            9
        } else {
            (9 + self.payload.len() + 1) as u16
        };
        let mut out = Vec::with_capacity(usize::from(total_len));
        out.extend_from_slice(&IAP2_SOP);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.push(self.control);
        out.push(self.seq);
        out.push(self.ack);
        out.push(self.session_id);
        let hck = twos_complement_checksum(&out[0..8]);
        out.push(hck);
        if !self.payload.is_empty() {
            out.extend_from_slice(&self.payload);
            let pck = twos_complement_checksum(&self.payload);
            out.push(pck);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 9 || raw[0..2] != IAP2_SOP {
            return None;
        }
        let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if total_len < 9 || total_len != raw.len() {
            return None;
        }
        if !verify_checksum(&raw[0..9]) {
            return None;
        }
        let payload = if total_len == 9 {
            Vec::new()
        } else {
            if total_len < 11 {
                return None;
            }
            if !verify_checksum(&raw[9..total_len]) {
                return None;
            }
            raw[9..total_len - 1].to_vec()
        };
        Some(Self {
            control: raw[4],
            seq: raw[5],
            ack: raw[6],
            session_id: raw[7],
            payload,
        })
    }
}

/// Streaming parser extracting `IAP2_DETECT` or `0xFF 0x5A` packets from a byte stream (RFCOMM).
#[derive(Default)]
pub struct LinkStreamParser {
    buf: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedLinkItem {
    Detect,
    Packet(LinkPacket),
}

impl LinkStreamParser {
    pub fn push(&mut self, bytes: &[u8]) {
        if self.buf.len() + bytes.len() > 128 * 1024 {
            self.buf.clear();
        }
        self.buf.extend_from_slice(bytes);
    }

    pub fn next_item(&mut self) -> Option<ParsedLinkItem> {
        loop {
            if self.buf.len() < 2 {
                return None;
            }
            // Check 6-byte detect header `FF 55 02 00 EE 10`
            if self.buf[0] == 0xFF && self.buf[1] == 0x55 {
                if self.buf.len() < 6 {
                    return None;
                }
                if self.buf[..6] == IAP2_DETECT {
                    self.buf.drain(..6);
                    return Some(ParsedLinkItem::Detect);
                }
                self.buf.drain(..1);
                continue;
            }
            // Check 0xFF 0x5A iAP2 link packet
            if self.buf[0] == 0xFF && self.buf[1] == 0x5A {
                if self.buf.len() < 9 {
                    return None;
                }
                if !verify_checksum(&self.buf[0..9]) {
                    self.buf.drain(..1);
                    continue;
                }
                let total_len = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]));
                if !(9..=65525).contains(&total_len) {
                    self.buf.drain(..2);
                    continue;
                }
                if self.buf.len() < total_len {
                    return None;
                }
                let raw: Vec<u8> = self.buf.drain(..total_len).collect();
                if let Some(pkt) = LinkPacket::decode(&raw) {
                    return Some(ParsedLinkItem::Packet(pkt));
                }
                continue;
            }
            // Resync to next 0xFF byte
            if let Some(pos) = self.buf[1..].iter().position(|&b| b == 0xFF) {
                self.buf.drain(..pos + 1);
            } else {
                self.buf.clear();
                return None;
            }
        }
    }
}
