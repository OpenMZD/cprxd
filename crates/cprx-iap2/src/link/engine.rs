// SPDX-License-Identifier: GPL-3.0-or-later
//! Stateful iAP2 Link Layer state machine (SYN/ACK handshake, sequence tracking, retransmission).

use super::{
    CTRL_ACK, CTRL_EAK, CTRL_RST, CTRL_SYN, DEFAULT_CONTROL_SESSION_ID, IAP2_DETECT, LinkPacket,
    LinkSyncPayload, ParsedLinkItem,
};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPhase {
    Detecting,
    SynSent,
    Open,
    Closed,
}

struct UnackedTx {
    seq: u8,
    raw: Vec<u8>,
    sent_at: Instant,
    retries: u8,
}

/// Stateful iAP2 Link Layer protocol engine (usable over RFCOMM or AirPlay `iAPSendMessage`).
pub struct Iap2Link {
    phase: LinkPhase,
    tx_seq: u8,
    last_rx_seq: u8,
    has_rx_seq: bool,
    control_session_id: u8,
    max_outstanding: u8,
    retransmit_timeout: Duration,
    max_retransmissions: u8,
    unacked: VecDeque<UnackedTx>,
}

impl Iap2Link {
    pub fn new(initial_seq: u8) -> Self {
        Self {
            phase: LinkPhase::Detecting,
            tx_seq: initial_seq,
            last_rx_seq: 0,
            has_rx_seq: false,
            control_session_id: DEFAULT_CONTROL_SESSION_ID,
            max_outstanding: 5,
            retransmit_timeout: Duration::from_millis(2000),
            max_retransmissions: 5,
            unacked: VecDeque::new(),
        }
    }

    pub fn phase(&self) -> LinkPhase {
        self.phase
    }

    pub fn control_session_id(&self) -> u8 {
        self.control_session_id
    }

    /// Number of transmitted link packets still awaiting a cumulative ACK from the peer.
    pub fn unacked_count(&self) -> usize {
        self.unacked.len()
    }

    /// Sequence number of the most recently transmitted link packet.
    pub fn last_tx_seq(&self) -> u8 {
        self.tx_seq
    }

    /// Returns `true` iff outbound link sequence `seq` is still unacknowledged in flight.
    pub fn is_seq_unacked(&self, seq: u8) -> bool {
        self.unacked.iter().any(|tx| tx.seq == seq)
    }

    /// Negotiated maximum number of unacknowledged outbound link packets.
    pub fn max_outstanding(&self) -> u8 {
        self.max_outstanding
    }

    /// Returns `true` when the link is `Open` and has window headroom for another outbound packet
    /// without risking unacked-buffer eviction or `tx_seq` gaps.
    pub fn can_send_more(&self) -> bool {
        self.phase == LinkPhase::Open && self.unacked.len() < usize::from(self.max_outstanding)
    }

    /// Returns the initial 6-byte detection sequence to send immediately upon connection.
    pub fn start_detect(&mut self) -> Vec<u8> {
        self.phase = LinkPhase::Detecting;
        IAP2_DETECT.to_vec()
    }

    /// Builds and queues the initial `SYN` packet.
    pub fn build_syn(&mut self) -> Vec<u8> {
        let lsp = LinkSyncPayload::default();
        let pkt = LinkPacket {
            control: CTRL_SYN,
            seq: self.tx_seq,
            ack: 0,
            session_id: 0,
            payload: lsp.encode(),
        };
        let raw = pkt.encode();
        self.phase = LinkPhase::SynSent;
        self.unacked.clear();
        self.unacked.push_back(UnackedTx {
            seq: self.tx_seq,
            raw: raw.clone(),
            sent_at: Instant::now(),
            retries: 0,
        });
        raw
    }

    /// Handles an incoming parsed item; returns `(outbound_raw_packets, optional_control_payload)`.
    pub fn on_item(&mut self, item: ParsedLinkItem) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
        let mut out = Vec::new();
        match item {
            ParsedLinkItem::Detect => {
                if self.phase == LinkPhase::Detecting {
                    out.push(self.build_syn());
                }
                (out, None)
            }
            ParsedLinkItem::Packet(pkt) => {
                if (pkt.control & CTRL_RST) != 0 {
                    self.phase = LinkPhase::Closed;
                    self.unacked.clear();
                    return (out, None);
                }

                // Process cumulative ACK
                if (pkt.control & CTRL_ACK) != 0 {
                    self.acknowledge_up_to(pkt.ack);
                }

                // Process EAK selective retransmit requests
                if (pkt.control & CTRL_EAK) != 0 && !pkt.payload.is_empty() {
                    let received: &[u8] = &pkt.payload;
                    for item in &mut self.unacked {
                        if !received.contains(&item.seq) {
                            item.sent_at = Instant::now();
                            out.push(item.raw.clone());
                        }
                    }
                }

                // Handle SYN / SYN|ACK
                if (pkt.control & CTRL_SYN) != 0 {
                    if let Some(peer_lsp) = LinkSyncPayload::decode(&pkt.payload) {
                        if let Some(cid) = peer_lsp.control_session_id() {
                            self.control_session_id = cid;
                        }
                        self.max_outstanding = peer_lsp.max_outstanding.clamp(1, 32);
                        self.retransmit_timeout = Duration::from_millis(u64::from(
                            peer_lsp.retransmit_timeout_ms.max(250),
                        ));
                        self.max_retransmissions = peer_lsp.max_retransmissions.clamp(2, 15);
                    }
                    self.last_rx_seq = pkt.seq;
                    self.has_rx_seq = true;

                    if (pkt.control & CTRL_ACK) != 0 {
                        // Peer responded SYN|ACK to our SYN -> send pure ACK and enter Open
                        self.phase = LinkPhase::Open;
                        out.push(self.build_pure_ack());
                    } else {
                        // Peer initiated SYN -> reply SYN|ACK and enter Open
                        let mut lsp = LinkSyncPayload::default();
                        lsp.sessions[0].id = self.control_session_id;
                        let syn_ack = LinkPacket {
                            control: CTRL_SYN | CTRL_ACK,
                            seq: self.tx_seq,
                            ack: self.last_rx_seq,
                            session_id: 0,
                            payload: lsp.encode(),
                        };
                        let raw = syn_ack.encode();
                        self.phase = LinkPhase::Open;
                        out.push(raw);
                    }
                    return (out, None);
                }

                // Normal session data packet
                if !pkt.payload.is_empty() && (pkt.control & CTRL_EAK) == 0 {
                    let is_next = !self.has_rx_seq || pkt.seq == self.last_rx_seq.wrapping_add(1);
                    if is_next {
                        self.last_rx_seq = pkt.seq;
                        self.has_rx_seq = true;
                        out.push(self.build_pure_ack());
                        if pkt.session_id == self.control_session_id {
                            return (out, Some(pkt.payload));
                        }
                    } else {
                        // Duplicate or out-of-order: re-send cumulative ACK
                        out.push(self.build_pure_ack());
                    }
                }
                (out, None)
            }
        }
    }

    /// Wraps a Control Session payload (`0x40 0x40 ...`) into an iAP2 Link data packet.
    pub fn send_control_payload(&mut self, csm_bytes: &[u8]) -> Vec<u8> {
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let pkt = LinkPacket {
            control: CTRL_ACK,
            seq: self.tx_seq,
            ack: self.last_rx_seq,
            session_id: self.control_session_id,
            payload: csm_bytes.to_vec(),
        };
        let raw = pkt.encode();
        while self.unacked.len() >= usize::from(self.max_outstanding) {
            self.unacked.pop_front();
        }
        self.unacked.push_back(UnackedTx {
            seq: self.tx_seq,
            raw: raw.clone(),
            sent_at: Instant::now(),
            retries: 0,
        });
        raw
    }

    pub fn build_pure_ack(&self) -> Vec<u8> {
        LinkPacket {
            control: CTRL_ACK,
            seq: self.tx_seq,
            ack: self.last_rx_seq,
            session_id: 0,
            payload: Vec::new(),
        }
        .encode()
    }

    /// Returns any overdue packets requiring retransmission; sets phase to `Closed` on max retries.
    pub fn poll_retransmits(&mut self) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut resends = Vec::new();
        for item in &mut self.unacked {
            if now.duration_since(item.sent_at) >= self.retransmit_timeout {
                if item.retries >= self.max_retransmissions {
                    self.phase = LinkPhase::Closed;
                    return Vec::new();
                }
                item.retries += 1;
                item.sent_at = now;
                resends.push(item.raw.clone());
            }
        }
        resends
    }

    fn acknowledge_up_to(&mut self, ack_seq: u8) {
        while let Some(front) = self.unacked.front() {
            let diff = ack_seq.wrapping_sub(front.seq);
            if diff < 128 {
                self.unacked.pop_front();
            } else {
                break;
            }
        }
    }
}
