// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded 16-slot sequence-ordered RTP reorder and RTCP `0xD5` retransmit state machine.

use super::gap::GapTimerState;
use super::{RTP_REORDER_WINDOW, ReorderAction, ReorderDeltas};

#[derive(Clone, Copy)]
struct IncomingPacket<'a> {
    seq: u16,
    payload: &'a [u8],
    from_rtx: bool,
    is_behind_highest: bool,
}

#[derive(Clone)]
struct BufferedRtpPacket {
    seq: u16,
    payload: Vec<u8>,
    from_rtx: bool,
}

/// Bounded sequence-ordered RTP reorder & RTCP `0xD5` retransmit state machine for
/// `MainHighAudio (102)` (`16` slots, `100 ms` holdback, `30 ms` single bounded RTX retry).
///
/// Zero heap allocations occur in the common in-order fast path (`try_accept_in_order`).
pub struct RtpReorderBuffer {
    next_seq: Option<u16>,
    highest_seen: Option<u16>,
    slots: [Option<BufferedRtpPacket>; RTP_REORDER_WINDOW],
    buffered_count: usize,
    gap: GapTimerState,
    ooo_count: u32,
    lost_count: u32,
    rtx_ok_count: u32,
}

impl Default for RtpReorderBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RtpReorderBuffer {
    pub fn new() -> Self {
        Self {
            next_seq: None,
            highest_seen: None,
            slots: std::array::from_fn(|_| None),
            buffered_count: 0,
            gap: GapTimerState::default(),
            ooo_count: 0,
            lost_count: 0,
            rtx_ok_count: 0,
        }
    }

    #[inline]
    pub fn has_pending_gap(&self) -> bool {
        self.buffered_count > 0 && self.gap.is_armed()
    }

    #[inline]
    pub fn ooo_count(&self) -> u32 {
        self.ooo_count
    }

    #[inline]
    pub fn lost_count(&self) -> u32 {
        self.lost_count
    }

    #[inline]
    pub fn rtx_tx_count(&self) -> u32 {
        self.gap.rtx_tx_count
    }

    #[inline]
    pub fn rtx_ok_count(&self) -> u32 {
        self.rtx_ok_count
    }

    /// Computes the optimal `poll(2)` timeout in milliseconds (`50 ms` when quiescent, `1..=20 ms`
    /// while a missing-packet holdback / `0xD5` retry deadline is armed).
    pub fn poll_timeout_ms(&self, now_ms: u64) -> i32 {
        self.gap.poll_timeout_ms(now_ms, self.buffered_count)
    }

    /// Zero-allocation fast path for the common in-order packet (or very first packet of stream).
    /// Returns `true` when the caller may decode `payload` directly without buffering.
    pub fn try_accept_in_order(&mut self, seq: u16, from_rtx: bool) -> bool {
        match self.next_seq {
            None => {
                self.next_seq = Some(seq.wrapping_add(1));
                self.highest_seen = Some(seq);
                if from_rtx {
                    self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
                }
                true
            }
            Some(expected) if seq == expected && self.buffered_count == 0 => {
                self.next_seq = Some(seq.wrapping_add(1));
                if self
                    .highest_seen
                    .is_none_or(|hi| (seq.wrapping_sub(hi) as i16) > 0)
                {
                    self.highest_seen = Some(seq);
                }
                if from_rtx {
                    self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
                }
                self.gap.clear_timer();
                true
            }
            Some(_) => false,
        }
    }

    /// Processes an out-of-order, gap-creating, or buffered-window packet and appends ordered
    /// [`ReorderAction`]s into `actions`.
    pub fn push_packet(
        &mut self,
        seq: u16,
        payload: &[u8],
        from_rtx: bool,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) -> ReorderDeltas {
        let prev_ooo = self.ooo_count;
        let prev_lost = self.lost_count;
        let prev_rtx_ok = self.rtx_ok_count;

        if self.try_accept_in_order(seq, from_rtx) {
            actions.push(ReorderAction::Deliver {
                seq,
                payload: payload.to_vec(),
                from_rtx,
            });
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
        }

        let is_behind_highest = !from_rtx
            && self
                .highest_seen
                .is_some_and(|hi| (seq.wrapping_sub(hi) as i16) < 0);
        if self
            .highest_seen
            .is_none_or(|hi| (seq.wrapping_sub(hi) as i16) > 0)
        {
            self.highest_seen = Some(seq);
        }

        let next = self.next_seq.unwrap_or(seq);
        let delta = seq.wrapping_sub(next) as i16;

        if delta < 0 {
            if is_behind_highest {
                self.ooo_count = self.ooo_count.saturating_add(1);
            }
            // Stale / already delivered or already expired packet: ignore cleanly.
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
        }

        let incoming = IncomingPacket {
            seq,
            payload,
            from_rtx,
            is_behind_highest,
        };

        if delta == 0 {
            self.deliver_expected_and_drain(incoming, now_ms, actions);
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
        }

        // Huge discontinuity (> 64 packets ≈ > 1.5 s): reset cleanly to new stream sequence.
        if delta > 64 {
            self.reset_on_discontinuity(seq, payload, from_rtx, actions);
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
        }

        let (next, head_advanced) = self.expire_overflow_head(seq, next, actions);

        // Now guaranteed `0 <= (seq - next) < RTP_REORDER_WINDOW`.
        if seq == next {
            self.deliver_expected_and_drain(incoming, now_ms, actions);
        } else {
            self.buffer_future_packet(incoming, head_advanced, now_ms, actions);
        }

        self.delta_since(prev_ooo, prev_lost, prev_rtx_ok)
    }

    /// Checks active holdback timeout (`100 ms`) and single bounded `0xD5` RTX retry (`30 ms`).
    pub fn poll_timeouts(
        &mut self,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) -> ReorderDeltas {
        let prev_ooo = self.ooo_count;
        let prev_lost = self.lost_count;
        let prev_rtx_ok = self.rtx_ok_count;

        let Some(expired) = self.gap.holdback_expired(now_ms) else {
            return ReorderDeltas::default();
        };
        if self.buffered_count == 0 {
            self.gap.clear_timer();
            return ReorderDeltas::default();
        }

        if expired {
            let Some(mut next) = self.next_seq else {
                self.gap.clear_timer();
                return ReorderDeltas::default();
            };
            let first_lost = next;
            let mut lost_cnt = 0u16;
            while lost_cnt < (RTP_REORDER_WINDOW as u16) && !self.has_slot(next) {
                next = next.wrapping_add(1);
                lost_cnt = lost_cnt.saturating_add(1);
            }
            if lost_cnt > 0 {
                self.lost_count = self.lost_count.saturating_add(u32::from(lost_cnt));
                actions.push(ReorderAction::LostGap {
                    first_seq: first_lost,
                    count: lost_cnt,
                });
            }
            if lost_cnt as usize >= RTP_REORDER_WINDOW {
                self.clear_slots();
            }
            self.next_seq = Some(next);
            self.drain_contiguous(actions);
            self.refresh_gap_after_advance(now_ms, actions);
        } else if let Some(next) = self.next_seq {
            let missing = self.contiguous_missing_at_head(next);
            self.gap.maybe_emit_retry(next, missing, now_ms, actions);
        }

        self.delta_since(prev_ooo, prev_lost, prev_rtx_ok)
    }

    fn deliver_expected_and_drain(
        &mut self,
        pkt: IncomingPacket<'_>,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) {
        if pkt.is_behind_highest {
            self.ooo_count = self.ooo_count.saturating_add(1);
        }
        if pkt.from_rtx {
            self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
        }
        actions.push(ReorderAction::Deliver {
            seq: pkt.seq,
            payload: pkt.payload.to_vec(),
            from_rtx: pkt.from_rtx,
        });
        self.next_seq = Some(pkt.seq.wrapping_add(1));
        self.drain_contiguous(actions);
        self.refresh_gap_after_advance(now_ms, actions);
    }

    fn reset_on_discontinuity(
        &mut self,
        seq: u16,
        payload: &[u8],
        from_rtx: bool,
        actions: &mut Vec<ReorderAction>,
    ) {
        self.clear_slots();
        self.gap.clear_all();
        self.next_seq = Some(seq.wrapping_add(1));
        self.highest_seen = Some(seq);
        if from_rtx {
            self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
        }
        actions.push(ReorderAction::Deliver {
            seq,
            payload: payload.to_vec(),
            from_rtx,
        });
    }

    /// Expires oldest missing head(s) on reorder-window overflow (`16 <= delta <= 64`) so buffered
    /// packets remain strictly bounded within `RTP_REORDER_WINDOW`.
    fn expire_overflow_head(
        &mut self,
        seq: u16,
        mut next: u16,
        actions: &mut Vec<ReorderAction>,
    ) -> (u16, bool) {
        let mut head_advanced = false;
        while (seq.wrapping_sub(next) as i16) >= (RTP_REORDER_WINDOW as i16) {
            head_advanced = true;
            if let Some(pkt) = self.take_slot(next) {
                actions.push(ReorderAction::Deliver {
                    seq: pkt.seq,
                    payload: pkt.payload,
                    from_rtx: pkt.from_rtx,
                });
                next = next.wrapping_add(1);
            } else {
                let first_lost = next;
                let mut lost_cnt = 0u16;
                while (seq.wrapping_sub(next) as i16) >= (RTP_REORDER_WINDOW as i16)
                    && !self.has_slot(next)
                {
                    next = next.wrapping_add(1);
                    lost_cnt = lost_cnt.saturating_add(1);
                }
                if lost_cnt > 0 {
                    self.lost_count = self.lost_count.saturating_add(u32::from(lost_cnt));
                    actions.push(ReorderAction::LostGap {
                        first_seq: first_lost,
                        count: lost_cnt,
                    });
                }
            }
        }
        self.next_seq = Some(next);
        if head_advanced {
            self.drain_contiguous(actions);
            next = self.next_seq.unwrap_or(next);
        }
        (next, head_advanced)
    }

    fn buffer_future_packet(
        &mut self,
        pkt: IncomingPacket<'_>,
        head_advanced: bool,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) {
        let idx = (pkt.seq as usize) % RTP_REORDER_WINDOW;
        let already_present = self.slots[idx].as_ref().is_some_and(|p| p.seq == pkt.seq);
        if !already_present {
            if pkt.is_behind_highest {
                self.ooo_count = self.ooo_count.saturating_add(1);
            }
            if self.slots[idx].is_none() {
                self.buffered_count += 1;
            }
            if pkt.from_rtx {
                self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
            }
            self.slots[idx] = Some(BufferedRtpPacket {
                seq: pkt.seq,
                payload: pkt.payload.to_vec(),
                from_rtx: pkt.from_rtx,
            });
        }
        if head_advanced {
            self.refresh_gap_after_advance(now_ms, actions);
        } else if !self.gap.is_armed() {
            self.arm_new_gap(now_ms, actions);
        }
    }

    #[inline]
    fn delta_since(&self, prev_ooo: u32, prev_lost: u32, prev_rtx_ok: u32) -> ReorderDeltas {
        ReorderDeltas {
            ooo: self.ooo_count.saturating_sub(prev_ooo),
            lost: self.lost_count.saturating_sub(prev_lost),
            rtx_ok: self.rtx_ok_count.saturating_sub(prev_rtx_ok),
        }
    }

    #[inline]
    fn has_slot(&self, seq: u16) -> bool {
        let idx = (seq as usize) % RTP_REORDER_WINDOW;
        self.slots[idx].as_ref().is_some_and(|p| p.seq == seq)
    }

    fn take_slot(&mut self, seq: u16) -> Option<BufferedRtpPacket> {
        let idx = (seq as usize) % RTP_REORDER_WINDOW;
        if self.slots[idx].as_ref().is_some_and(|p| p.seq == seq) {
            self.buffered_count = self.buffered_count.saturating_sub(1);
            return self.slots[idx].take();
        }
        None
    }

    fn clear_slots(&mut self) {
        self.slots.fill(None);
        self.buffered_count = 0;
    }

    fn drain_contiguous(&mut self, actions: &mut Vec<ReorderAction>) {
        let Some(mut next) = self.next_seq else {
            return;
        };
        while let Some(pkt) = self.take_slot(next) {
            actions.push(ReorderAction::Deliver {
                seq: pkt.seq,
                payload: pkt.payload,
                from_rtx: pkt.from_rtx,
            });
            next = next.wrapping_add(1);
        }
        self.next_seq = Some(next);
    }

    fn contiguous_missing_at_head(&self, next: u16) -> u16 {
        let mut count = 0u16;
        let mut cur = next;
        while (count as usize) < RTP_REORDER_WINDOW && !self.has_slot(cur) {
            count += 1;
            cur = cur.wrapping_add(1);
        }
        count
    }

    fn arm_new_gap(&mut self, now_ms: u64, actions: &mut Vec<ReorderAction>) {
        let head = self
            .next_seq
            .map(|next| (next, self.contiguous_missing_at_head(next)));
        self.gap.arm_new_gap(head, now_ms, actions);
    }

    fn refresh_gap_after_advance(&mut self, now_ms: u64, actions: &mut Vec<ReorderAction>) {
        if self.buffered_count == 0 {
            self.gap.clear_timer();
        } else {
            self.arm_new_gap(now_ms, actions);
        }
    }
}
