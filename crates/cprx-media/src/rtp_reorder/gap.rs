// SPDX-License-Identifier: GPL-3.0-or-later
//! Missing-packet holdback deadline and bounded AirPlay RTCP `0xD5` retransmit retry tracker.

use super::{RTP_REORDER_HOLDBACK_MS, RTP_RTX_MAX_GAP, RTP_RTX_RETRY_MS, ReorderAction};

#[derive(Default)]
pub(super) struct GapTimerState {
    started_ms: Option<u64>,
    rtx_sent_count: u8,
    rtx_last_ms: Option<u64>,
    last_rtx_req: Option<(u16, u16, u64)>,
    pub(super) rtx_tx_count: u32,
}

impl GapTimerState {
    #[inline]
    pub(super) fn is_armed(&self) -> bool {
        self.started_ms.is_some()
    }

    pub(super) fn clear_timer(&mut self) {
        self.started_ms = None;
        self.rtx_sent_count = 0;
        self.rtx_last_ms = None;
    }

    pub(super) fn clear_all(&mut self) {
        self.clear_timer();
        self.last_rtx_req = None;
    }

    pub(super) fn poll_timeout_ms(&self, now_ms: u64, buffered_count: usize) -> i32 {
        let Some(started) = self.started_ms else {
            return 50;
        };
        if buffered_count == 0 {
            return 50;
        }
        let mut rem = started
            .saturating_add(RTP_REORDER_HOLDBACK_MS)
            .saturating_sub(now_ms);
        if self.rtx_sent_count == 1
            && let Some(last_rtx) = self.rtx_last_ms
        {
            let retry_rem = last_rtx
                .saturating_add(RTP_RTX_RETRY_MS)
                .saturating_sub(now_ms);
            rem = rem.min(retry_rem);
        }
        rem.clamp(1, 20) as i32
    }

    pub(super) fn holdback_expired(&self, now_ms: u64) -> Option<bool> {
        let started = self.started_ms?;
        Some(now_ms.saturating_sub(started) >= RTP_REORDER_HOLDBACK_MS)
    }

    pub(super) fn maybe_emit_retry(
        &mut self,
        next: u16,
        missing: u16,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) {
        if self.rtx_sent_count == 1
            && self
                .rtx_last_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= RTP_RTX_RETRY_MS)
            && (1..=RTP_RTX_MAX_GAP).contains(&missing)
        {
            self.rtx_tx_count = self.rtx_tx_count.saturating_add(1);
            self.rtx_sent_count = 2;
            self.rtx_last_ms = Some(now_ms);
            self.last_rtx_req = Some((next, missing, now_ms));
            actions.push(ReorderAction::SendRtx {
                first_seq: next,
                count: missing,
            });
        }
    }

    pub(super) fn arm_new_gap(
        &mut self,
        head: Option<(u16, u16)>,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) {
        self.started_ms = Some(now_ms);
        self.rtx_sent_count = 0;
        self.rtx_last_ms = None;
        let Some((next, missing)) = head else {
            return;
        };
        if !(1..=RTP_RTX_MAX_GAP).contains(&missing) {
            return;
        }
        // Avoid firing an immediate duplicate 0xD5 when the remaining missing tail was already
        // requested as part of a multi-packet 0xD5 `< 30 ms` ago (e.g., when two back-to-back
        // 0xD6 responses are being drained from the socket).
        if let Some((r_first, r_count, r_ms)) = self.last_rtx_req {
            let off = next.wrapping_sub(r_first);
            if now_ms.saturating_sub(r_ms) < RTP_RTX_RETRY_MS
                && off < r_count
                && u32::from(off) + u32::from(missing) <= u32::from(r_count)
            {
                self.rtx_sent_count = 1;
                self.rtx_last_ms = Some(r_ms);
                return;
            }
        }
        self.rtx_tx_count = self.rtx_tx_count.saturating_add(1);
        self.rtx_sent_count = 1;
        self.rtx_last_ms = Some(now_ms);
        self.last_rtx_req = Some((next, missing, now_ms));
        actions.push(ReorderAction::SendRtx {
            first_seq: next,
            count: missing,
        });
    }
}
