// SPDX-License-Identifier: GPL-3.0-or-later
//! 4-slot 50/100->60 Hz PWL-EMA multi-touch resampler engine and HID report encoder.

use super::slot::{FingerPhase, FingerSlot};
use super::{MAX_SLOTS, TouchContact, TouchFeedReports, TouchResamplerConfig};

/// 4-slot 50/100->60 Hz PWL-EMA touch resampler producing USB HID reports.
pub struct TouchResampler {
    cfg: TouchResamplerConfig,
    pub(super) slots: [FingerSlot; MAX_SLOTS],
}

impl TouchResampler {
    pub fn new(cfg: TouchResamplerConfig) -> Self {
        Self {
            cfg,
            slots: std::array::from_fn(|_| FingerSlot::default()),
        }
    }

    pub fn reset(&mut self) {
        self.slots = std::array::from_fn(|_| FingerSlot::default());
    }

    pub fn any_streaming(&self, now_us: u64) -> bool {
        self.cfg.enabled && self.slots.iter().any(|s| s.is_streaming(now_us))
    }

    fn feed_passthrough_contact(
        &mut self,
        idx: usize,
        down: bool,
        x: u16,
        y: u16,
        pending_lifts: &mut [Option<(u16, u16)>; MAX_SLOTS],
    ) -> (bool, bool) {
        let s = &mut self.slots[idx];
        if down {
            if !s.is_active() || x != s.emit_x || y != s.emit_y {
                s.phase = FingerPhase::Pressed;
                s.emit_x = x;
                s.emit_y = y;
                s.has_emitted = true;
                return (true, false);
            }
        } else if s.is_active() {
            let need_pre_up = (self.cfg.multitouch || idx == 0) && (x != s.emit_x || y != s.emit_y);
            pending_lifts[idx] = Some((x, y));
            return (false, need_pre_up);
        }
        (false, false)
    }

    /// Feeds one or more contacts from an incoming `T` or `MT` UDP datagram at `now_us`.
    /// Returns any immediate edge report(s) (`Down`, first move, optional pre-`Up` `Move` flush,
    /// and `Up`) that MUST be dispatched in order.
    pub fn feed(&mut self, contacts: &[TouchContact], now_us: u64) -> TouchFeedReports {
        let mut emit_now = false;
        let mut pending_lifts: [Option<(u16, u16)>; MAX_SLOTS] = [None; MAX_SLOTS];
        let mut need_pre_up_move = false;

        for c in contacts {
            let idx = usize::from(c.slot);
            if idx >= MAX_SLOTS {
                continue;
            }
            let x = c.x.min(self.cfg.display_width);
            let y = c.y.min(self.cfg.display_height);

            if !self.cfg.enabled {
                let (emit, pre_up) =
                    self.feed_passthrough_contact(idx, c.down, x, y, &mut pending_lifts);
                emit_now |= emit;
                need_pre_up_move |= pre_up;
                continue;
            }

            let s = &mut self.slots[idx];
            if c.down {
                emit_now |= s.feed_down(x, y, now_us);
            } else if s.is_active() {
                let (lift_x, lift_y) = s.compute_lift_xy(x, y, now_us, &self.cfg);
                if (self.cfg.multitouch || idx == 0) && (lift_x != s.emit_x || lift_y != s.emit_y) {
                    need_pre_up_move = true;
                }
                pending_lifts[idx] = Some((lift_x, lift_y));
            }
        }

        // Flush a final `touch=1` Move to the release coordinate BEFORE lifting any slot whose
        // release coordinate advanced past its last emitted coordinate.
        let pre_up_move = if need_pre_up_move {
            for (idx, lift) in pending_lifts.iter().enumerate() {
                if let Some((lift_x, lift_y)) = *lift {
                    let s = &mut self.slots[idx];
                    s.emit_x = lift_x;
                    s.emit_y = lift_y;
                    s.has_emitted = true;
                }
            }
            Some(self.encode_report())
        } else {
            None
        };

        for (idx, lift) in pending_lifts.iter().enumerate() {
            if let Some((lift_x, lift_y)) = *lift {
                self.slots[idx].complete_lift(lift_x, lift_y);
                emit_now = true;
            }
        }

        let report = emit_now.then(|| self.encode_report());
        TouchFeedReports {
            pre_up_move,
            report,
        }
    }

    /// Evaluates the 60 Hz resampler tick at `now_us` and emits a report if any active finger moved.
    pub fn tick(&mut self, now_us: u64) -> Option<Vec<u8>> {
        if !self.cfg.enabled {
            return None;
        }
        let t_eval = now_us.saturating_sub(self.cfg.latency_us);
        let mut changed = false;

        for s in &mut self.slots {
            if !s.is_streaming(now_us) {
                continue;
            }
            let (nx, ny) = s.eval_at(
                t_eval,
                self.cfg.max_pred_us,
                self.cfg.display_width,
                self.cfg.display_height,
            );
            if nx != s.emit_x || ny != s.emit_y {
                s.emit_x = nx;
                s.emit_y = ny;
                s.has_emitted = true;
                s.phase = FingerPhase::TickStreaming;
                changed = true;
            }
        }

        changed.then(|| self.encode_report())
    }

    /// Encodes the current slot states into either the 24-byte 4-finger Multi-Touch HID report
    /// or the 5-byte single-touch fallback report.
    pub fn encode_report(&self) -> Vec<u8> {
        if self.cfg.multitouch {
            let mut out = vec![0u8; 24];
            for (i, s) in self.slots.iter().enumerate() {
                let base = i * 6;
                out[base] = i as u8;
                out[base + 1] = u8::from(s.is_active());
                out[base + 2..base + 4].copy_from_slice(&s.emit_x.to_le_bytes());
                out[base + 4..base + 6].copy_from_slice(&s.emit_y.to_le_bytes());
            }
            out
        } else {
            let s = &self.slots[0];
            let mut out = vec![0u8; 5];
            out[0] = u8::from(s.is_active());
            out[1..3].copy_from_slice(&s.emit_x.to_le_bytes());
            out[3..5].copy_from_slice(&s.emit_y.to_le_bytes());
            out
        }
    }
}
