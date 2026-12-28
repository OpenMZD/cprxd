// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-finger history buffer, typed lifecycle phase, Q12 velocity EMA, and PWL interpolation.

use super::TouchResamplerConfig;

const HIST_CAP: usize = 4;
/// Minimum continuous stationary duration before mid-drag velocity is zeroed.
/// Preserves release velocity across a single ~10 ms lift-debounce coordinate repeat while still
/// stopping accidental flings when the user genuinely holds still (>= 25 ms) before lifting.
const STATIONARY_ZERO_VELOCITY_US: u64 = 25_000;
/// Maximum age of the last real movement sample for velocity-consistent lift evaluation.
/// Covers 50–100 Hz panels plus single-frame UART/VSync jitter without causing accidental flings
/// after a long hold.
const LIFT_EXTRAP_WINDOW_US: u64 = 50_000;
/// Maximum idle window after the last real movement sample during which 60 Hz ticks stay active.
const STREAMING_IDLE_US: u64 = 35_000;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Sample {
    pub t_us: u64,
    pub x: u16,
    pub y: u16,
}

/// Typed per-finger lifecycle phase replacing scattered `(active, moved, has_ticked)` booleans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum FingerPhase {
    #[default]
    Inactive,
    /// Finger down, no movement sample received yet (`active=true, moved=false, has_ticked=false`).
    Pressed,
    /// Finger moving on immediate `feed()` timeline (`active=true, moved=true, has_ticked=false`).
    Moving,
    /// Finger moving on `now_us - latency_us` tick timeline (`active=true, moved=true, has_ticked=true`).
    TickStreaming,
}

impl FingerPhase {
    #[inline]
    pub(super) const fn is_active(self) -> bool {
        !matches!(self, Self::Inactive)
    }

    #[inline]
    pub(super) const fn has_moved(self) -> bool {
        matches!(self, Self::Moving | Self::TickStreaming)
    }

    #[inline]
    pub(super) const fn has_ticked(self) -> bool {
        matches!(self, Self::TickStreaming)
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct FingerSlot {
    hist: [Sample; HIST_CAP],
    count: usize,
    pub(super) vx_q12: i32,
    vy_q12: i32,
    /// Velocity immediately prior to `hist[count - 1]`, saved so `< 2 ms` burst overwrites
    /// recompute the EMA against `prev()` without losing displacement or double-blending.
    prev_vx_q12: i32,
    prev_vy_q12: i32,
    /// Set once identical `(x, y)` mid-drag repeats persist >= `STATIONARY_ZERO_VELOCITY_US`.
    /// Keeps `hist` intact for monotonicity while suppressing spurious ticks and flings.
    stationary_at_us: Option<u64>,
    pub(super) emit_x: u16,
    pub(super) emit_y: u16,
    pub(super) phase: FingerPhase,
    pub(super) has_emitted: bool,
}

impl FingerSlot {
    fn last(&self) -> Sample {
        self.hist[self.count - 1]
    }

    fn prev(&self) -> Option<Sample> {
        if self.count >= 2 {
            Some(self.hist[self.count - 2])
        } else {
            None
        }
    }

    fn push_sample(&mut self, s: Sample) {
        if self.count < HIST_CAP {
            self.hist[self.count] = s;
            self.count += 1;
        } else {
            self.hist.copy_within(1..HIST_CAP, 0);
            self.hist[HIST_CAP - 1] = s;
        }
    }

    fn reset_single(&mut self, s: Sample) {
        self.hist[0] = s;
        self.count = 1;
        self.vx_q12 = 0;
        self.vy_q12 = 0;
        self.prev_vx_q12 = 0;
        self.prev_vy_q12 = 0;
        self.stationary_at_us = None;
    }

    pub(super) fn is_active(&self) -> bool {
        self.phase.is_active()
    }

    pub(super) fn is_streaming(&self, now_us: u64) -> bool {
        self.phase.has_moved()
            && self.stationary_at_us.is_none()
            && self.count >= 2
            && now_us.saturating_sub(self.last().t_us) <= STREAMING_IDLE_US
    }

    fn monotonic_clamp(&self, x: u16, y: u16) -> (u16, u16) {
        if self.has_emitted
            && self.count > 0
            && let Some(prev) = self.prev()
        {
            let last = self.last();
            let rdx = i64::from(last.x) - i64::from(prev.x);
            let rdy = i64::from(last.y) - i64::from(prev.y);
            let cdx = i64::from(x) - i64::from(self.emit_x);
            let cdy = i64::from(y) - i64::from(self.emit_y);
            if cdx * rdx + cdy * rdy < 0 {
                return (self.emit_x, self.emit_y);
            }
        }
        (x, y)
    }

    pub(super) fn eval_at(
        &self,
        t_eval: u64,
        max_pred_us: u64,
        max_x: u16,
        max_y: u16,
    ) -> (u16, u16) {
        if self.count == 0 {
            return (self.emit_x, self.emit_y);
        }
        let last = self.last();
        let (xq12, yq12): (i64, i64) = if t_eval <= last.t_us {
            self.interpolate_pwl(t_eval, last)
        } else {
            // Bounded extrapolation: never exceed min(max_pred_us, 0.6 * dt_last).
            let dt_last = self
                .prev()
                .map_or(20_000, |p| last.t_us.saturating_sub(p.t_us));
            let cap = max_pred_us.min(dt_last.saturating_mul(3) / 5);
            let pred_us = t_eval.saturating_sub(last.t_us).min(cap) as i64;
            let x = i64::from(last.x) * 4096 + (i64::from(self.vx_q12) * pred_us) / 1000;
            let y = i64::from(last.y) * 4096 + (i64::from(self.vy_q12) * pred_us) / 1000;
            (x, y)
        };

        // Single General Monotonicity Invariant (Chromium rule).
        if self.has_emitted
            && let Some(prev) = self.prev()
        {
            let rdx = i64::from(last.x) - i64::from(prev.x);
            let rdy = i64::from(last.y) - i64::from(prev.y);
            let cdx = xq12 - i64::from(self.emit_x) * 4096;
            let cdy = yq12 - i64::from(self.emit_y) * 4096;
            if cdx * rdx + cdy * rdy < 0 {
                return (self.emit_x, self.emit_y);
            }
        }

        let ox = ((xq12 + 2048) >> 12).clamp(0, i64::from(max_x)) as u16;
        let oy = ((yq12 + 2048) >> 12).clamp(0, i64::from(max_y)) as u16;
        (ox, oy)
    }

    fn interpolate_pwl(&self, t_eval: u64, last: Sample) -> (i64, i64) {
        for i in 0..self.count.saturating_sub(1) {
            let s0 = self.hist[i];
            let s1 = self.hist[i + 1];
            let dt = s1.t_us.saturating_sub(s0.t_us);
            if s0.t_us <= t_eval && t_eval <= s1.t_us && dt > 0 && dt <= 1_000_000 {
                let frac_num = (t_eval - s0.t_us) as i64;
                let dt_i = dt as i64;
                let x = i64::from(s0.x) * 4096
                    + ((i64::from(s1.x) - i64::from(s0.x)) * 4096 * frac_num) / dt_i;
                let y = i64::from(s0.y) * 4096
                    + ((i64::from(s1.y) - i64::from(s0.y)) * 4096 * frac_num) / dt_i;
                return (x, y);
            }
        }
        let first = self.hist[0];
        if t_eval < first.t_us {
            (i64::from(first.x) * 4096, i64::from(first.y) * 4096)
        } else {
            (i64::from(last.x) * 4096, i64::from(last.y) * 4096)
        }
    }

    /// Processes an active touch-down / move sample; returns `true` if an immediate HID report is due.
    pub(super) fn feed_down(&mut self, x: u16, y: u16, now_us: u64) -> bool {
        if !self.phase.is_active() {
            // 1. Finger Down: 0 ms press latency.
            self.phase = FingerPhase::Pressed;
            self.reset_single(Sample { t_us: now_us, x, y });
            self.emit_x = x;
            self.emit_y = y;
            self.has_emitted = true;
            return true;
        }
        let last = self.last();
        if x == last.x && y == last.y {
            self.on_stationary_sample(now_us, last.t_us);
            return false;
        }
        if !self.phase.has_moved() {
            self.on_first_move(x, y, now_us, last);
            return true;
        }
        if let Some(stat_t) = self.stationary_at_us.take() {
            return self.on_resume_after_stationary(x, y, now_us, stat_t, last);
        }
        self.on_mid_drag_move(x, y, now_us, last)
    }

    fn on_stationary_sample(&mut self, now_us: u64, last_t_us: u64) {
        if !self.phase.has_moved() {
            // 2. Stationary pre-move repeat.
            self.hist[self.count - 1].t_us = now_us;
        } else if self.stationary_at_us.is_some()
            || now_us.saturating_sub(last_t_us) >= STATIONARY_ZERO_VELOCITY_US
        {
            // 3. Genuine stationary hold (>= 25 ms): zero velocity and pause
            // streaming ticks without wiping `hist` (preserves monotonicity on Up).
            self.vx_q12 = 0;
            self.vy_q12 = 0;
            self.prev_vx_q12 = 0;
            self.prev_vy_q12 = 0;
            self.stationary_at_us = Some(now_us);
        }
        // Else (< 25 ms single lift-debounce repeat): keep velocity intact!
    }

    fn on_first_move(&mut self, x: u16, y: u16, now_us: u64, last: Sample) {
        // 4. First movement: 0 ms drag-start latency.
        self.phase = FingerPhase::Moving;
        self.stationary_at_us = None;
        let dt_us = now_us.saturating_sub(last.t_us);
        if (2_000..=35_000).contains(&dt_us) {
            self.prev_vx_q12 = 0;
            self.prev_vy_q12 = 0;
            self.vx_q12 = velocity_q12(last.x, x, dt_us);
            self.vy_q12 = velocity_q12(last.y, y, dt_us);
            self.push_sample(Sample { t_us: now_us, x, y });
        } else {
            self.reset_single(Sample { t_us: now_us, x, y });
        }
        self.emit_x = x;
        self.emit_y = y;
        self.has_emitted = true;
    }

    fn on_resume_after_stationary(
        &mut self,
        x: u16,
        y: u16,
        now_us: u64,
        stat_t: u64,
        last: Sample,
    ) -> bool {
        // 5a. Resuming movement after a genuine >= 25 ms stationary hold.
        let dt_us = now_us.saturating_sub(stat_t);
        if (2_000..=60_000).contains(&dt_us) {
            self.hist[0] = Sample {
                t_us: stat_t,
                x: last.x,
                y: last.y,
            };
            self.hist[1] = Sample { t_us: now_us, x, y };
            self.count = 2;
            self.prev_vx_q12 = 0;
            self.prev_vy_q12 = 0;
            self.vx_q12 = velocity_q12(last.x, x, dt_us);
            self.vy_q12 = velocity_q12(last.y, y, dt_us);
            false
        } else {
            self.reset_single(Sample { t_us: now_us, x, y });
            self.emit_x = x;
            self.emit_y = y;
            self.has_emitted = true;
            self.phase = FingerPhase::Moving;
            true
        }
    }

    fn on_mid_drag_move(&mut self, x: u16, y: u16, now_us: u64, last: Sample) -> bool {
        // 5b. Subsequent mid-drag moves.
        let dt_us = now_us.saturating_sub(last.t_us);
        if dt_us < 2_000 {
            // Burst arrival (< 2 ms apart, e.g. VSync-batched samples): overwrite
            // the latest sample and recompute velocity against `prev()` blended
            // with the saved pre-burst velocity so speed is never halved or lost.
            self.hist[self.count - 1] = Sample { t_us: now_us, x, y };
            if let Some(prev) = self.prev() {
                let prev_dt = now_us.saturating_sub(prev.t_us);
                if (2_000..=60_000).contains(&prev_dt) {
                    let vx_inst = velocity_q12(prev.x, x, prev_dt);
                    let vy_inst = velocity_q12(prev.y, y, prev_dt);
                    if self.count <= 2 || prev_dt > 50_000 {
                        self.vx_q12 = vx_inst;
                        self.vy_q12 = vy_inst;
                    } else {
                        self.vx_q12 = blend_ema_q12(vx_inst, self.prev_vx_q12);
                        self.vy_q12 = blend_ema_q12(vy_inst, self.prev_vy_q12);
                    }
                }
            }
            false
        } else if dt_us > 60_000 {
            self.reset_single(Sample { t_us: now_us, x, y });
            self.emit_x = x;
            self.emit_y = y;
            self.has_emitted = true;
            self.phase = FingerPhase::Moving;
            true
        } else {
            let vx_inst = velocity_q12(last.x, x, dt_us);
            let vy_inst = velocity_q12(last.y, y, dt_us);
            self.prev_vx_q12 = self.vx_q12;
            self.prev_vy_q12 = self.vy_q12;
            if self.count < 2 || dt_us > 50_000 {
                self.vx_q12 = vx_inst;
                self.vy_q12 = vy_inst;
            } else {
                // Exact 0.65 * v_new + 0.35 * v_prev EMA truncating toward zero.
                self.vx_q12 = blend_ema_q12(vx_inst, self.vx_q12);
                self.vy_q12 = blend_ema_q12(vy_inst, self.vy_q12);
            }
            self.push_sample(Sample { t_us: now_us, x, y });
            false
        }
    }

    pub(super) fn compute_lift_xy(
        &self,
        x: u16,
        y: u16,
        now_us: u64,
        cfg: &TouchResamplerConfig,
    ) -> (u16, u16) {
        if self.count == 0 {
            return (x, y);
        }
        let last = self.last();
        if x != last.x || y != last.y {
            return self.monotonic_clamp(x, y);
        }
        let since_last_us = now_us.saturating_sub(last.t_us);
        if self.phase.has_moved()
            && self.stationary_at_us.is_none()
            && (self.vx_q12 != 0 || self.vy_q12 != 0)
            && since_last_us <= LIFT_EXTRAP_WINDOW_US
        {
            // Match the active emission timeline: once `tick()` has shifted emissions to
            // `now_us - latency_us`, evaluate there so the pre-Up Move preserves exact finger
            // velocity regardless of tick phase. For ultra-short flicks that lift before any
            // tick, evaluate at `now_us` (matching FirstMove's 0 ms latency).
            let t_lift = if self.phase.has_ticked() {
                now_us.saturating_sub(cfg.latency_us)
            } else {
                now_us
            };
            self.eval_at(
                t_lift,
                cfg.max_pred_us,
                cfg.display_width,
                cfg.display_height,
            )
        } else {
            // Genuine hold-still, stationary tap, or >50 ms idle gap: lift at the
            // last emitted coordinate with zero sudden jump (no accidental fling).
            (self.emit_x, self.emit_y)
        }
    }

    pub(super) fn complete_lift(&mut self, lift_x: u16, lift_y: u16) {
        self.phase = FingerPhase::Inactive;
        self.vx_q12 = 0;
        self.vy_q12 = 0;
        self.prev_vx_q12 = 0;
        self.prev_vy_q12 = 0;
        self.stationary_at_us = None;
        self.count = 0;
        self.emit_x = lift_x;
        self.emit_y = lift_y;
    }
}

#[inline]
fn velocity_q12(from: u16, to: u16, dt_us: u64) -> i32 {
    (((i64::from(to) - i64::from(from)) * 4_096_000) / (dt_us as i64)) as i32
}

#[inline]
fn blend_ema_q12(v_new: i32, v_prev: i32) -> i32 {
    ((166i64 * i64::from(v_new) + 90i64 * i64::from(v_prev)) / 256) as i32
}
