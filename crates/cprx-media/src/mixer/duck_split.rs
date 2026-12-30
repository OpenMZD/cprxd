// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed media ducking ramp (`DuckActivity`, `DuckController`) and L/R navigation channel split
//! (`PreSplitPhase`, `NavSplitController`) state machines.

use super::{
    DUCK_WATCHDOG_MS, HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD, MIXER_RATE_HZ,
    NAV_PRE_SPLIT_ALPHA_THRESHOLD, NAV_PRE_SPLIT_TIMEOUT_MS, NAV_SPLIT_RAMP_FRAMES,
};

/// Typed AirPlay media-ducking activity state, coupling the active flag with its watchdog
/// start timestamp so an inactive duck can never retain a stale start time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DuckActivity {
    #[default]
    Inactive,
    Active {
        started_ms: u64,
    },
}

/// Smooth per-frame media ducking ramp controller with hardware-split polite-duck bypass.
pub(super) struct DuckController {
    activity: DuckActivity,
    gain: f32,
    /// Wire AirPlay target (`0.0..=1.0`).
    target: f32,
    /// Effective target currently programmed into `step_per_frame` (`None` forces recomputation
    /// on the next mixed period).
    applied_target: Option<f32>,
    ramp_frames: f32,
    step_per_frame: f32,
}

impl DuckController {
    pub(super) fn new() -> Self {
        Self {
            activity: DuckActivity::Inactive,
            gain: 1.0,
            target: 1.0,
            applied_target: Some(1.0),
            ramp_frames: NAV_SPLIT_RAMP_FRAMES,
            step_per_frame: 0.0,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn activity(&self) -> DuckActivity {
        self.activity
    }

    #[inline]
    pub(super) fn is_active(&self) -> bool {
        matches!(self.activity, DuckActivity::Active { .. })
    }

    #[inline]
    pub(super) fn is_polite_duck(&self) -> bool {
        self.is_active() && self.target > HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD
    }

    pub(super) fn apply_target(&mut self, target: f32, duration_ms: f64, now_ms: u64) {
        self.set_ramp(target, duration_ms);
        self.activity = if target < 0.99 {
            DuckActivity::Active { started_ms: now_ms }
        } else {
            DuckActivity::Inactive
        };
    }

    pub(super) fn clear_to_unity_ramp(&mut self) {
        self.activity = DuckActivity::Inactive;
        self.set_ramp(1.0, 200.0);
    }

    pub(super) fn set_ramp(&mut self, target: f32, duration_ms: f64) {
        let safe_dur = if duration_ms.is_finite() {
            duration_ms
        } else {
            200.0
        };
        let dur_ms = safe_dur.clamp(10.0, 2_000.0) as f32;
        let frames = ((MIXER_RATE_HZ as f32) * dur_ms / 1000.0).max(1.0);
        self.target = target;
        self.ramp_frames = frames;
        // Signal `prepare_period()` to recompute `step_per_frame` against the updated duration
        // and active hardware-split polite-duck bypass state.
        self.applied_target = None;
        self.step_per_frame = (target - self.gain) / frames;
    }

    pub(super) fn watchdog_expired(&self, now_ms: u64) -> bool {
        matches!(
            self.activity,
            DuckActivity::Active { started_ms }
                if now_ms.saturating_sub(started_ms) > DUCK_WATCHDOG_MS
        )
    }

    pub(super) fn watchdog_deadline_ms(&self) -> Option<u64> {
        match self.activity {
            DuckActivity::Active { started_ms } => Some(
                started_ms
                    .saturating_add(DUCK_WATCHDOG_MS)
                    .saturating_add(1),
            ),
            DuckActivity::Inactive => None,
        }
    }

    /// Computes the effective per-period duck target (unity `1.0` when external hardware L/R
    /// split handles polite Ch 1 ducking) and updates `step_per_frame` if the target changed.
    pub(super) fn prepare_period(&mut self, hw_split_bypass: bool) -> f32 {
        let effective_target = if hw_split_bypass { 1.0 } else { self.target };
        if self
            .applied_target
            .is_none_or(|prev| (effective_target - prev).abs() > 1e-6)
        {
            let ramp_frames = if (effective_target - self.target).abs() <= 1e-6 {
                self.ramp_frames.max(1.0)
            } else {
                NAV_SPLIT_RAMP_FRAMES
            };
            self.applied_target = Some(effective_target);
            self.step_per_frame = (effective_target - self.gain) / ramp_frames;
        }
        effective_target
    }

    #[inline]
    pub(super) fn advance_frame(&mut self, effective_target: f32) -> f32 {
        if self.step_per_frame != 0.0 {
            let next = self.gain + self.step_per_frame;
            if (self.step_per_frame > 0.0 && next >= effective_target)
                || (self.step_per_frame < 0.0 && next <= effective_target)
            {
                self.gain = effective_target;
                self.step_per_frame = 0.0;
            } else {
                self.gain = next;
            }
        }
        self.gain
    }

    pub(super) fn reset_session(&mut self) {
        self.activity = DuckActivity::Inactive;
        self.gain = 1.0;
        self.target = 1.0;
        self.applied_target = Some(1.0);
        self.ramp_frames = NAV_SPLIT_RAMP_FRAMES;
        self.step_per_frame = 0.0;
    }
}

/// Typed pre-split ramp coordination phase while clearing Ch 0 Left of draining Media audio
/// before emitting `AltAudioState(true)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PreSplitPhase {
    #[default]
    Idle,
    Ramping {
        started_ms: u64,
    },
}

/// External-amp L/R navigation channel split state machine (`WIRE_SPEC.md §11.3`).
pub(super) struct NavSplitController {
    enabled: bool,
    hold: bool,
    pre_split: PreSplitPhase,
    alpha: f32,
    active: bool,
}

impl NavSplitController {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            hold: false,
            pre_split: PreSplitPhase::Idle,
            alpha: 0.0,
            active: false,
        }
    }

    pub(super) fn set_config(&mut self, enabled: bool, hold: bool) {
        self.enabled = enabled;
        self.hold = enabled && hold;
        if !enabled {
            self.pre_split = PreSplitPhase::Idle;
        }
    }

    #[inline]
    pub(super) fn config(&self) -> (bool, bool) {
        (self.enabled, self.hold)
    }

    #[inline]
    pub(super) fn alpha(&self) -> f32 {
        self.alpha
    }

    #[inline]
    pub(super) fn active(&self) -> bool {
        self.active
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn pre_split_phase(&self) -> PreSplitPhase {
        self.pre_split
    }

    #[inline]
    pub(super) fn want_split(&self, siri_or_call: bool, effective_alt_raw: bool) -> bool {
        self.enabled && !siri_or_call && (effective_alt_raw || self.hold)
    }

    #[inline]
    pub(super) fn is_hw_split_bypass_active(
        &self,
        siri_or_call: bool,
        want_split: bool,
        duck: &DuckController,
    ) -> bool {
        self.enabled && !siri_or_call && (want_split || self.alpha > 0.0) && duck.is_polite_duck()
    }

    pub(super) fn pre_split_deadline_ms(&self) -> Option<u64> {
        match self.pre_split {
            PreSplitPhase::Ramping { started_ms } => {
                Some(started_ms.saturating_add(NAV_PRE_SPLIT_TIMEOUT_MS))
            }
            PreSplitPhase::Idle => None,
        }
    }

    /// Snaps `alpha` directly to `1.0` / `0.0` when no Media is currently draining (Ch 0 Left
    /// already carries 0.000 Media signal, avoiding an unnecessary 20 ms pre-split stall).
    pub(super) fn sync_idle_alpha(
        &mut self,
        want_split: bool,
        media_draining: bool,
        alt_empty: bool,
    ) {
        if want_split && !media_draining && self.alpha < 1.0 {
            self.alpha = 1.0;
        } else if !want_split && !media_draining && alt_empty && self.alpha > 0.0 {
            self.alpha = 0.0;
        }
    }

    /// Gates `AltAudioState(true)` until `split_alpha >= 0.99` (or the 30 ms safety ceiling) when
    /// Media is actively draining under hardware L/R split.
    pub(super) fn resolve_effective_alt(
        &mut self,
        effective_alt_raw: bool,
        current_effective_alt: bool,
        now_ms: u64,
    ) -> bool {
        if !effective_alt_raw {
            self.pre_split = PreSplitPhase::Idle;
            false
        } else if !self.enabled
            || current_effective_alt
            || self.alpha >= NAV_PRE_SPLIT_ALPHA_THRESHOLD
        {
            self.pre_split = PreSplitPhase::Idle;
            true
        } else {
            let started = match self.pre_split {
                PreSplitPhase::Ramping { started_ms } => started_ms,
                PreSplitPhase::Idle => {
                    self.pre_split = PreSplitPhase::Ramping { started_ms: now_ms };
                    now_ms
                }
            };
            if now_ms.saturating_sub(started) >= NAV_PRE_SPLIT_TIMEOUT_MS {
                self.alpha = 1.0;
                self.pre_split = PreSplitPhase::Idle;
                true
            } else {
                false
            }
        }
    }

    pub(super) fn update_active_edge(
        &mut self,
        want_split: bool,
        siri_or_call: bool,
    ) -> Option<bool> {
        let next_split = want_split && !siri_or_call;
        if next_split != self.active {
            self.active = next_split;
            Some(next_split)
        } else {
            None
        }
    }

    #[inline]
    pub(super) fn advance_frame(&mut self, want_split: bool) {
        let step = 1.0 / NAV_SPLIT_RAMP_FRAMES;
        if want_split {
            self.alpha = (self.alpha + step).min(1.0);
        } else {
            self.alpha = (self.alpha - step).max(0.0);
        }
    }

    #[inline]
    pub(super) fn split_media_sample(&self, sample: (i16, i16)) -> (i16, i16) {
        if self.alpha <= 0.0 {
            return sample;
        }
        let m_l = f32::from(sample.0);
        let m_r = f32::from(sample.1);
        let alpha = self.alpha;
        let out_l = (m_l * (1.0 - alpha)).round().clamp(-32768.0, 32767.0) as i16;
        let out_r = (0.5 * alpha * m_l + (1.0 - 0.5 * alpha) * m_r)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        (out_l, out_r)
    }

    #[inline]
    pub(super) fn mix_channels(
        &self,
        siri_or_call: bool,
        media: (f32, f32),
        nav: (f32, f32),
        voice: (f32, f32),
    ) -> (f32, f32) {
        let (m_l, m_r) = media;
        let (n_l, n_r) = nav;
        let (v_l, v_r) = voice;
        if (self.enabled || self.alpha > 0.0) && !siri_or_call {
            // L/R channel split: route spoken Nav strictly to Ch 0 LEFT with full unattenuated
            // attack (zero Ch 1 RIGHT bleed on frame 0!) and crossfade Media ONLY:
            // alpha=0 -> (m_l + nav_mono, m_r); alpha=1 -> (nav_mono, 0.5*(m_l + m_r)).
            let nav_mono = 0.5 * (n_l + n_r);
            let alpha = self.alpha;
            let l = m_l * (1.0 - alpha) + nav_mono + v_l;
            let r = (0.5 * alpha * m_l + (1.0 - 0.5 * alpha) * m_r) + v_r;
            (l, r)
        } else {
            // Pure stereo media + optional non-split alt + voice
            (m_l + n_l + v_l, m_r + n_r + v_r)
        }
    }

    pub(super) fn reset_session(&mut self) {
        self.hold = false;
        self.pre_split = PreSplitPhase::Idle;
        self.alpha = 0.0;
    }
}
