// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed media ducking ramp (`DuckActivity`, `DuckController`) and L/R navigation channel split
//! (`PreSplitPhase`, `NavSplitController`) state machines.

use super::{
    DUCK_WATCHDOG_MS, HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD, MAX_PRE_SPLIT_DMA_DRAIN_FRAMES,
    MIXER_RATE_HZ, NAV_PRE_SPLIT_ALPHA_THRESHOLD, NAV_PRE_SPLIT_DMA_TIMEOUT_MS,
    NAV_PRE_SPLIT_TIMEOUT_MS, NAV_SPLIT_RAMP_FRAMES,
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

const MEDIA_MUTE_RAMP_FRAMES: u16 = NAV_SPLIT_RAMP_FRAMES as u16;

/// Typed smooth 20 ms (`NAV_SPLIT_RAMP_FRAMES`) host-driven `Media` lane mute state machine.
/// Scales only the `Media` lane (`1.0 -> 0.0` on mute, `0.0 -> 1.0` on unmute) using an exact
/// integer frame counter (`0..=960`) with zero floating-point drift, leaving `AltPrompt` and
/// `Voice` untouched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediaMutePhase {
    #[default]
    Unmuted,
    Muting {
        step: u16,
    },
    Muted,
    Unmuting {
        step: u16,
    },
}

impl MediaMutePhase {
    #[inline]
    pub fn is_muted(&self) -> bool {
        matches!(self, Self::Muting { .. } | Self::Muted)
    }

    #[inline]
    pub fn is_settled_silent(&self) -> bool {
        matches!(self, Self::Muted)
    }

    #[cfg(test)]
    #[inline]
    pub fn gain(&self) -> f32 {
        match *self {
            Self::Unmuted => 1.0,
            Self::Muted => 0.0,
            Self::Muting { step } | Self::Unmuting { step } => {
                f32::from(step) / f32::from(MEDIA_MUTE_RAMP_FRAMES)
            }
        }
    }

    pub(super) fn set_muted(&mut self, muted: bool, media_draining: bool) {
        if muted {
            match *self {
                Self::Muting { .. } | Self::Muted => {}
                Self::Unmuted => {
                    *self = if media_draining {
                        Self::Muting {
                            step: MEDIA_MUTE_RAMP_FRAMES,
                        }
                    } else {
                        Self::Muted
                    };
                }
                Self::Unmuting { step } => {
                    *self = if media_draining {
                        Self::Muting { step }
                    } else {
                        Self::Muted
                    };
                }
            }
        } else {
            match *self {
                Self::Unmuting { .. } | Self::Unmuted => {}
                Self::Muted => {
                    *self = if media_draining {
                        Self::Unmuting { step: 0 }
                    } else {
                        Self::Unmuted
                    };
                }
                Self::Muting { step } => {
                    *self = if media_draining {
                        Self::Unmuting { step }
                    } else {
                        Self::Unmuted
                    };
                }
            }
        }
    }

    /// Settles an in-progress mute/unmute ramp immediately when `Media` is no longer draining so
    /// resuming playback later never plays a stale 20 ms pre-mute burst.
    pub(super) fn sync_idle(&mut self, media_draining: bool) {
        if !media_draining {
            match *self {
                Self::Muting { .. } => *self = Self::Muted,
                Self::Unmuting { .. } => *self = Self::Unmuted,
                Self::Unmuted | Self::Muted => {}
            }
        }
    }

    #[inline]
    pub(super) fn advance_frame(&mut self) -> f32 {
        match *self {
            Self::Unmuted => 1.0,
            Self::Muted => 0.0,
            Self::Muting { step } => {
                let next = step.saturating_sub(1);
                if next == 0 {
                    *self = Self::Muted;
                    0.0
                } else {
                    *self = Self::Muting { step: next };
                    f32::from(next) / f32::from(MEDIA_MUTE_RAMP_FRAMES)
                }
            }
            Self::Unmuting { step } => {
                let next = step.saturating_add(1);
                if next >= MEDIA_MUTE_RAMP_FRAMES {
                    *self = Self::Unmuted;
                    1.0
                } else {
                    *self = Self::Unmuting { step: next };
                    f32::from(next) / f32::from(MEDIA_MUTE_RAMP_FRAMES)
                }
            }
        }
    }
}

/// Typed pre-split ramp and ALSA DMA drain coordination phase while clearing Ch 0 Left of
/// unsplit audible `Media` audio before emitting `AltAudioState(true)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PreSplitPhase {
    #[default]
    Idle,
    Ramping {
        started_ms: u64,
    },
    DrainingDma {
        started_ms: u64,
        remaining_frames: usize,
    },
}

/// External-amp L/R navigation channel split state machine (`WIRE_SPEC.md §11.3`).
pub(super) struct NavSplitController {
    enabled: bool,
    hold: bool,
    pre_split: PreSplitPhase,
    alpha: f32,
    active: bool,
    alsa_dma_buffer_frames: usize,
    dirty_ch0_frames: usize,
}

impl NavSplitController {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            hold: false,
            pre_split: PreSplitPhase::Idle,
            alpha: 0.0,
            active: false,
            alsa_dma_buffer_frames: 0,
            dirty_ch0_frames: 0,
        }
    }

    pub(super) fn set_alsa_dma_buffer_frames(&mut self, buffer_frames: usize) {
        self.alsa_dma_buffer_frames = buffer_frames;
        let cap = buffer_frames.min(MAX_PRE_SPLIT_DMA_DRAIN_FRAMES);
        self.dirty_ch0_frames = self.dirty_ch0_frames.min(cap);
    }

    pub(super) fn clear_alsa_dma_dirty(&mut self, closed: bool) {
        self.dirty_ch0_frames = 0;
        if closed {
            self.alsa_dma_buffer_frames = 0;
        }
    }

    pub(super) fn note_period_ch0_media(&mut self, wrote_media_on_ch0: bool, frames: usize) {
        let dma_cap = self
            .alsa_dma_buffer_frames
            .min(MAX_PRE_SPLIT_DMA_DRAIN_FRAMES);
        if wrote_media_on_ch0 {
            self.dirty_ch0_frames = dma_cap;
        } else {
            self.dirty_ch0_frames = self.dirty_ch0_frames.saturating_sub(frames);
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn dirty_ch0_frames(&self) -> usize {
        self.dirty_ch0_frames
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

    #[inline]
    pub(super) fn is_ramping(&self) -> bool {
        matches!(self.pre_split, PreSplitPhase::Ramping { .. })
    }

    #[inline]
    pub(super) fn ch0_media_amplitude(&self, siri_or_call: bool, media_l: f32) -> f32 {
        if (self.enabled || self.alpha > 0.0) && !siri_or_call {
            (media_l * (1.0 - self.alpha)).abs()
        } else {
            media_l.abs()
        }
    }

    pub(super) fn pre_split_deadline_ms(&self) -> Option<u64> {
        match self.pre_split {
            PreSplitPhase::Idle => None,
            PreSplitPhase::Ramping { started_ms } => {
                Some(started_ms.saturating_add(NAV_PRE_SPLIT_TIMEOUT_MS))
            }
            PreSplitPhase::DrainingDma { started_ms, .. } => {
                Some(started_ms.saturating_add(NAV_PRE_SPLIT_DMA_TIMEOUT_MS))
            }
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

    /// Gates `AltAudioState(true)` until `split_alpha >= 0.99` (or the 30 ms ramp ceiling) AND
    /// any previously written unsplit audible `Media` on Ch 0 Left has drained past the ALSA DMA
    /// FIFO (`dirty_ch0_frames == 0`, bounded by the 100 ms total safety ceiling).
    pub(super) fn resolve_effective_alt(
        &mut self,
        effective_alt_raw: bool,
        current_effective_alt: bool,
        now_ms: u64,
    ) -> bool {
        if !effective_alt_raw {
            self.pre_split = PreSplitPhase::Idle;
            return false;
        }
        if !self.enabled || current_effective_alt {
            self.pre_split = PreSplitPhase::Idle;
            return true;
        }

        let started_ms = match self.pre_split {
            PreSplitPhase::Ramping { started_ms }
            | PreSplitPhase::DrainingDma { started_ms, .. } => started_ms,
            PreSplitPhase::Idle => now_ms,
        };

        if self.alpha < NAV_PRE_SPLIT_ALPHA_THRESHOLD {
            if now_ms.saturating_sub(started_ms) >= NAV_PRE_SPLIT_TIMEOUT_MS {
                self.alpha = 1.0;
            } else {
                self.pre_split = PreSplitPhase::Ramping { started_ms };
                return false;
            }
        }

        if self.dirty_ch0_frames == 0
            || now_ms.saturating_sub(started_ms) >= NAV_PRE_SPLIT_DMA_TIMEOUT_MS
        {
            self.pre_split = PreSplitPhase::Idle;
            true
        } else {
            self.pre_split = PreSplitPhase::DrainingDma {
                started_ms,
                remaining_frames: self.dirty_ch0_frames,
            };
            false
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
