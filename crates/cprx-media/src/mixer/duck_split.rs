// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed media ducking ramp (`DuckActivity`, `DuckController`), head-unit `Media` mute ramp
//! (`MediaMuteController`), and L/R navigation channel split + ALSA DMA drain coordination
//! (`PreSplitPhase`, `NavSplitController`) state machines.

use super::{
    DUCK_WATCHDOG_MS, HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS,
    MEDIA_MUTE_RAMP_FRAMES, MIXER_RATE_HZ, NAV_PRE_SPLIT_ALPHA_THRESHOLD,
    NAV_PRE_SPLIT_DMA_DRAIN_MS, NAV_PRE_SPLIT_TIMEOUT_MS, NAV_SPLIT_RAMP_FRAMES,
};

const NAV_SPLIT_RAMP_STEPS: u16 = 960; // 20 ms @ 48 kHz
const PERIOD_MS: u64 = 10; // PERIOD_FRAMES (480) @ 48 kHz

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

/// Cause of an automatic (non-wire) unduck recovery inside `MixerCore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoUnduckReason {
    /// `AltPrompt` closed and drained cleanly for `ALT_AUTO_UNDUCK_GRACE_MS` (500 ms) without an
    /// explicit AirPlay `unduckAudio` command.
    AltGrace,
    /// AirPlay `duckAudio` exceeded `DUCK_WATCHDOG_MS` (25 s) without `unduckAudio`.
    Watchdog,
}

/// Atomic telemetry snapshot returned by `AudioMixerHandle::on_duck_audio` for `CARPLAY_AUDIO_DUCK`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DuckTelemetry {
    pub hw_split_bypass: bool,
    pub media_muted: bool,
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

/// Smooth 20 ms (`MEDIA_MUTE_RAMP_FRAMES` = `960` frames @ 48 kHz) software mute ramp on the
/// `Media` lane synchronized from head-unit entertainment mute (`ContinuityCommand::SetMediaMuted`).
/// Leaves `AltPrompt` and `Voice` completely untouched.
pub(super) struct MediaMuteController {
    muted: bool,
    /// Exact integer linear gain step in `0..=MEDIA_MUTE_RAMP_FRAMES` (`0` = exact silence,
    /// `960` = exact unity `1.0`).
    gain_step: u16,
}

impl MediaMuteController {
    pub(super) fn new() -> Self {
        Self {
            muted: false,
            gain_step: MEDIA_MUTE_RAMP_FRAMES,
        }
    }

    #[inline]
    pub(super) fn is_muted(&self) -> bool {
        self.muted
    }

    #[inline]
    pub(super) fn is_silenced(&self) -> bool {
        self.gain_step == 0
    }

    #[inline]
    pub(super) fn gain(&self) -> f32 {
        f32::from(self.gain_step) / f32::from(MEDIA_MUTE_RAMP_FRAMES)
    }

    /// Updates target head-unit mute state. Snaps immediately when `media_draining == false` so
    /// idle mute never leaks a 20 ms burst when playback begins and idle unmute never clips a
    /// fresh track's first transient.
    pub(super) fn set_muted(&mut self, muted: bool, media_draining: bool) {
        self.muted = muted;
        if !media_draining {
            self.force_settle();
        }
    }

    pub(super) fn sync_idle(&mut self, media_draining: bool) {
        if !media_draining {
            self.force_settle();
        }
    }

    pub(super) fn force_settle(&mut self) {
        self.gain_step = if self.muted {
            0
        } else {
            MEDIA_MUTE_RAMP_FRAMES
        };
    }

    #[inline]
    pub(super) fn advance_frame(&mut self) -> f32 {
        if self.muted {
            self.gain_step = self.gain_step.saturating_sub(1);
        } else if self.gain_step < MEDIA_MUTE_RAMP_FRAMES {
            self.gain_step += 1;
        }
        self.gain()
    }

    /// Preserves head-unit entertainment `muted` state across CarPlay session disconnects while
    /// settling the ramp cleanly to `0.0` (muted) or `1.0` (unmuted).
    pub(super) fn reset_session(&mut self) {
        self.force_settle();
    }
}

/// Typed pre-split and ALSA DMA drain coordination phase while clearing the Nav-unmuted DAC path
/// of draining `Media` audio before emitting `AltAudioState(true)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PreSplitPhase {
    #[default]
    Idle,
    /// Ramping `Media` out of the Nav-unmuted DAC path (`split_alpha: 0 -> 1` or
    /// `SetMediaMuted` `1 -> 0` over 20 ms, bounded by `NAV_PRE_SPLIT_TIMEOUT_MS`).
    Ramping { started_ms: u64 },
    /// Newly mixed periods now put `0.000` `Media` onto the Nav-unmuted DAC path; waiting for
    /// previously written unsplit/unmuted `Media` periods already inside ALSA's kernel DMA ring
    /// to finish draining out the analog DAC pin.
    DrainingDma { ready_at_ms: u64 },
}

/// Flags identifying which lanes placed audio into a mixed period entering ALSA's DMA ring.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct DmaPeriodFlags {
    pub(super) nav_path_media: bool,
    pub(super) alt_prompt: bool,
}

/// Ground-truth commit feedback reported by `MixerWorker` right after `write_frames` succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DmaCommit {
    pub(super) at_ms: u64,
    pub(super) dma_ms: u64,
    pub(super) flags: DmaPeriodFlags,
    pub(super) cleared_prior: bool,
}

/// Unified monotonic expiration tracker for audio frames currently draining through ALSA's
/// kernel DMA FIFO (`Media` on the Nav-unmuted DAC path and `AltPrompt` voice/chime tails).
#[derive(Debug, Clone, Copy)]
struct DmaTailTracker {
    dma_drain_ms: u64,
    nav_path_media_clear_at_ms: Option<u64>,
    alt_prompt_clear_at_ms: Option<u64>,
}

impl DmaTailTracker {
    fn new() -> Self {
        Self {
            dma_drain_ms: NAV_PRE_SPLIT_DMA_DRAIN_MS,
            nav_path_media_clear_at_ms: None,
            alt_prompt_clear_at_ms: None,
        }
    }

    fn set_dma_drain_ms(&mut self, dma_ms: u64) {
        self.dma_drain_ms = dma_ms.clamp(1, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS);
    }

    fn note_mixed(&mut self, now_ms: u64, flags: DmaPeriodFlags) {
        let clear_at = now_ms.saturating_add(self.dma_drain_ms);
        if flags.nav_path_media {
            self.nav_path_media_clear_at_ms = Some(
                self.nav_path_media_clear_at_ms
                    .map_or(clear_at, |prev| prev.max(clear_at)),
            );
        }
        if flags.alt_prompt {
            let alt_clear = if !flags.nav_path_media {
                self.nav_path_media_clear_at_ms
                    .map_or(clear_at, |m| clear_at.max(m.saturating_add(PERIOD_MS)))
            } else {
                clear_at
            };
            self.alt_prompt_clear_at_ms = Some(
                self.alt_prompt_clear_at_ms
                    .map_or(alt_clear, |prev| prev.max(alt_clear)),
            );
        }
    }

    fn note_committed(&mut self, commit: DmaCommit) {
        if commit.cleared_prior {
            self.clear();
        }
        let clamped = commit.dma_ms.clamp(1, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS);
        let clear_at = commit.at_ms.saturating_add(clamped);
        if commit.flags.nav_path_media {
            self.nav_path_media_clear_at_ms = Some(clear_at);
        }
        if commit.flags.alt_prompt {
            let alt_clear = if !commit.flags.nav_path_media {
                self.nav_path_media_clear_at_ms
                    .map_or(clear_at, |m| clear_at.max(m.saturating_add(PERIOD_MS)))
            } else {
                clear_at
            };
            self.alt_prompt_clear_at_ms = Some(alt_clear);
        }
    }

    fn clear(&mut self) {
        self.nav_path_media_clear_at_ms = None;
        self.alt_prompt_clear_at_ms = None;
    }

    fn clear_alt_prompt(&mut self) {
        self.alt_prompt_clear_at_ms = None;
    }

    fn prune_expired(&mut self, now_ms: u64) {
        if self.nav_path_media_clear_at_ms.is_some_and(|t| now_ms >= t) {
            self.nav_path_media_clear_at_ms = None;
        }
        if self.alt_prompt_clear_at_ms.is_some_and(|t| now_ms >= t) {
            self.alt_prompt_clear_at_ms = None;
        }
    }

    #[inline]
    fn has_alt_prompt(&self, now_ms: u64) -> bool {
        self.alt_prompt_clear_at_ms.is_some_and(|t| now_ms < t)
    }

    #[inline]
    fn alt_prompt_deadline_ms(&self) -> Option<u64> {
        self.alt_prompt_clear_at_ms
    }

    #[inline]
    fn nav_path_media_clear_at_ms(&self) -> Option<u64> {
        self.nav_path_media_clear_at_ms
    }
}

/// External-amp L/R navigation channel split and ALSA DMA drain state machine (`WIRE_SPEC.md §11.3`).
pub(super) struct NavSplitController {
    enabled: bool,
    hold: bool,
    pre_split: PreSplitPhase,
    gate_started_ms: Option<u64>,
    alpha_step: u16,
    active: bool,
    dma: DmaTailTracker,
}

impl NavSplitController {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            hold: false,
            pre_split: PreSplitPhase::Idle,
            gate_started_ms: None,
            alpha_step: 0,
            active: false,
            dma: DmaTailTracker::new(),
        }
    }

    pub(super) fn set_config(&mut self, enabled: bool, hold: bool) {
        self.enabled = enabled;
        self.hold = enabled && hold;
    }

    #[inline]
    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub(super) fn config(&self) -> (bool, bool) {
        (self.enabled, self.hold)
    }

    #[inline]
    pub(super) fn alpha(&self) -> f32 {
        f32::from(self.alpha_step) / f32::from(NAV_SPLIT_RAMP_STEPS)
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

    pub(super) fn set_dma_drain_ms(&mut self, dma_ms: u64) {
        self.dma.set_dma_drain_ms(dma_ms);
    }

    /// Records which lanes placed audio into the mixed period entering ALSA's DMA ring.
    pub(super) fn note_dma_mixed(&mut self, now_ms: u64, flags: DmaPeriodFlags) {
        self.dma.note_mixed(now_ms, flags);
    }

    /// Refines DMA drain deadlines right after `MixerWorker` commits a period into ALSA's
    /// kernel DMA ring with ground-truth `dma_ms` delay.
    pub(super) fn note_dma_committed(&mut self, commit: DmaCommit) {
        self.dma.note_committed(commit);
        if let PreSplitPhase::DrainingDma { ready_at_ms } = &mut self.pre_split {
            match self.dma.nav_path_media_clear_at_ms() {
                Some(t) => *ready_at_ms = t,
                None => self.pre_split = PreSplitPhase::Idle,
            }
        }
    }

    /// Clears DMA drain tracking after ALSA `DROP`/`close` or session reset empties the DMA ring.
    pub(super) fn clear_dma_history(&mut self) {
        self.dma.clear();
        if matches!(self.pre_split, PreSplitPhase::DrainingDma { .. }) {
            self.pre_split = PreSplitPhase::Idle;
        }
    }

    pub(super) fn clear_alt_prompt_dma(&mut self) {
        self.dma.clear_alt_prompt();
    }

    pub(super) fn prune_expired_dma(&mut self, now_ms: u64) {
        self.dma.prune_expired(now_ms);
    }

    #[inline]
    pub(super) fn has_alt_prompt_in_dma(&self, now_ms: u64) -> bool {
        self.dma.has_alt_prompt(now_ms)
    }

    #[inline]
    pub(super) fn alt_dma_deadline_ms(&self) -> Option<u64> {
        self.dma.alt_prompt_deadline_ms()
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
        self.enabled
            && !siri_or_call
            && (want_split || self.alpha_step > 0)
            && duck.is_polite_duck()
    }

    pub(super) fn pre_split_deadline_ms(&self) -> Option<u64> {
        match self.pre_split {
            PreSplitPhase::Ramping { started_ms } => {
                Some(started_ms.saturating_add(NAV_PRE_SPLIT_TIMEOUT_MS))
            }
            PreSplitPhase::DrainingDma { ready_at_ms } => Some(ready_at_ms),
            PreSplitPhase::Idle => None,
        }
    }

    #[inline]
    fn is_ramp_done(&self, media_mute: &MediaMuteController) -> bool {
        media_mute.is_silenced() || (self.enabled && self.alpha() >= NAV_PRE_SPLIT_ALPHA_THRESHOLD)
    }

    /// Returns `true` strictly during Phase 1 (`Ramping`, <= 20 ms) so an immediately-prefilled
    /// `AltPrompt` stays buffered until `alpha` / `media_mute` clears Ch 0 Left and therefore
    /// enters the ALSA DMA FIFO strictly behind the final pre-split/pre-mute `Media` period.
    #[inline]
    pub(super) fn should_hold_alt_for_presplit(
        &self,
        effective_alt_raw: bool,
        current_effective_alt: bool,
        media_mute: &MediaMuteController,
    ) -> bool {
        effective_alt_raw
            && !current_effective_alt
            && (self.enabled || media_mute.is_muted())
            && !self.is_ramp_done(media_mute)
    }

    /// Snaps `alpha` directly to `1.0` / `0.0` when no audible `Media` is currently draining
    /// (either `Media` is idle or `SetMediaMuted` has settled to `0.0`), avoiding an unnecessary
    /// 20 ms ramp when Ch 0 Left already carries `0.000` Media signal.
    pub(super) fn sync_idle_alpha(
        &mut self,
        want_split: bool,
        audible_media_draining: bool,
        alt_empty: bool,
    ) {
        if want_split && !audible_media_draining && self.alpha_step < NAV_SPLIT_RAMP_STEPS {
            self.alpha_step = NAV_SPLIT_RAMP_STEPS;
        } else if !want_split && !audible_media_draining && alt_empty && self.alpha_step > 0 {
            self.alpha_step = 0;
        }
    }

    /// Gates `AltAudioState(true)` until both:
    /// 1. The 20 ms pre-split (`alpha >= 0.99`) or head-unit mute (`mute_gain == 0.0`) ramp
    ///    completes (bounded by `NAV_PRE_SPLIT_TIMEOUT_MS` = 30 ms if Media stops draining), AND
    /// 2. Any pre-split/pre-mute `Media` already written into ALSA's kernel DMA ring finishes
    ///    draining out the analog DAC pin (`now_ms >= nav_path_media_clear_at_ms`).
    ///
    /// Returns `(next_effective_alt, wait_ms)`.
    pub(super) fn resolve_effective_alt(
        &mut self,
        effective_alt_raw: bool,
        current_effective_alt: bool,
        media_mute: &mut MediaMuteController,
        now_ms: u64,
    ) -> (bool, u64) {
        if !effective_alt_raw {
            self.pre_split = PreSplitPhase::Idle;
            self.gate_started_ms = None;
            return (false, 0);
        }
        if current_effective_alt {
            self.pre_split = PreSplitPhase::Idle;
            self.gate_started_ms = None;
            return (true, 0);
        }
        if !self.enabled && !media_mute.is_muted() {
            let wait_ms = self
                .gate_started_ms
                .take()
                .map_or(0, |t0| now_ms.saturating_sub(t0));
            self.pre_split = PreSplitPhase::Idle;
            return (true, wait_ms);
        }

        if !self.is_ramp_done(media_mute) {
            let started = match self.pre_split {
                PreSplitPhase::Ramping { started_ms } => started_ms,
                PreSplitPhase::Idle | PreSplitPhase::DrainingDma { .. } => {
                    self.pre_split = PreSplitPhase::Ramping { started_ms: now_ms };
                    self.gate_started_ms.get_or_insert(now_ms);
                    now_ms
                }
            };
            if now_ms.saturating_sub(started) < NAV_PRE_SPLIT_TIMEOUT_MS {
                return (false, 0);
            }
            if media_mute.is_muted() {
                media_mute.force_settle();
            }
            if self.enabled {
                self.alpha_step = NAV_SPLIT_RAMP_STEPS;
            }
        } else if self.enabled && media_mute.is_silenced() && self.alpha_step < NAV_SPLIT_RAMP_STEPS
        {
            // Media is settled at exact 0.0 -> snap alpha=1.0 click-free so a mid-prompt unmute
            // enters strictly on Ch 1 Right.
            self.alpha_step = NAV_SPLIT_RAMP_STEPS;
        }

        if let Some(clear_at_ms) = self.dma.nav_path_media_clear_at_ms()
            && now_ms < clear_at_ms
        {
            self.gate_started_ms.get_or_insert(now_ms);
            self.pre_split = PreSplitPhase::DrainingDma {
                ready_at_ms: clear_at_ms,
            };
            return (false, 0);
        }

        let wait_ms = self
            .gate_started_ms
            .take()
            .map_or(0, |t0| now_ms.saturating_sub(t0));
        self.pre_split = PreSplitPhase::Idle;
        (true, wait_ms)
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
        if want_split {
            if self.alpha_step < NAV_SPLIT_RAMP_STEPS {
                self.alpha_step += 1;
            }
        } else {
            self.alpha_step = self.alpha_step.saturating_sub(1);
        }
    }

    #[inline]
    pub(super) fn split_media_sample(&self, sample: (i16, i16)) -> (i16, i16) {
        if self.alpha_step == 0 {
            return sample;
        }
        let m_l = f32::from(sample.0);
        let m_r = f32::from(sample.1);
        let alpha = self.alpha();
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
        if (self.enabled || self.alpha_step > 0) && !siri_or_call {
            // L/R channel split: route spoken Nav strictly to Ch 0 LEFT with full unattenuated
            // attack (zero Ch 1 RIGHT bleed on frame 0!) and crossfade Media ONLY:
            // alpha=0 -> (m_l + nav_mono, m_r); alpha=1 -> (nav_mono, 0.5*(m_l + m_r)).
            let nav_mono = 0.5 * (n_l + n_r);
            let alpha = self.alpha();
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
        self.gate_started_ms = None;
        self.alpha_step = 0;
        self.dma.clear();
    }
}
