// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-lane `Media` drift/de-click tracking and `AltPrompt` jitter-buffer / short-chime state.

use super::ring::{LaneRing, MediaDeclickFade, MediaDriftResampler};
use super::{
    ALT_AUTO_UNDUCK_GRACE_MS, ALT_PREFILL_FRAMES, ALT_SHORT_CHIME_FLUSH_MS, ALT_STALL_WATCHDOG_MS,
    AudioRingStats, MEDIA_DEPTH_EMA_ALPHA, MEDIA_DRIFT_FULL_SCALE_FRAMES, MEDIA_DRIFT_MAX_PPM,
    MediaLaneProfile, frames_to_ms,
};

pub(super) struct MediaTrackState {
    open_streams: u32,
    profile: MediaLaneProfile,
    resampler: MediaDriftResampler,
    depth_ema: Option<f64>,
    drift_ppm: i32,
    underruns: u32,
    win_min_frames: Option<usize>,
    win_max_frames: usize,
    last_sample: (i16, i16),
    last_mixed_ms: Option<u64>,
    declick_fade: MediaDeclickFade,
}

impl MediaTrackState {
    pub(super) fn new(profile: MediaLaneProfile) -> Self {
        Self {
            open_streams: 0,
            profile,
            resampler: MediaDriftResampler::default(),
            depth_ema: None,
            drift_ppm: 0,
            underruns: 0,
            win_min_frames: None,
            win_max_frames: 0,
            last_sample: (0, 0),
            last_mixed_ms: None,
            declick_fade: MediaDeclickFade::Idle,
        }
    }

    pub(super) fn profile(&self) -> MediaLaneProfile {
        self.profile
    }

    pub(super) fn underruns(&self) -> u32 {
        self.underruns
    }

    pub(super) fn drift_ppm(&self) -> i32 {
        self.drift_ppm
    }

    pub(super) fn has_buffered_resampler(&self) -> bool {
        self.resampler.has_next()
    }

    pub(super) fn is_declick_active(&self) -> bool {
        self.declick_fade.is_active()
    }

    #[cfg(test)]
    pub(super) fn declick_fade(&self) -> MediaDeclickFade {
        self.declick_fade
    }

    pub(super) fn reset_window_bounds(&mut self) {
        self.win_min_frames = None;
        self.win_max_frames = 0;
    }

    pub(super) fn reset_session(&mut self, ring: &mut LaneRing) {
        self.clear_lane(ring);
        self.profile = MediaLaneProfile::MainLowLatency;
        ring.set_prefill_frames(self.profile.prefill_frames());
        self.open_streams = 0;
        self.reset_window_bounds();
    }

    pub(super) fn reset_drift(&mut self) {
        self.depth_ema = None;
        self.drift_ppm = 0;
    }

    pub(super) fn last_sample(&self) -> (i16, i16) {
        self.last_sample
    }

    pub(super) fn had_recent_output(&self, now_ms: u64, window_ms: u64) -> bool {
        self.last_mixed_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= window_ms)
    }

    pub(super) fn cancel_declick_fade(&mut self) {
        self.declick_fade.cancel();
        self.last_sample = (0, 0);
        self.last_mixed_ms = None;
    }

    pub(super) fn clear_lane(&mut self, ring: &mut LaneRing) {
        ring.clear();
        self.resampler.reset();
        self.last_sample = (0, 0);
        self.last_mixed_ms = None;
        self.declick_fade.cancel();
        self.reset_drift();
    }

    /// Clears buffered `Media` PCM, resampler carry, and drift tracking when speech/call
    /// preemption engages. Returns `true` if `Media` was actively draining (arming a 2 ms
    /// click-free de-click fade from `fade_start` in case ALSA cannot be dropped immediately).
    pub(super) fn silence_for_preemption(
        &mut self,
        ring: &mut LaneRing,
        fade_start: (i16, i16),
    ) -> bool {
        let was_draining =
            ring.primed || self.resampler.has_next() || self.declick_fade.is_active();
        ring.clear();
        self.resampler.reset();
        self.reset_drift();
        self.reset_window_bounds();
        if was_draining {
            self.declick_fade.arm(fade_start);
            self.last_sample = if self.declick_fade.is_active() {
                fade_start
            } else {
                (0, 0)
            };
        } else {
            self.last_sample = (0, 0);
            self.declick_fade.cancel();
        }
        was_draining
    }

    pub(super) fn on_opened(
        &mut self,
        ring: &mut LaneRing,
        media_profile: Option<MediaLaneProfile>,
    ) {
        self.open_streams += 1;
        if let Some(profile) = media_profile {
            self.profile = profile;
            ring.set_prefill_frames(profile.prefill_frames());
        }
        if self.open_streams == 1 {
            // Fresh 0 -> 1 Media stream reopen (e.g. 44.1 kHz <-> 48 kHz track switch):
            // clear any stale tail from the closed track, reset resampler phase, and
            // re-arm prefill priming so the new track accumulates its full jitter cushion
            // (`prefill_frames`) before ALSA begins draining. If the prior track was
            // actively draining non-zero audio, emit a 2 ms click-free fade-out to zero.
            let was_draining = ring.primed || self.resampler.has_next();
            ring.clear();
            self.resampler.reset();
            if was_draining {
                self.declick_fade.arm(self.last_sample);
            } else {
                self.declick_fade.cancel();
            }
            self.reset_drift();
            self.win_min_frames = None;
            self.win_max_frames = 0;
        }
    }

    pub(super) fn on_closed(&mut self) {
        self.open_streams = self.open_streams.saturating_sub(1);
        if self.open_streams == 0 {
            self.reset_drift();
        }
    }

    pub(super) fn ring_frames(&self, ring: &LaneRing) -> usize {
        ring.len_frames() + usize::from(self.resampler.has_next())
    }

    pub(super) fn has_draining_or_fade(&self, ring: &LaneRing) -> bool {
        ring.is_drainable() || self.resampler.has_next() || self.declick_fade.is_active()
    }

    /// Computes proportional micro-resampling ratio (`1.0 ± 0.001`) for the active `Media` stream
    /// from its slow EMA-smoothed ring depth (`tau ≈ 5 s`) so crystal clock mismatch corrects
    /// smoothly while `MainHighAudio (102)` `420 ms` burst sawtooths stay bit-exact `1.0000x`
    /// inside the wide `±250 ms` deadband (`±40 ms` for `MainAudio (100)`).
    pub(super) fn compute_drift_ratio(&mut self, ring: &LaneRing) -> f64 {
        if self.open_streams == 0 || (!ring.is_drainable() && !self.resampler.has_next()) {
            self.drift_ppm = 0;
            return 1.0;
        }
        let depth = self.ring_frames(ring);
        self.win_min_frames = Some(match self.win_min_frames {
            Some(prev) => prev.min(depth),
            None => depth,
        });
        self.win_max_frames = self.win_max_frames.max(depth);

        let depth_f = depth as f64;
        let ema = match self.depth_ema {
            Some(prev) => prev + MEDIA_DEPTH_EMA_ALPHA * (depth_f - prev),
            None => depth_f,
        };
        self.depth_ema = Some(ema);

        let deadband = self.profile.deadband_frames();
        let err = ema - (self.profile.target_frames() as f64);
        let ppm_f = if err > deadband {
            ((err - deadband) / MEDIA_DRIFT_FULL_SCALE_FRAMES * MEDIA_DRIFT_MAX_PPM)
                .min(MEDIA_DRIFT_MAX_PPM)
        } else if err < -deadband {
            ((err + deadband) / MEDIA_DRIFT_FULL_SCALE_FRAMES * MEDIA_DRIFT_MAX_PPM)
                .max(-MEDIA_DRIFT_MAX_PPM)
        } else {
            0.0
        };
        self.drift_ppm = ppm_f.round() as i32;
        1.0 + (ppm_f * 1e-6)
    }

    pub(super) fn pop_frame(
        &mut self,
        ring: &mut LaneRing,
        ratio: f64,
        now_ms: u64,
        had_audio: &mut bool,
    ) -> (i16, i16) {
        if let Some((l, r)) = self.resampler.pop_frame(ring, ratio) {
            self.declick_fade.cancel();
            self.last_sample = (l, r);
            self.last_mixed_ms = Some(now_ms);
            *had_audio = true;
            (l, r)
        } else if let Some((fl, fr)) = self.declick_fade.next_sample() {
            self.last_sample = (fl, fr);
            self.last_mixed_ms = Some(now_ms);
            *had_audio = true;
            (fl, fr)
        } else {
            self.last_sample = (0, 0);
            (0, 0)
        }
    }

    pub(super) fn note_post_period(&mut self, ring: &LaneRing, was_primed: bool) {
        // Count one Media underrun episode whenever an open, primed Media stream drains completely.
        if self.open_streams > 0 && was_primed && !ring.primed && !self.resampler.has_next() {
            self.underruns = self.underruns.saturating_add(1);
            self.reset_drift();
            self.win_min_frames = Some(0);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AltFlushGuard {
    Inactive,
    /// Intentional short-chime auto-flush or draining prior closed tail; tracks cumulative frames
    /// pushed so a steady multi-packet prompt crossing `ALT_PREFILL_FRAMES` re-arms normal
    /// underrun detection even when draining 1:1 below instantaneous prefill depth.
    Active {
        pushed_frames: usize,
    },
}

pub(super) struct AltPromptState {
    open_streams: u32,
    underruns: u32,
    win_max_frames: usize,
    flush_guard: AltFlushGuard,
    last_pkt_ms: Option<u64>,
    closed_at_ms: Option<u64>,
}

impl AltPromptState {
    pub(super) fn new() -> Self {
        Self {
            open_streams: 0,
            underruns: 0,
            win_max_frames: 0,
            flush_guard: AltFlushGuard::Inactive,
            last_pkt_ms: None,
            closed_at_ms: None,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.open_streams > 0
    }

    pub(super) fn underruns(&self) -> u32 {
        self.underruns
    }

    pub(super) fn clear_closed_at(&mut self) {
        self.closed_at_ms = None;
    }

    pub(super) fn clear_forced_flush(&mut self) {
        self.flush_guard = AltFlushGuard::Inactive;
    }

    pub(super) fn reset_window_bounds(&mut self) {
        self.win_max_frames = 0;
    }

    pub(super) fn reset_session(&mut self) {
        self.win_max_frames = 0;
        self.open_streams = 0;
        self.flush_guard = AltFlushGuard::Inactive;
        self.last_pkt_ms = None;
        self.closed_at_ms = None;
    }

    pub(super) fn observe_depth(&mut self, ring: &LaneRing) {
        if self.open_streams > 0 || !ring.is_empty() {
            self.win_max_frames = self.win_max_frames.max(ring.len_frames());
        }
    }

    pub(super) fn auto_unduck_deadline_ms(&self, ring: &LaneRing) -> Option<u64> {
        if self.open_streams == 0 && ring.is_empty() {
            self.closed_at_ms
                .map(|t| t.saturating_add(ALT_AUTO_UNDUCK_GRACE_MS))
        } else {
            None
        }
    }

    pub(super) fn short_chime_deadline_ms(&self, ring: &LaneRing) -> Option<u64> {
        if !ring.primed && !ring.is_empty() {
            self.last_pkt_ms
                .map(|t| t.saturating_add(ALT_SHORT_CHIME_FLUSH_MS))
        } else {
            None
        }
    }

    pub(super) fn stall_watchdog_deadline_ms(&self, ring: &LaneRing) -> Option<u64> {
        if self.open_streams > 0 || !ring.is_empty() {
            self.last_pkt_ms
                .map(|t| t.saturating_add(ALT_STALL_WATCHDOG_MS).saturating_add(1))
        } else {
            None
        }
    }

    pub(super) fn on_opened(&mut self, ring: &LaneRing) {
        self.open_streams += 1;
        self.closed_at_ms = None;
        // Preserve any active short-chime flush guard on concurrent 1 -> 2 opens. On a fresh
        // 0 -> 1 reopen while a prior closed prompt's tail is still draining, guard the old tail
        // with 0 accumulated new frames so finishing it before new packets arrive does not log a
        // spurious alt_underrun.
        if self.open_streams == 1 {
            self.flush_guard = if ring.primed {
                AltFlushGuard::Active { pushed_frames: 0 }
            } else {
                AltFlushGuard::Inactive
            };
        }
    }

    pub(super) fn on_closed(&mut self, ring: &mut LaneRing, now_ms: u64) {
        self.open_streams = self.open_streams.saturating_sub(1);
        if self.open_streams == 0 {
            // Force-prime any short (< 80 ms) chime or final prompt syllable on close so
            // it always plays out completely.
            ring.force_prime_if_nonempty();
            if ring.is_empty() {
                self.last_pkt_ms = None;
                self.closed_at_ms = Some(now_ms);
            }
        }
    }

    pub(super) fn on_pushed(&mut self, ring: &LaneRing, pushed_frames: usize, now_ms: u64) {
        let len_frames = ring.len_frames();
        self.win_max_frames = self.win_max_frames.max(len_frames);
        // Clear an active flush guard once either instantaneous ring depth OR cumulative frames
        // pushed during the guard reaches ALT_PREFILL_FRAMES so a steady multi-packet prompt
        // draining 1:1 re-arms normal mid-stream underrun tracking while a single late packet
        // below ALT_PREFILL_FRAMES finishes cleanly without a false underrun.
        if let AltFlushGuard::Active { pushed_frames: acc } = &mut self.flush_guard {
            *acc = acc.saturating_add(pushed_frames);
            if len_frames >= ALT_PREFILL_FRAMES || *acc >= ALT_PREFILL_FRAMES {
                self.flush_guard = AltFlushGuard::Inactive;
            }
        }
        self.last_pkt_ms = Some(now_ms);
        self.closed_at_ms = None;
    }

    pub(super) fn is_short_chime_flush_due(&self, ring: &LaneRing, now_ms: u64) -> bool {
        !ring.primed
            && !ring.is_empty()
            && self
                .last_pkt_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= ALT_SHORT_CHIME_FLUSH_MS)
    }

    /// Force-primes a short `< 80 ms` `AltPrompt` alert chime if no follow-up packet has arrived
    /// within `ALT_SHORT_CHIME_FLUSH_MS` so short chimes play out completely even when the stream
    /// stays open.
    pub(super) fn maybe_flush_short_chime(&mut self, ring: &mut LaneRing, now_ms: u64) {
        if self.is_short_chime_flush_due(ring, now_ms) {
            ring.force_prime_if_nonempty();
            self.flush_guard = AltFlushGuard::Active {
                pushed_frames: ring.len_frames(),
            };
        }
    }

    pub(super) fn is_live(&self, ring: &LaneRing, now_ms: u64) -> bool {
        let recent = self
            .last_pkt_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= ALT_STALL_WATCHDOG_MS);
        recent && (self.open_streams > 0 || !ring.is_empty())
    }

    pub(super) fn auto_unduck_due(&self, ring: &LaneRing, now_ms: u64) -> bool {
        self.open_streams == 0
            && ring.is_empty()
            && self
                .closed_at_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= ALT_AUTO_UNDUCK_GRACE_MS)
    }

    pub(super) fn note_post_period(&mut self, ring: &LaneRing, was_primed: bool, now_ms: u64) {
        // Count one AltPrompt underrun episode whenever an open, primed AltPrompt stream starves
        // mid-prompt (ignoring intentional short-chime 80 ms flushes and clean close drains).
        if was_primed && !ring.primed {
            if self.open_streams > 0 && self.flush_guard == AltFlushGuard::Inactive {
                self.underruns = self.underruns.saturating_add(1);
            }
            self.flush_guard = AltFlushGuard::Inactive;
        }

        // Once a closed AltPrompt finishes draining its final buffered syllable, mark close time
        // so AltAudioState clears cleanly and the 500 ms auto-unduck grace timer starts.
        if self.open_streams == 0
            && ring.is_empty()
            && self.closed_at_ms.is_none()
            && self.last_pkt_ms.is_some()
        {
            self.last_pkt_ms = None;
            self.closed_at_ms = Some(now_ms);
        }
    }
}

pub(super) fn build_ring_stats_snapshot(
    media_ring: &LaneRing,
    alt_ring: &LaneRing,
    media: &MediaTrackState,
    alt: &AltPromptState,
) -> AudioRingStats {
    let cur = media.ring_frames(media_ring);
    let min_f = media.win_min_frames.unwrap_or(cur);
    let max_f = media.win_max_frames.max(cur);
    let alt_max_f = alt.win_max_frames.max(alt_ring.len_frames());
    AudioRingStats {
        media_open: media.open_streams > 0,
        alt_open: alt.open_streams > 0,
        media_ring_ms: frames_to_ms(cur),
        media_min_ms: frames_to_ms(min_f),
        media_max_ms: frames_to_ms(max_f),
        media_target_ms: frames_to_ms(media.profile.target_frames()),
        media_drift_ppm: media.drift_ppm,
        media_underruns: media.underruns,
        media_trims: u32::try_from(media_ring.trim_count).unwrap_or(u32::MAX),
        alt_underruns: alt.underruns,
        alt_max_ms: frames_to_ms(alt_max_f),
    }
}
