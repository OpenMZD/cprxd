// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure deterministic 48 kHz stereo audio mixer core (`MixerCore`).

use super::duck_split::{DuckController, NavSplitController};
use super::lanes::{AltPromptState, MediaTrackState, build_ring_stats_snapshot};
use super::ring::LaneRing;
use super::{
    ALT_AUTO_UNDUCK_GRACE_MS, ALT_PREFILL_FRAMES, ALT_SHORT_CHIME_FLUSH_MS, ALT_STALL_WATCHDOG_MS,
    AudioRingStats, IDLE_CLOSE_MS, MAX_RING_FRAMES, MEDIA_MAX_RING_FRAMES, MediaLaneProfile,
    MixerEdgeEvents, MixerLane, db_to_linear,
};
use std::time::Duration;

#[cfg(test)]
use super::duck_split::{DuckActivity, PreSplitPhase};
#[cfg(test)]
use super::ring::MediaDeclickFade;

/// Core mixer state machine (pure deterministic logic, testable without threads or ALSA).
pub struct MixerCore {
    pub(super) media: LaneRing,
    pub(super) alt: LaneRing,
    pub(super) voice: LaneRing,
    media_state: MediaTrackState,
    alt_state: AltPromptState,
    open_voice_streams: u32,
    pub(super) nav_gain_linear: f32,
    duck: DuckController,
    nav_split: NavSplitController,
    modes_siri_or_call: bool,
    effective_alt: bool,
    last_audio_ms: Option<u64>,
}

impl MixerCore {
    pub fn new(bose_nav_split: bool) -> Self {
        let default_profile = MediaLaneProfile::MainLowLatency;
        Self {
            media: LaneRing::new(MEDIA_MAX_RING_FRAMES, default_profile.prefill_frames()),
            alt: LaneRing::new(MAX_RING_FRAMES, ALT_PREFILL_FRAMES),
            voice: LaneRing::new(MAX_RING_FRAMES, 0),
            media_state: MediaTrackState::new(default_profile),
            alt_state: AltPromptState::new(),
            open_voice_streams: 0,
            nav_gain_linear: 1.0,
            duck: DuckController::new(),
            nav_split: NavSplitController::new(bose_nav_split),
            modes_siri_or_call: false,
            effective_alt: false,
            last_audio_ms: None,
        }
    }

    #[cfg(test)]
    pub(super) fn duck_activity(&self) -> DuckActivity {
        self.duck.activity()
    }

    #[cfg(test)]
    pub(super) fn pre_split_phase(&self) -> PreSplitPhase {
        self.nav_split.pre_split_phase()
    }

    #[cfg(test)]
    pub(super) fn media_declick_fade(&self) -> MediaDeclickFade {
        self.media_state.declick_fade
    }

    pub fn set_nav_gain_db(&mut self, gain_db: f32) {
        if !gain_db.is_finite() {
            return;
        }
        let clamped = gain_db.clamp(-24.0, 12.0);
        self.nav_gain_linear = 10f32.powf(clamped / 20.0);
    }

    /// Dynamically enables/disables L/R navigation channel split and post-prompt hold.
    ///
    /// When `enabled && hold && !siri_or_call`, keeps `split_alpha` ramped to `1.0` (Ch 0 Left clear
    /// of Media, Media mono-summed on Ch 1 Right) even after `AltPrompt` finishes so a host can hold
    /// an external amplifier's Nav interrupt open (e.g. during a Volume HUD hold) without Music
    /// bleeding back onto Ch 0 Left.
    pub fn set_nav_split(&mut self, enabled: bool, hold: bool, now_ms: u64) -> MixerEdgeEvents {
        self.nav_split.set_config(enabled, hold);
        self.recompute_edges(now_ms)
    }

    pub fn nav_split_config(&self) -> (bool, bool) {
        self.nav_split.config()
    }

    pub fn split_alpha(&self) -> f32 {
        self.nav_split.alpha()
    }

    pub fn on_stream_opened(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        self.on_stream_opened_with_profile(lane, None, now_ms)
    }

    /// Registers an opened audio stream on `lane`, optionally configuring a typed
    /// [`MediaLaneProfile`] (`MainHighBurst` for `stream_type = 102`, `MainLowLatency` for
    /// `stream_type = 100`; `AltPrompt` uses `ALT_PREFILL_FRAMES` = 80 ms jitter buffer, and
    /// `Voice` remains at 0 ms instant attack).
    pub fn on_stream_opened_with_profile(
        &mut self,
        lane: MixerLane,
        media_profile: Option<MediaLaneProfile>,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => self.alt_state.on_opened(),
            MixerLane::Voice => self.open_voice_streams += 1,
            MixerLane::Media => self.media_state.on_opened(&mut self.media, media_profile),
        }
        self.recompute_edges(now_ms)
    }

    pub fn media_profile(&self) -> MediaLaneProfile {
        self.media_state.profile
    }

    pub fn on_stream_closed(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => self.alt_state.on_closed(&mut self.alt, now_ms),
            MixerLane::Voice => {
                self.open_voice_streams = self.open_voice_streams.saturating_sub(1);
            }
            MixerLane::Media => self.media_state.on_closed(),
        }
        self.recompute_edges(now_ms)
    }

    pub fn set_modes_preemption(&mut self, siri_or_call: bool, now_ms: u64) -> MixerEdgeEvents {
        self.modes_siri_or_call = siri_or_call;
        self.recompute_edges(now_ms)
    }

    pub fn on_duck_audio(
        &mut self,
        volume_db: f64,
        duration_ms: f64,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        if !volume_db.is_finite() {
            return MixerEdgeEvents::default();
        }
        let target = db_to_linear(volume_db);
        self.duck.apply_target(target, duration_ms, now_ms);
        self.alt_state.closed_at_ms = None;
        self.recompute_edges(now_ms)
    }

    pub fn on_unduck_audio(
        &mut self,
        volume_db: f64,
        duration_ms: f64,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        let target = if volume_db.is_finite() {
            db_to_linear(volume_db)
        } else {
            1.0
        };
        self.duck.apply_target(target, duration_ms, now_ms);
        self.alt_state.closed_at_ms = None;
        self.recompute_edges(now_ms)
    }

    /// Public query matching `mix_period()`'s exact hardware-split polite-duck bypass predicate
    /// for unambiguous `CARPLAY_AUDIO_DUCK` telemetry.
    pub fn hw_split_bypass_active(&self, now_ms: u64) -> bool {
        let (siri_or_call, _effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        self.nav_split
            .is_hw_split_bypass_active(siri_or_call, want_split, &self.duck)
    }

    /// Clears all three lanes (used on full session reset).
    pub fn flush(&mut self) {
        self.media_state.clear_lane(&mut self.media);
        self.alt.clear();
        self.alt_state.forced_flush = false;
        self.voice.clear();
    }

    /// Lane-isolated flush for RTSP `FLUSH` / `flushAudio` / `FLUSHBUFFERED`:
    /// clears `Media` without killing an active spoken navigation prompt or Siri/call stream
    /// (unless `Media` is already empty and `AltPrompt` is the sole open prompt stream).
    /// Returns `true` iff both `alt` and `voice` rings are empty so ALSA `DROP` won't pop them.
    pub fn flush_media(&mut self) -> bool {
        if !self.media.is_empty()
            || self.media_state.resampler.has_next()
            || self.alt_state.open_streams == 0
        {
            self.media_state.clear_lane(&mut self.media);
        } else {
            self.alt.clear();
            self.alt_state.forced_flush = false;
        }
        self.alt.is_empty() && self.voice.is_empty()
    }

    pub fn reset_session(&mut self, now_ms: u64) -> MixerEdgeEvents {
        self.flush();
        self.media_state.profile = MediaLaneProfile::MainLowLatency;
        self.media
            .set_prefill_frames(self.media_state.profile.prefill_frames());
        self.media_state.open_streams = 0;
        self.media_state.win_min_frames = None;
        self.media_state.win_max_frames = 0;
        self.alt_state.win_max_frames = 0;
        self.alt_state.open_streams = 0;
        self.open_voice_streams = 0;
        self.modes_siri_or_call = false;
        self.alt_state.last_pkt_ms = None;
        self.alt_state.closed_at_ms = None;
        self.duck.reset_session();
        self.nav_split.reset_session();
        self.last_audio_ms = None;
        self.recompute_edges(now_ms)
    }

    pub fn push_pcm(
        &mut self,
        lane: MixerLane,
        stereo_48k: &[i16],
        now_ms: u64,
    ) -> MixerEdgeEvents {
        if stereo_48k.len() < 2 {
            return MixerEdgeEvents::default();
        }
        self.last_audio_ms = Some(now_ms);
        match lane {
            MixerLane::Media => self.media.push_stereo(stereo_48k),
            MixerLane::AltPrompt => {
                self.alt.push_stereo(stereo_48k);
                self.alt_state.on_pushed(&self.alt, now_ms);
            }
            MixerLane::Voice => {
                self.voice.push_stereo(stereo_48k);
                self.voice.force_prime_if_nonempty();
            }
        }
        self.recompute_edges(now_ms)
    }

    pub fn effective_alt(&self) -> bool {
        self.effective_alt
    }

    pub fn nav_split_active(&self) -> bool {
        self.nav_split.active()
    }

    pub fn total_trim_count(&self) -> u64 {
        self.media.trim_count + self.alt.trim_count + self.voice.trim_count
    }

    pub fn media_underrun_count(&self) -> u32 {
        self.media_state.underruns
    }

    pub fn alt_underrun_count(&self) -> u32 {
        self.alt_state.underruns
    }

    pub fn media_drift_ppm(&self) -> i32 {
        self.media_state.drift_ppm
    }

    pub fn media_ring_frames(&self) -> usize {
        self.media_state.ring_frames(&self.media)
    }

    /// Non-destructive snapshot of current `Media` ring depth, drift ppm, underruns, trims, and
    /// `AltPrompt` jitter-buffer headroom / mid-stream underruns.
    pub fn ring_stats_snapshot(&self) -> AudioRingStats {
        build_ring_stats_snapshot(&self.media, &self.alt, &self.media_state, &self.alt_state)
    }

    /// Snapshots `Media`/`AltPrompt` ring telemetry and resets the per-window depth bounds.
    pub fn take_ring_stats_window(&mut self) -> AudioRingStats {
        let snap = self.ring_stats_snapshot();
        self.media_state.win_min_frames = None;
        self.media_state.win_max_frames = 0;
        self.alt_state.win_max_frames = 0;
        snap
    }

    pub fn has_pending_audio(&self) -> bool {
        !self.media.is_empty()
            || self.media_state.resampler.has_next()
            || self.media_state.declick_fade.is_active()
            || !self.alt.is_empty()
            || !self.voice.is_empty()
    }

    pub fn has_drainable_audio(&self) -> bool {
        self.media_state.has_draining_or_fade(&self.media)
            || self.alt.is_drainable()
            || self.voice.is_drainable()
    }

    pub fn should_close_idle(&self, now_ms: u64) -> bool {
        if self.has_drainable_audio() {
            return false;
        }
        match self.last_audio_ms {
            Some(t) => now_ms.saturating_sub(t) >= IDLE_CLOSE_MS,
            None => true,
        }
    }

    /// Computes the soonest pending mixer watchdog deadline while idle (or `None` when completely
    /// quiescent so the mixer thread can park on its `Condvar` with near-zero CPU wakeups).
    pub fn next_idle_wait(&self, now_ms: u64) -> Option<Duration> {
        let mut min_ms: Option<u64> = None;
        let mut consider = |deadline_ms: u64| {
            let rem = deadline_ms.saturating_sub(now_ms).max(1);
            min_ms = Some(match min_ms {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        };
        if self.duck.is_active()
            && self.alt_state.open_streams == 0
            && self.alt.is_empty()
            && let Some(t) = self.alt_state.closed_at_ms
        {
            consider(t.saturating_add(ALT_AUTO_UNDUCK_GRACE_MS));
        }
        if !self.alt.primed
            && !self.alt.is_empty()
            && let Some(t) = self.alt_state.last_pkt_ms
        {
            consider(t.saturating_add(ALT_SHORT_CHIME_FLUSH_MS));
        }
        if (self.alt_state.open_streams > 0 || !self.alt.is_empty())
            && let Some(t) = self.alt_state.last_pkt_ms
        {
            consider(t.saturating_add(ALT_STALL_WATCHDOG_MS).saturating_add(1));
        }
        if let Some(deadline) = self.duck.watchdog_deadline_ms() {
            consider(deadline);
        }
        if let Some(deadline) = self.nav_split.pre_split_deadline_ms() {
            consider(deadline);
        }
        min_ms.map(|ms| Duration::from_millis(ms.min(250)))
    }

    /// Computes `(siri_or_call, effective_alt_raw, want_split)` from current stream/duck/hold state.
    fn compute_split_state(&self, now_ms: u64) -> (bool, bool, bool) {
        let live_alt_stream = self.alt_state.is_live(&self.alt, now_ms);
        let siri_or_call = self.open_voice_streams > 0 || self.modes_siri_or_call;
        let effective_alt_raw = !siri_or_call && (live_alt_stream || self.duck.is_active());
        let want_split = self.nav_split.want_split(siri_or_call, effective_alt_raw);
        (siri_or_call, effective_alt_raw, want_split)
    }

    pub fn recompute_edges(&mut self, now_ms: u64) -> MixerEdgeEvents {
        let mut events = MixerEdgeEvents::default();
        self.alt_state
            .maybe_flush_short_chime(&mut self.alt, now_ms);

        // Auto-unduck safety net: if an AltPrompt closed and drained cleanly but the nav app
        // omitted `unduckAudio`, smoothly restore media after 500 ms.
        if self.duck.is_active() && self.alt_state.auto_unduck_due(&self.alt, now_ms) {
            self.duck.clear_to_unity_ramp();
            self.alt_state.closed_at_ms = None;
        }

        // 25.0 s duck watchdog
        if self.duck.watchdog_expired(now_ms) {
            self.duck.clear_to_unity_ramp();
            self.alt_state.closed_at_ms = None;
        }

        let (siri_or_call, effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        let media_draining = self.media_state.has_draining_or_fade(&self.media);
        self.nav_split
            .sync_idle_alpha(want_split, media_draining, self.alt.is_empty());

        let next_alt =
            self.nav_split
                .resolve_effective_alt(effective_alt_raw, self.effective_alt, now_ms);
        if next_alt != self.effective_alt {
            self.effective_alt = next_alt;
            events.alt_audio_state = Some(next_alt);
        }

        events.nav_split_state = self.nav_split.update_active_edge(want_split, siri_or_call);
        events
    }

    /// Mixes one period (`out_lr.len() / 2` stereo frames) at 48 kHz.
    /// Returns `(had_any_audio, edge_events)`.
    pub fn mix_period(&mut self, out_lr: &mut [i16], now_ms: u64) -> (bool, MixerEdgeEvents) {
        let frames = out_lr.len() / 2;
        let mut had_audio = false;

        self.alt_state
            .maybe_flush_short_chime(&mut self.alt, now_ms);
        if self.alt_state.open_streams > 0 || !self.alt.is_empty() {
            self.alt_state.win_max_frames =
                self.alt_state.win_max_frames.max(self.alt.len_frames());
        }
        let (siri_or_call, _effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        let media_was_primed = self.media.primed || self.media_state.resampler.has_next();
        let alt_was_primed = self.alt.primed;
        let media_ratio = self.media_state.compute_drift_ratio(&self.media);

        let hw_split_bypass =
            self.nav_split
                .is_hw_split_bypass_active(siri_or_call, want_split, &self.duck);
        let effective_duck_target = self.duck.prepare_period(hw_split_bypass);

        for i in 0..frames {
            let duck_gain = self.duck.advance_frame(effective_duck_target);
            let (ml_raw, mr_raw) =
                self.media_state
                    .pop_frame(&mut self.media, media_ratio, &mut had_audio);
            let a = self.alt.pop_frame();
            let v = self.voice.pop_frame();
            if a.is_some() || v.is_some() {
                had_audio = true;
            }
            let (al_raw, ar_raw) = a.unwrap_or((0, 0));
            let (vl_raw, vr_raw) = v.unwrap_or((0, 0));

            self.nav_split.advance_frame(want_split);

            let media = (f32::from(ml_raw) * duck_gain, f32::from(mr_raw) * duck_gain);
            let nav = (
                f32::from(al_raw) * self.nav_gain_linear,
                f32::from(ar_raw) * self.nav_gain_linear,
            );
            let voice = (f32::from(vl_raw), f32::from(vr_raw));
            let (out_l, out_r) = self.nav_split.mix_channels(siri_or_call, media, nav, voice);

            out_lr[i * 2] = out_l.round().clamp(-32768.0, 32767.0) as i16;
            out_lr[i * 2 + 1] = out_r.round().clamp(-32768.0, 32767.0) as i16;
        }

        self.media_state
            .note_post_period(&self.media, media_was_primed);
        self.alt_state
            .note_post_period(&self.alt, alt_was_primed, now_ms);
        if had_audio {
            self.last_audio_ms = Some(now_ms);
        }
        let edges = self.recompute_edges(now_ms);
        (had_audio, edges)
    }
}
