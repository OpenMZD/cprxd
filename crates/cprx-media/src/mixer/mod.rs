// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared 48 kHz Stereo Real-Time Audio Mixer, `AltAudioState` Classifier, Media Ducking,
//! `SetNavGain`, and 20 ms Smooth L/R Navigation Channel Split (`docs/WIRE_SPEC.md` §§11.2–11.3).

mod core;
mod duck_split;
mod engine;
mod lanes;
mod ring;
mod worker;

#[cfg(test)]
mod tests;

pub use core::MixerCore;
pub use duck_split::{AutoUnduckReason, DuckActivity, DuckTelemetry, PreSplitPhase};
pub use engine::{AudioMixerHandle, MixerCallbacks};
pub use ring::MediaDeclickFade;

use std::time::Duration;

pub const MIXER_RATE_HZ: u32 = 48_000;
pub const PERIOD_FRAMES: usize = 480; // 10 ms @ 48 kHz
/// Ring capacity for tight low-latency `AltPrompt` and `Voice` lanes (`400 ms` @ 48 kHz).
pub const MAX_RING_FRAMES: usize = 19_200;
/// Widened ring capacity for `Media` lane (`2,000 ms` @ 48 kHz, ~384 KiB) so `MainHighAudio`
/// (`stream_type = 102`, `JBL = 1000 ms`) `550 ms` prefill + `450 ms` bursts have `1,000 ms`
/// headroom with zero trims.
pub const MEDIA_MAX_RING_FRAMES: usize = 96_000;
/// 70 ms initial jitter prefill for `MainAudio (100)` PCM `Media` streams (`100 ms` target,
/// `±40 ms` deadband).
pub const PREFILL_FRAMES: usize = 3_360; // 70 ms @ 48 kHz
/// 550 ms initial jitter prefill for `MainHighAudio (102)` AAC-LC `Media` streams
/// (`JBL = 1000 ms`), absorbing iOS `420–450 ms` burst/quiet cycles with `>= 100 ms` margin.
pub const MAIN_HIGH_PREFILL_FRAMES: usize = 26_400; // 550 ms @ 48 kHz
/// 80 ms jitter prefill for `AltPrompt (101)` spoken nav/alerts (matching iOS negotiated `80 ms`
/// `latency_ms` so `50-80 ms` 2.4 GHz Wi-Fi jitter bursts never hitch spoken navigation).
pub const ALT_PREFILL_FRAMES: usize = 3_840; // 80 ms @ 48 kHz
/// Safety ceiling (`100 ms @ 48 kHz`) on silent pre-priming of a freshly opened or dropped ALSA
/// DMA ring before popping `AltPrompt`/`Media` periods so cold ALSA open never steals the lane's
/// software jitter cushion while preventing runaway latency on huge fallback DMA buffers.
pub const MAX_COLD_DMA_PRIME_FRAMES: usize = 4_800; // 100 ms @ 48 kHz
/// Flush timeout for short `< 80 ms` `AltPrompt` alert chimes if no follow-up packet arrives
/// while the stream remains open (short chimes also flush immediately on stream close).
pub const ALT_SHORT_CHIME_FLUSH_MS: u64 = 80;
/// Steady-state target `Media` ring depth for `MainAudio (100)` PCM streams (`100 ms @ 48 kHz`).
pub const MEDIA_TARGET_FRAMES: usize = 4_800;
/// Steady-state target `Media` ring depth for `MainHighAudio (102)` AAC-LC streams (`600 ms @ 48 kHz`).
pub const MAIN_HIGH_TARGET_FRAMES: usize = 28_800;
/// Half-width of the zero-resampling deadband (`±40 ms` -> `60..140 ms`) for `MainAudio (100)`.
pub const MEDIA_DRIFT_DEADBAND_FRAMES: f64 = 1_920.0;
/// Half-width of the zero-resampling deadband (`±250 ms` -> `350..850 ms`) for `MainHighAudio (102)`
/// so `420 ms` sawtooth bursts stay bit-exact `1.0000x` (`drift_ppm = 0`).
pub const MAIN_HIGH_DRIFT_DEADBAND_FRAMES: f64 = 12_000.0;
/// Maximum inaudible micro-resampling rate nudge (`±1,000 ppm` = `±0.10%` ≈ `±1.7 cents`).
pub const MEDIA_DRIFT_MAX_PPM: f64 = 1_000.0;
/// Depth deviation beyond deadband (`100 ms`) that reaches full-scale `±1,000 ppm` (`10 ppm/ms`,
/// critically overdamped with `tau ≈ 5 s` EMA).
pub const MEDIA_DRIFT_FULL_SCALE_FRAMES: f64 = 4_800.0;
/// Slow EMA smoothing factor (`tau ≈ 5 s` at 10 ms period cadence) filtering 420 ms burst sawtooths
/// while tracking genuine multi-minute crystal drift smoothly.
pub const MEDIA_DEPTH_EMA_ALPHA: f64 = 0.002;
/// Linear gain threshold (`<= -40 dB`) below which `duckAudio` is treated as a deep/full mute
/// that must still be applied in software even when external hardware L/R split handles Ch 1 ducking.
pub const HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD: f32 = 0.01;
/// Periodic `AUDIO_RING_STATS` telemetry cadence while a `Media` stream is open.
pub const RING_STATS_LOG_INTERVAL: Duration = Duration::from_secs(30);
/// Minimum interval between immediate `AUDIO_RING_STATS` alerts when underruns or trims increment.
pub const RING_STATS_ALERT_INTERVAL: Duration = Duration::from_secs(5);
pub const XRUN_LOG_INTERVAL: Duration = Duration::from_secs(5);
pub const ALT_STALL_WATCHDOG_MS: u64 = 2_500;
pub const ALT_AUTO_UNDUCK_GRACE_MS: u64 = 500;
pub const DUCK_WATCHDOG_MS: u64 = 25_000;
pub const IDLE_CLOSE_MS: u64 = 1_500;
pub const NAV_SPLIT_RAMP_FRAMES: f32 = 960.0; // 20 ms @ 48 kHz
/// Smooth head-unit entertainment mute ramp duration (`20 ms` = `960` frames @ 48 kHz) applied
/// strictly to the `Media` lane via `SetMediaMuted` (`AltPrompt` and `Voice` stay untouched).
pub const MEDIA_MUTE_RAMP_FRAMES: u16 = 960;
/// `split_alpha` completion threshold before emitting `AltAudioState(true)` when L/R split is enabled.
pub const NAV_PRE_SPLIT_ALPHA_THRESHOLD: f32 = 0.99;
/// Safety ceiling (`<= 30 ms`) for completing pre-split / mute ramp before advancing if Media
/// stops draining mid-ramp.
pub const NAV_PRE_SPLIT_TIMEOUT_MS: u64 = 30;
/// Nominal ALSA playback DMA drain window (`60 ms`, matching `6 × 10 ms` `hw:0,0` ring) waited
/// after unsplit/unmuted `Media` stops entering the Nav-unmuted DAC path before emitting
/// `AltAudioState(true)`.
pub const NAV_PRE_SPLIT_DMA_DRAIN_MS: u64 = 60;
/// Safety ceiling (`100 ms`) on ALSA DMA drain gating before emitting `AltAudioState(true)` so
/// oversized fallback DMA buffers never stall spoken navigation interrupts.
pub const MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS: u64 = 100;
pub const NAV_SILENCE_HOLD_MS: u64 = 180;
pub const NON_SILENT_PEAK_THRESHOLD: i16 = 64;
/// Click-free linear fade-out ramp (`2 ms` = `96` frames @ 48 kHz) applied when a freshly
/// reopened `Media` stream (`0 -> 1`, e.g. `44.1 kHz <-> 48 kHz` track switch) or speech/call
/// preemption clears a draining `Media` tail without dropping ALSA.
pub const MEDIA_DECLICK_FADE_FRAMES: u16 = 96;
/// Window covering the ALSA playback DMA buffer (`60 ms` nominal, up to ~`128 ms` fallback) so
/// speech/call preemption still purges recently written `Media` frames from ALSA DMA even if the
/// software `Media` ring just drained empty.
pub const MEDIA_ALSA_DMA_WINDOW_MS: u64 = 150;

/// Converts AirPlay `duckAudio` / `unduckAudio` decibel attenuation (`-144.0..=0.0 dB`) to linear
/// amplitude gain (`0.0..=1.0`). Values `<= -144.0 dB` map to exact silence (`0.0`).
#[inline]
pub fn db_to_linear(db: f64) -> f32 {
    if !db.is_finite() || db <= -144.0 {
        return 0.0;
    }
    10f32.powf((db as f32).clamp(-144.0, 0.0) / 20.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixerLane {
    Media,
    AltPrompt,
    Voice,
}

/// Typed jitter-prefill and proportional clock-drift profile for a `Media` audio stream,
/// coupling `prefill_frames`, steady-state `target_frames`, and zero-resampling
/// `deadband_frames` so they can never silently drift out of lockstep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaLaneProfile {
    /// Low-latency `MainAudio (100)` PCM stream (`70 ms` prefill, `100 ms` target, `±40 ms` deadband).
    MainLowLatency,
    /// High-latency `MainHighAudio (102)` AAC-LC buffered burst stream (`550 ms` prefill,
    /// `600 ms` target, `±250 ms` deadband absorbing `420–450 ms` sawtooth bursts at `0 ppm`).
    MainHighBurst,
}

impl MediaLaneProfile {
    /// Single-source mapping from AirPlay audio `stream_type` to its typed `Media` lane profile.
    #[inline]
    pub const fn for_stream_type(stream_type: u8) -> Self {
        if stream_type == 102 {
            Self::MainHighBurst
        } else {
            Self::MainLowLatency
        }
    }

    #[inline]
    pub const fn prefill_frames(self) -> usize {
        match self {
            Self::MainLowLatency => PREFILL_FRAMES,
            Self::MainHighBurst => MAIN_HIGH_PREFILL_FRAMES,
        }
    }

    #[inline]
    pub const fn target_frames(self) -> usize {
        match self {
            Self::MainLowLatency => MEDIA_TARGET_FRAMES,
            Self::MainHighBurst => MAIN_HIGH_TARGET_FRAMES,
        }
    }

    #[inline]
    pub const fn deadband_frames(self) -> f64 {
        match self {
            Self::MainLowLatency => MEDIA_DRIFT_DEADBAND_FRAMES,
            Self::MainHighBurst => MAIN_HIGH_DRIFT_DEADBAND_FRAMES,
        }
    }
}

/// Exact `WIRE_SPEC.md §11.2` spoken navigation / alert classifier.
pub fn classify_is_alt_prompt(stream_type: u8, input: bool, audio_type: &str) -> bool {
    if stream_type == 101 {
        return true;
    }
    if stream_type == 100 && !input && matches!(audio_type, "alert" | "default") {
        return true;
    }
    false
}

/// Classifies an AirPlay audio stream into its mixer lane and Siri/Call preemption flag.
pub fn classify_stream_lane(stream_type: u8, input: bool, audio_type: &str) -> (MixerLane, bool) {
    if input || matches!(audio_type, "speechRecognition" | "telephony") {
        (MixerLane::Voice, true)
    } else if classify_is_alt_prompt(stream_type, input, audio_type) {
        (MixerLane::AltPrompt, false)
    } else {
        (MixerLane::Media, false)
    }
}

/// Snapshot of `Media` ring depth, proportional clock-drift tracking, underruns, trims, and
/// `AltPrompt` jitter-buffer headroom / mid-stream underrun telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioRingStats {
    pub media_open: bool,
    pub alt_open: bool,
    pub media_ring_ms: u32,
    pub media_min_ms: u32,
    pub media_max_ms: u32,
    pub media_target_ms: u32,
    pub media_drift_ppm: i32,
    pub media_underruns: u32,
    pub media_trims: u32,
    pub alt_underruns: u32,
    pub alt_max_ms: u32,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MixerEdgeEvents {
    pub alt_audio_state: Option<bool>,
    /// Elapsed pre-split ramp + ALSA DMA drain gating delay (`ms`) when `alt_audio_state == Some(true)`.
    pub alt_audio_wait_ms: u64,
    pub nav_split_state: Option<bool>,
    pub auto_unduck: Option<AutoUnduckReason>,
}

#[inline]
pub(super) fn frames_to_ms(frames: usize) -> u32 {
    ((frames as u64).saturating_mul(1_000) / u64::from(MIXER_RATE_HZ)) as u32
}

#[inline]
pub(super) fn frames_to_ms_ceil(frames: usize) -> u64 {
    let rate = u64::from(MIXER_RATE_HZ);
    (frames as u64)
        .saturating_mul(1_000)
        .saturating_add(rate - 1)
        / rate
}
