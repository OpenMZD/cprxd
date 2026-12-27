// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe `AudioMixerHandle` facade and `MixerCallbacks` trait.

use super::core::MixerCore;
use super::worker::{MixerWorker, RingStatsTracker, dispatch_edges, mono_ms};
use super::{AudioRingStats, MediaLaneProfile, MixerLane};
use crate::aec::AecRefRing;
use crate::alsa::{AlsaStreamInfo, StereoPlaybackSink};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

/// Callbacks emitted by the audio mixer on state edges and diagnostics.
pub trait MixerCallbacks: Send + Sync + 'static {
    fn on_alt_audio_state(&self, active: bool);
    fn on_nav_split_state(&self, active: bool);
    fn on_audio_error(&self, msg: &str);
    /// Fired once each time the lazy ALSA playback sink transitions from closed to open.
    fn on_alsa_opened(&self, _info: AlsaStreamInfo) {}
    /// Rate-limited (`5 s`) callback fired whenever ALSA playback recovers from XRUN (`EPIPE`/`ESTRPIPE`).
    fn on_alsa_xrun(&self, _delta: u32, _total: u32, _suppressed: u32) {}
    /// Rate-limited (`30 s` periodic while `Media` is open, or `5 s` on new underruns/trims)
    /// telemetry callback reporting `Media` ring depth, drift ppm, underruns, and trims.
    fn on_audio_ring_stats(&self, _stats: AudioRingStats) {}
}

/// Thread-safe handle to the shared 48 kHz stereo ALSA mixer engine.
#[derive(Clone)]
pub struct AudioMixerHandle {
    core: Arc<Mutex<MixerCore>>,
    wake: Arc<Condvar>,
    cb: Arc<dyn MixerCallbacks>,
    flush_pending: Arc<AtomicBool>,
    alsa_xruns: Arc<AtomicU32>,
    rt_sched_fifo: Arc<AtomicBool>,
    aec_ref: Arc<AecRefRing>,
}

impl AudioMixerHandle {
    pub fn spawn<S: StereoPlaybackSink + 'static>(
        bose_nav_split: bool,
        sink: S,
        cb: Arc<dyn MixerCallbacks>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let core = Arc::new(Mutex::new(MixerCore::new(bose_nav_split)));
        let wake = Arc::new(Condvar::new());
        let flush_pending = Arc::new(AtomicBool::new(false));
        let alsa_xruns = Arc::new(AtomicU32::new(0));
        let rt_sched_fifo = Arc::new(AtomicBool::new(false));
        let aec_ref = Arc::new(AecRefRing::new());

        let rt_t = Arc::clone(&rt_sched_fifo);
        let was_open = sink.is_open();
        let worker = MixerWorker {
            core: Arc::clone(&core),
            wake: Arc::clone(&wake),
            cb: Arc::clone(&cb),
            flush_pending: Arc::clone(&flush_pending),
            alsa_xruns: Arc::clone(&alsa_xruns),
            aec_ref: Arc::clone(&aec_ref),
            stop,
            sink,
            open_err_logged: false,
            was_open,
            last_xrun_log: None,
            suppressed_xruns: 0,
            ring_stats: RingStatsTracker::new(),
        };

        if let Err(e) = thread::Builder::new()
            .name("cprx-alsa-mix".into())
            .spawn(move || worker.run(&rt_t))
        {
            cb.on_audio_error(&format!("spawn cprx-alsa-mix thread failed: {e}"));
        }

        Self {
            core,
            wake,
            cb,
            flush_pending,
            alsa_xruns,
            rt_sched_fifo,
            aec_ref,
        }
    }

    /// Returns the shared lock-free 48 kHz mono far-end playback reference ring used by
    /// duplex telephony AEC (zero overhead when no telephony stream is active).
    pub fn aec_ref_ring(&self) -> Arc<AecRefRing> {
        Arc::clone(&self.aec_ref)
    }

    /// Returns the achieved scheduling policy label for `cprx-alsa-mix` (`fifo:50` or `nice:-15`).
    pub fn sched_label(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            if self.rt_sched_fifo.load(Ordering::Acquire) {
                "fifo:50"
            } else {
                "nice:-15"
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &self.rt_sched_fifo;
            "default"
        }
    }

    /// Returns a live snapshot of `Media` ring depth, drift ppm, underruns, trims, and
    /// `AltPrompt` mid-stream underruns.
    pub fn ring_stats(&self) -> AudioRingStats {
        self.core
            .lock()
            .map(|c| c.ring_stats_snapshot())
            .unwrap_or_default()
    }

    /// Monotonic count of `AltPrompt` mid-stream underrun episodes across daemon uptime.
    pub fn alt_underrun_count(&self) -> u32 {
        self.core
            .lock()
            .map(|c| c.alt_underrun_count())
            .unwrap_or(0)
    }

    /// Wakes the idle mixer thread immediately (used during daemon shutdown).
    pub fn signal_wake(&self) {
        if let Ok(_guard) = self.core.lock() {
            self.wake.notify_all();
        }
    }

    pub fn push_pcm(&self, lane: MixerLane, stereo_48k: &[i16]) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.push_pcm(lane, stereo_48k, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_stream_opened(&self, lane: MixerLane) {
        self.on_stream_opened_with_profile(lane, None);
    }

    pub fn on_stream_opened_with_profile(
        &self,
        lane: MixerLane,
        media_profile: Option<MediaLaneProfile>,
    ) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_opened_with_profile(lane, media_profile, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_stream_closed(&self, lane: MixerLane) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_closed(lane, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn set_modes_preemption(&self, siri_or_call: bool) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.set_modes_preemption(siri_or_call, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    /// Applies an incoming AirPlay `duckAudio` command and returns whether external hardware L/R
    /// split is actively bypassing software ducking to unity `1.0` (`hw_split_bypass`).
    pub fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) -> bool {
        if let Ok(mut c) = self.core.lock() {
            let now = mono_ms();
            let edges = c.on_duck_audio(volume_db, duration_ms, now);
            let hw_split_bypass = volume_db.is_finite() && c.hw_split_bypass_active(now);
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
            hw_split_bypass
        } else {
            false
        }
    }

    pub fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_unduck_audio(volume_db, duration_ms, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn set_nav_gain_db(&self, gain_db: f32) {
        if let Ok(mut c) = self.core.lock() {
            c.set_nav_gain_db(gain_db);
        }
    }

    pub fn set_nav_split(&self, enabled: bool, hold: bool) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.set_nav_split(enabled, hold, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn nav_split_config(&self) -> (bool, bool) {
        self.core
            .lock()
            .map(|c| c.nav_split_config())
            .unwrap_or((false, false))
    }

    pub fn flush(&self) {
        self.flush_pending.store(true, Ordering::Release);
        self.signal_wake();
    }

    pub fn reset_session(&self) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.reset_session(mono_ms());
            self.flush_pending.store(true, Ordering::Release);
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        } else {
            self.flush_pending.store(true, Ordering::Release);
            self.signal_wake();
        }
    }

    pub fn trim_count(&self) -> u64 {
        self.core.lock().map(|c| c.total_trim_count()).unwrap_or(0)
    }

    /// Monotonic count of ALSA playback XRUN (`EPIPE`/`ESTRPIPE`) recoveries across daemon uptime.
    pub fn xrun_count(&self) -> u32 {
        self.alsa_xruns.load(Ordering::Relaxed)
    }
}
