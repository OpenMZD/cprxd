// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for `SetMediaMuted` (`MediaMutePhase`) smooth 20 ms Media-only mute ramp
//! and external-amp pre-split ALSA DMA FIFO drain alignment (OpenMZD/cprxd#14).

use super::super::*;
use crate::alsa::{AlsaStreamInfo, StereoPlaybackSink};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn stereo_tone(frames: usize, l: i16, r: i16) -> Vec<i16> {
    let mut buf = Vec::with_capacity(frames * 2);
    for _ in 0..frames {
        buf.push(l);
        buf.push(r);
    }
    buf
}

#[test]
fn media_mute_smooth_20ms_fade_isolates_alt_and_voice_and_survives_reset() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 20, 10_000, -10_000);

    // 1) Muting active Media ramps 1.0 -> 0.5 -> 0.0 over 20 ms (2 periods), leaving AltPrompt
    //    and Voice completely untouched even under non-split and hardware-split polite duck.
    let mut m = MixerCore::new(false);
    m.push_pcm(MixerLane::Media, &media, 100);
    let _ = m.set_media_muted(true, 100);
    assert!(m.media_muted());
    assert_eq!(m.media_mute_phase(), MediaMutePhase::Muting { step: 960 });

    let _ = m.mix_period(&mut out, 110);
    assert!((m.media_mute_phase().gain() - 0.5).abs() < 0.02);
    assert!((out[(PERIOD_FRAMES - 1) * 2] - 5_000).abs() <= 20);
    assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] + 5_000).abs() <= 20);

    let _ = m.mix_period(&mut out, 120);
    assert_eq!(m.media_mute_phase(), MediaMutePhase::Muted);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2 + 1], 0);

    // AltPrompt + Voice pass through at full amplitude while Media outputs exact 0.
    m.on_stream_opened(MixerLane::AltPrompt, 125);
    m.push_pcm(
        MixerLane::AltPrompt,
        &stereo_tone(ALT_PREFILL_FRAMES, 6_000, 6_000),
        125,
    );
    let _ = m.mix_period(&mut out, 130);
    assert_eq!((out[0], out[1]), (6_000, 6_000));
    let _ = m.on_stream_closed(MixerLane::AltPrompt, 135);
    m.flush();

    m.push_pcm(MixerLane::Media, &media, 200);
    m.on_stream_opened(MixerLane::Voice, 200);
    m.push_pcm(
        MixerLane::Voice,
        &stereo_tone(PERIOD_FRAMES, 4_000, -4_000),
        200,
    );
    let _ = m.mix_period(&mut out, 210);
    assert_eq!((out[0], out[1]), (4_000, -4_000));
    let _ = m.on_stream_closed(MixerLane::Voice, 220);

    // 2) Hardware split + polite -14 dB duck still honors SetMediaMuted (0 on both channels).
    let _ = m.set_nav_split(true, false, 230);
    m.push_pcm(MixerLane::Media, &media, 230);
    let _ = m.on_duck_audio(-14.0, 200.0, 230);
    assert!(m.hw_split_bypass_active(230));
    let _ = m.mix_period(&mut out, 240);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
    assert_eq!(out[(PERIOD_FRAMES - 1) * 2 + 1], 0);

    // 3) Host mute persists across reset_session(), and unmuting smoothly restores over 20 ms.
    let _ = m.reset_session(300);
    assert!(m.media_muted());
    assert_eq!(m.media_mute_phase(), MediaMutePhase::Muted);
    let _ = m.set_nav_split(false, false, 300);
    m.push_pcm(MixerLane::Media, &media, 300);
    let _ = m.set_media_muted(false, 300);
    assert!(!m.media_muted());
    let _ = m.mix_period(&mut out, 310);
    assert!((m.media_mute_phase().gain() - 0.5).abs() < 0.02);
    let _ = m.mix_period(&mut out, 320);
    assert_eq!(m.media_mute_phase(), MediaMutePhase::Unmuted);
    assert_eq!(
        (
            out[(PERIOD_FRAMES - 1) * 2],
            out[(PERIOD_FRAMES - 1) * 2 + 1]
        ),
        (10_000, -10_000)
    );

    // 4) Muting while Media is idle settles immediately (zero 20 ms leak when playback resumes).
    m.flush();
    let _ = m.set_media_muted(true, 400);
    assert_eq!(m.media_mute_phase(), MediaMutePhase::Muted);
    m.push_pcm(MixerLane::Media, &media, 410);
    let _ = m.mix_period(&mut out, 420);
    assert_eq!((out[0], out[1]), (0, 0));
}

#[test]
fn nav_split_presplit_drains_alsa_dma_holds_alt_during_ramp_and_respects_caps() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 30, 10_000, 2_000);
    let mut m = MixerCore::new(true);
    m.set_alsa_dma_buffer_frames(2_880); // 60 ms nominal ALSA DMA ring
    m.push_pcm(MixerLane::Media, &media, 990);
    let _ = m.mix_period(&mut out, 990);
    assert_eq!(m.dirty_ch0_frames(), 2_880);

    // Prefill AltPrompt + trigger duckAudio while unsplit audible Media is in DMA.
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    m.push_pcm(
        MixerLane::AltPrompt,
        &stereo_tone(ALT_PREFILL_FRAMES, 8_000, 8_000),
        1_000,
    );
    let e_duck = m.on_duck_audio(-14.0, 200.0, 1_000);
    assert_eq!(e_duck.alt_audio_state, None);
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::Ramping { started_ms: 1_000 }
    );

    // Periods 1 & 2 (20 ms ramp): AltPrompt pops are held so zero Nav precedes clean boundary.
    let (_, e1) = m.mix_period(&mut out, 1_010);
    assert_eq!(e1.alt_audio_state, None);
    assert_eq!(m.alt.len_frames(), ALT_PREFILL_FRAMES);
    let (_, e2) = m.mix_period(&mut out, 1_020);
    assert_eq!(e2.alt_audio_state, None);
    assert_eq!(m.alt.len_frames(), ALT_PREFILL_FRAMES);
    assert_eq!(
        m.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            started_ms: 1_000,
            remaining_frames: 2_880,
        }
    );
    assert_eq!(m.next_idle_wait(1_020), Some(Duration::from_millis(80)));

    // Period 3 (first clean alpha=1.0 period): AltPrompt frame 0 enters Ch 0 Left cleanly while
    // AltAudioState stays held until all 6 clean periods push the pre-split tail out of DMA.
    let (_, e3) = m.mix_period(&mut out, 1_030);
    assert_eq!(e3.alt_audio_state, None);
    assert_eq!(out[0], 8_000);
    assert!((out[1] - 6_000).abs() <= 10);
    assert_eq!(m.dirty_ch0_frames(), 2_400);

    for step in 0..4u64 {
        let (_, e) = m.mix_period(&mut out, 1_040 + step * 10);
        assert_eq!(e.alt_audio_state, None);
    }
    assert_eq!(m.dirty_ch0_frames(), PERIOD_FRAMES);

    let (_, e8) = m.mix_period(&mut out, 1_080);
    assert_eq!(e8.alt_audio_state, Some(true));
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);
    assert_eq!(m.dirty_ch0_frames(), 0);
    assert_eq!(m.alt_underrun_count(), 0);
}

#[test]
fn nav_split_presplit_dma_cap_and_safety_timeout_never_stall() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 10, 10_000, 2_000);
    // Oversized fallback DMA (9,600 frames) caps at MAX_PRE_SPLIT_DMA_DRAIN_FRAMES, and the
    // 100 ms total safety timeout guarantees AltAudioState(true) never stalls if mixing stops.
    let mut m_cap = MixerCore::new(true);
    m_cap.set_alsa_dma_buffer_frames(9_600);
    m_cap.push_pcm(MixerLane::Media, &media, 2_000);
    let _ = m_cap.mix_period(&mut out, 2_000);
    assert_eq!(m_cap.dirty_ch0_frames(), MAX_PRE_SPLIT_DMA_DRAIN_FRAMES);
    let _ = m_cap.on_duck_audio(-14.0, 200.0, 2_000);
    let _ = m_cap.mix_period(&mut out, 2_010);
    let _ = m_cap.mix_period(&mut out, 2_020);
    assert!(matches!(
        m_cap.pre_split_phase(),
        PreSplitPhase::DrainingDma {
            remaining_frames: MAX_PRE_SPLIT_DMA_DRAIN_FRAMES,
            ..
        }
    ));
    let e_to = m_cap.recompute_edges(2_000 + NAV_PRE_SPLIT_DMA_TIMEOUT_MS);
    assert_eq!(e_to.alt_audio_state, Some(true));
    assert_eq!(m_cap.pre_split_phase(), PreSplitPhase::Idle);
}

#[test]
fn nav_split_skips_dma_drain_when_idle_or_settled_muted_and_protects_recent_mute() {
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let media = stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 20, 10_000, 2_000);

    // 1) Media idle with open 60 ms DMA: 0 ms delay.
    let mut m = MixerCore::new(true);
    m.set_alsa_dma_buffer_frames(2_880);
    let e_idle = m.on_duck_audio(-14.0, 200.0, 100);
    assert_eq!(e_idle.alt_audio_state, Some(true));
    assert_eq!(m.pre_split_phase(), PreSplitPhase::Idle);

    // 2) Active Media muted and already drained (> 80 ms elapsed): 0 ms delay and exact 0 output.
    let mut m_muted = MixerCore::new(true);
    m_muted.set_alsa_dma_buffer_frames(2_880);
    m_muted.push_pcm(MixerLane::Media, &media, 200);
    let _ = m_muted.mix_period(&mut out, 200);
    let _ = m_muted.set_media_muted(true, 210);
    for i in 0..8u64 {
        let _ = m_muted.mix_period(&mut out, 220 + i * 10);
    }
    assert_eq!(m_muted.media_mute_phase(), MediaMutePhase::Muted);
    assert_eq!(m_muted.dirty_ch0_frames(), 0);
    let e_muted = m_muted.on_duck_audio(-14.0, 200.0, 300);
    assert_eq!(e_muted.alt_audio_state, Some(true));
    assert_eq!(m_muted.pre_split_phase(), PreSplitPhase::Idle);
    assert!((m_muted.split_alpha() - 1.0).abs() < 0.001);

    // 3) Mute-to-Nav race (muted only 10 ms before duckAudio): pre-mute audio is still in DMA,
    //    so DrainingDma still holds AltAudioState until ALSA drops or drains clean.
    let mut m_race = MixerCore::new(true);
    m_race.set_alsa_dma_buffer_frames(2_880);
    m_race.push_pcm(MixerLane::Media, &media, 400);
    let _ = m_race.mix_period(&mut out, 400);
    let _ = m_race.set_media_muted(true, 410);
    let _ = m_race.mix_period(&mut out, 410);
    let e_race = m_race.on_duck_audio(-14.0, 200.0, 420);
    assert_eq!(e_race.alt_audio_state, None);
    let _ = m_race.mix_period(&mut out, 430);
    let _ = m_race.mix_period(&mut out, 440);
    assert!(matches!(
        m_race.pre_split_phase(),
        PreSplitPhase::DrainingDma { .. }
    ));
    let e_drop = m_race.on_alsa_dma_cleared(false, 445);
    assert_eq!(e_drop.alt_audio_state, Some(true));
    assert_eq!(m_race.pre_split_phase(), PreSplitPhase::Idle);
}

#[derive(Default)]
struct LiveProbe {
    ch0_peaks: Vec<i16>,
    ch1_peaks: Vec<i16>,
    alt_true_at_write: Option<usize>,
    opened: bool,
}

struct LiveDmaSink {
    open: bool,
    probe: Arc<Mutex<LiveProbe>>,
}

impl StereoPlaybackSink for LiveDmaSink {
    fn ensure_open(&mut self) -> std::io::Result<()> {
        self.open = true;
        Ok(())
    }
    fn is_open(&self) -> bool {
        self.open
    }
    fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
        self.open = true;
        let (mut peak_l, mut peak_r) = (0i16, 0i16);
        for &[l, r] in buf.as_chunks::<2>().0 {
            peak_l = peak_l.max(l.saturating_abs());
            peak_r = peak_r.max(r.saturating_abs());
        }
        {
            let mut p = self.probe.lock().unwrap();
            p.ch0_peaks.push(peak_l);
            p.ch1_peaks.push(peak_r);
        }
        thread::sleep(Duration::from_millis(2));
        Ok(buf.len() / 2)
    }
    fn delay_frames(&self) -> Option<isize> {
        Some(2_880)
    }
    fn drop_and_prepare(&mut self) {}
    fn close(&mut self) {
        self.open = false;
    }
    fn stream_info(&self) -> Option<AlsaStreamInfo> {
        self.open.then(|| AlsaStreamInfo {
            device: "hw:0,0".into(),
            rate_hz: MIXER_RATE_HZ,
            channels: 2,
            period_frames: PERIOD_FRAMES,
            buffer_frames: 2_880,
        })
    }
}

struct LiveCb(Arc<Mutex<LiveProbe>>);
impl MixerCallbacks for LiveCb {
    fn on_alt_audio_state(&self, active: bool) {
        if active {
            let mut p = self.0.lock().unwrap();
            if p.alt_true_at_write.is_none() {
                p.alt_true_at_write = Some(p.ch0_peaks.len());
            }
        }
    }
    fn on_nav_split_state(&self, _active: bool) {}
    fn on_audio_error(&self, _msg: &str) {}
    fn on_alsa_opened(&self, _info: AlsaStreamInfo) {
        self.0.lock().unwrap().opened = true;
    }
}

#[test]
fn mixer_worker_feeds_alsa_buffer_frames_into_presplit_dma_drain_and_honors_live_mute() {
    let probe = Arc::new(Mutex::new(LiveProbe::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let mixer = AudioMixerHandle::spawn(
        true,
        LiveDmaSink {
            open: false,
            probe: Arc::clone(&probe),
        },
        Arc::new(LiveCb(Arc::clone(&probe))),
        Arc::clone(&stop),
    );

    // Stream unmuted Media so ALSA opens (buffer_frames=2,880) and writes audible Ch 0 Left.
    mixer.on_stream_opened(MixerLane::Media);
    mixer.push_pcm(
        MixerLane::Media,
        &stereo_tone(PREFILL_FRAMES + PERIOD_FRAMES * 40, 9_000, 3_000),
    );
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline {
        let p = probe.lock().unwrap();
        if p.opened && p.ch0_peaks.iter().any(|&v| v >= 8_000) {
            break;
        }
        drop(p);
        thread::sleep(Duration::from_millis(2));
    }
    assert!(probe.lock().unwrap().opened);

    // Trigger duckAudio and wait for AltAudioState(true): verify >= 5 clean zero Ch 0 periods
    // preceded AltAudioState(true) (the 6th clean period emits the edge right before write).
    let _ = mixer.on_duck_audio(-14.0, 200.0);
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline && probe.lock().unwrap().alt_true_at_write.is_none() {
        thread::sleep(Duration::from_millis(2));
    }
    let p = probe.lock().unwrap();
    let emit_idx = p.alt_true_at_write.expect("AltAudioState(true) must fire");
    let last_dirty = p.ch0_peaks[..emit_idx]
        .iter()
        .rposition(|&v| v > 0)
        .expect("expected pre-split Ch 0 Media");
    let clean_between = emit_idx - 1 - last_dirty;
    assert!(
        clean_between >= 5,
        "expected >= 5 clean Ch 0 periods written before AltAudioState(true), got {clean_between}"
    );
    drop(p);

    // Live SetMediaMuted(true) on AudioMixerHandle drives both Ch 0 and Ch 1 Media cleanly to 0.
    mixer.set_media_muted(true);
    assert!(mixer.media_muted());
    let mute_base = probe.lock().unwrap().ch1_peaks.len();
    mixer.push_pcm(
        MixerLane::Media,
        &stereo_tone(PERIOD_FRAMES * 10, 9_000, 3_000),
    );
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        let p = probe.lock().unwrap();
        if p.ch1_peaks.len() >= mute_base + 5 && p.ch1_peaks.last() == Some(&0) {
            break;
        }
        drop(p);
        thread::sleep(Duration::from_millis(2));
    }
    let p = probe.lock().unwrap();
    assert_eq!(p.ch0_peaks.last(), Some(&0));
    assert_eq!(p.ch1_peaks.last(), Some(&0));
    drop(p);

    stop.store(true, Ordering::Release);
    mixer.signal_wake();
}
