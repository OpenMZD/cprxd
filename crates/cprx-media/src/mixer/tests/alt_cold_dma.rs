// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for cold ALSA DMA burst suction on `AltPrompt` (OpenMZD/cprxd#8),
//! `Voice` 0 ms instant-attack bypass, and `AltPromptState` short-chime / reopen accounting.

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecordedWrite {
    frames: usize,
    peak: i16,
}

/// Realistic mock of a Linux kernel ALSA PCM playback ring (`buffer_frames` capacity,
/// non-blocking writes until the DMA ring is full, then real-time 48 kHz pacing).
struct DmaBufferedMockSink {
    period_frames: usize,
    buffer_frames: usize,
    open: bool,
    started_at: Option<Instant>,
    written_since_start: u64,
    writes: Arc<Mutex<Vec<RecordedWrite>>>,
    drops: Arc<Mutex<u32>>,
}

impl DmaBufferedMockSink {
    fn new(
        buffer_frames: usize,
        period_frames: usize,
        writes: Arc<Mutex<Vec<RecordedWrite>>>,
        drops: Arc<Mutex<u32>>,
    ) -> Self {
        Self {
            period_frames,
            buffer_frames,
            open: false,
            started_at: None,
            written_since_start: 0,
            writes,
            drops,
        }
    }

    fn queued_frames(&self) -> usize {
        let drained = self.started_at.map_or(0u64, |t0| {
            ((t0.elapsed().as_micros() * u128::from(MIXER_RATE_HZ)) / 1_000_000) as u64
        });
        self.written_since_start.saturating_sub(drained) as usize
    }
}

impl StereoPlaybackSink for DmaBufferedMockSink {
    fn ensure_open(&mut self) -> std::io::Result<()> {
        self.open = true;
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.open
    }

    fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
        self.open = true;
        let frames = buf.len() / 2;
        while self.queued_frames().saturating_add(frames) > self.buffer_frames {
            let overflow = self
                .queued_frames()
                .saturating_add(frames)
                .saturating_sub(self.buffer_frames);
            let wait_ms = ((overflow as u64 * 1_000) / u64::from(MIXER_RATE_HZ)).max(1);
            thread::sleep(Duration::from_millis(wait_ms));
        }
        // Keep virtual DMA clock anchored so idle silence cannot build negative queued debt.
        if let Some(t0) = self.started_at {
            let drained =
                ((t0.elapsed().as_micros() * u128::from(MIXER_RATE_HZ)) / 1_000_000) as u64;
            if drained > self.written_since_start {
                self.started_at = Some(Instant::now());
                self.written_since_start = 0;
            }
        }
        self.written_since_start = self.written_since_start.saturating_add(frames as u64);
        let start_threshold = (self.period_frames * 2).min(self.buffer_frames);
        if self.started_at.is_none() && self.written_since_start >= start_threshold as u64 {
            self.started_at = Some(Instant::now());
        }
        let peak = buf.iter().map(|&s| s.saturating_abs()).max().unwrap_or(0);
        if let Ok(mut g) = self.writes.lock() {
            g.push(RecordedWrite { frames, peak });
        }
        Ok(frames)
    }

    fn delay_frames(&self) -> Option<isize> {
        Some(self.queued_frames() as isize)
    }

    fn drop_and_prepare(&mut self) {
        self.started_at = None;
        self.written_since_start = 0;
        if let Ok(mut d) = self.drops.lock() {
            *d = d.saturating_add(1);
        }
    }

    fn close(&mut self) {
        self.open = false;
        self.started_at = None;
        self.written_since_start = 0;
    }

    fn stream_info(&self) -> Option<AlsaStreamInfo> {
        self.open.then(|| AlsaStreamInfo {
            device: "hw:0,0".into(),
            rate_hz: MIXER_RATE_HZ,
            channels: 2,
            period_frames: self.period_frames,
            buffer_frames: self.buffer_frames,
        })
    }
}

struct NoopCb;
impl MixerCallbacks for NoopCb {
    fn on_alt_audio_state(&self, _active: bool) {}
    fn on_nav_split_state(&self, _active: bool) {}
    fn on_audio_error(&self, _msg: &str) {}
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !pred() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(pred(), "timed out waiting for mixer worker condition");
}

#[test]
fn alt_prompt_cold_dma_suction_without_silence_prime_reproduces_single_underrun_on_25ms_jitter() {
    // Pure deterministic MixerCore reproduction of OpenMZD/cprxd#8 without cold-DMA silence
    // priming: 6 non-blocking 10 ms writes into an empty 60 ms ALSA DMA ring plus 1 in-flight
    // period_buf immediately drain 70 ms out of AltPrompt's 80 ms prefill. A single 25 ms Wi-Fi
    // jitter hiccup then triggers alt_underruns = 1; after re-priming on the now-full DMA ring,
    // identical jitter causes 0 further underruns (explaining consistent alt_underruns=1).
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt_20ms = stereo_tone(PERIOD_FRAMES * 2, 6_000, 6_000);

    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    for i in 0..4u64 {
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 1_000 + i * 20);
    }
    assert!(m.has_drainable_audio());

    // Simulate unprimed cold ALSA open: 7 immediate pops (60 ms DMA + 10 ms in-flight) at t=1060.
    for _ in 0..7 {
        let (had, _) = m.mix_period(&mut out, 1_060);
        assert!(had);
    }
    assert_eq!(m.alt.len_frames(), PERIOD_FRAMES);

    // Period 8 at t=1070 drains the last 10 ms; packet #5 suffers 25 ms Wi-Fi jitter (due 1080,
    // arrives 1105), so period 9 at t=1080 starves -> alt_underruns = 1.
    let (had8, _) = m.mix_period(&mut out, 1_070);
    assert!(had8);
    let (had9, _) = m.mix_period(&mut out, 1_080);
    assert!(!had9);
    assert_eq!(m.alt_underrun_count(), 1);

    // Re-prefill 4 packets on the now-warm (real-time paced) sink: subsequent 40 ms jitter never
    // starves again, so alt_underruns stays pinned at exactly 1.
    for i in 0..4u64 {
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 1_105 + i * 20);
    }
    assert!(m.has_drainable_audio());
    for step in 0..6u64 {
        let (had, _) = m.mix_period(&mut out, 1_165 + step * 10);
        assert!(had);
    }
    assert_eq!(m.alt_underrun_count(), 1);
}

fn sleep_until_ms(origin: Instant, offset_ms: u64) {
    let target = origin + Duration::from_millis(offset_ms);
    if let Some(rem) = target.checked_duration_since(Instant::now()) {
        thread::sleep(rem);
    }
}

#[test]
fn mixer_worker_cold_alsa_silence_prime_prevents_alt_prompt_underrun_under_25ms_jitter() {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let drops = Arc::new(Mutex::new(0u32));
    let stop = Arc::new(AtomicBool::new(false));
    let mixer = AudioMixerHandle::spawn(
        false,
        DmaBufferedMockSink::new(
            2_880,
            PERIOD_FRAMES,
            Arc::clone(&writes),
            Arc::clone(&drops),
        ),
        Arc::new(NoopCb),
        Arc::clone(&stop),
    );

    let pkt_20ms = stereo_tone(PERIOD_FRAMES * 2, 7_000, 7_000);
    mixer.on_stream_opened(MixerLane::AltPrompt);

    // Feed 14 packets (280 ms) anchored to a drift-free 20 ms clock with two realistic Wi-Fi
    // jitter bursts (+25 ms delay on packet #5 and +30 ms delay on packet #9, then catch-up).
    let t0 = Instant::now();
    let schedule_ms: [u64; 14] = [
        0, 20, 40, 60, 80, 125, 126, 140, 160, 210, 211, 220, 240, 260,
    ];
    for &offset_ms in &schedule_ms {
        sleep_until_ms(t0, offset_ms);
        mixer.push_pcm(MixerLane::AltPrompt, &pkt_20ms);
    }
    sleep_until_ms(t0, 280);
    mixer.on_stream_closed(MixerLane::AltPrompt);

    // Wait for all 28 audio periods (280 ms) to drain through the 60 ms DMA sink.
    wait_until(Duration::from_millis(800), || {
        let g = writes.lock().unwrap();
        g.iter().filter(|w| w.peak == 7_000).count() >= 28
    });

    let recorded = writes.lock().unwrap().clone();
    assert!(recorded.iter().all(|w| w.frames == PERIOD_FRAMES));
    let first_tone_idx = recorded
        .iter()
        .position(|w| w.peak == 7_000)
        .expect("expected AltPrompt audio periods");
    assert_eq!(
        first_tone_idx, 6,
        "cold 60 ms ALSA DMA ring must be pre-primed with exactly 6 silence periods before first AltPrompt pop: {recorded:?}"
    );
    assert!(
        recorded[..first_tone_idx].iter().all(|w| w.peak == 0),
        "leading cold-DMA pre-prime periods must be exact silence"
    );
    assert_eq!(
        mixer.alt_underrun_count(),
        0,
        "cold ALSA silence pre-prime must preserve AltPrompt 70-80 ms cushion through 25-30 ms jitter"
    );
    assert!(
        mixer.ring_stats().alt_max_ms >= 70,
        "expected preserved AltPrompt depth >= 70 ms, got {} ms",
        mixer.ring_stats().alt_max_ms
    );

    // Trigger flush_media -> drop_and_prepare() (empties DMA while sink stays open) and verify a
    // second AltPrompt maintains 0 underruns under 25 ms jitter.
    mixer.flush();
    wait_until(Duration::from_millis(300), || *drops.lock().unwrap() >= 1);
    let baseline_writes = writes.lock().unwrap().len();

    mixer.on_stream_opened(MixerLane::AltPrompt);
    let t1 = Instant::now();
    let schedule2_ms: [u64; 10] = [0, 20, 40, 60, 80, 125, 126, 140, 160, 180];
    for &offset_ms in &schedule2_ms {
        sleep_until_ms(t1, offset_ms);
        mixer.push_pcm(MixerLane::AltPrompt, &pkt_20ms);
    }
    sleep_until_ms(t1, 200);
    mixer.on_stream_closed(MixerLane::AltPrompt);

    wait_until(Duration::from_millis(800), || {
        let g = writes.lock().unwrap();
        g[baseline_writes..]
            .iter()
            .filter(|w| w.peak == 7_000)
            .count()
            >= 20
    });
    assert_eq!(mixer.alt_underrun_count(), 0);

    stop.store(true, Ordering::Release);
    mixer.signal_wake();
}

#[test]
fn mixer_worker_caps_cold_dma_silence_prime_at_max_ceiling() {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let drops = Arc::new(Mutex::new(0u32));
    let stop = Arc::new(AtomicBool::new(false));
    // Oversized Stage 3 fallback DMA buffer (200 ms = 9,600 frames) must cap silence pre-prime
    // strictly at MAX_COLD_DMA_PRIME_FRAMES (100 ms = 4,800 frames = 10 periods).
    let mixer = AudioMixerHandle::spawn(
        false,
        DmaBufferedMockSink::new(
            9_600,
            PERIOD_FRAMES,
            Arc::clone(&writes),
            Arc::clone(&drops),
        ),
        Arc::new(NoopCb),
        Arc::clone(&stop),
    );

    mixer.on_stream_opened(MixerLane::AltPrompt);
    let full_prefill = stereo_tone(ALT_PREFILL_FRAMES, 6_500, 6_500);
    mixer.push_pcm(MixerLane::AltPrompt, &full_prefill);
    mixer.on_stream_closed(MixerLane::AltPrompt);

    wait_until(Duration::from_millis(500), || {
        writes.lock().unwrap().iter().any(|w| w.peak == 6_500)
    });
    let recorded = writes.lock().unwrap().clone();
    let first_tone_idx = recorded
        .iter()
        .position(|w| w.peak == 6_500)
        .expect("expected AltPrompt tone");
    assert_eq!(
        first_tone_idx,
        MAX_COLD_DMA_PRIME_FRAMES / PERIOD_FRAMES,
        "oversized DMA buffer must cap silence pre-prime at MAX_COLD_DMA_PRIME_FRAMES: {recorded:?}"
    );
    assert!(recorded[..first_tone_idx].iter().all(|w| w.peak == 0));

    stop.store(true, Ordering::Release);
    mixer.signal_wake();
}

#[test]
fn mixer_worker_voice_bypasses_cold_dma_silence_prime_for_instant_attack() {
    let writes = Arc::new(Mutex::new(Vec::new()));
    let drops = Arc::new(Mutex::new(0u32));
    let stop = Arc::new(AtomicBool::new(false));
    let mixer = AudioMixerHandle::spawn(
        false,
        DmaBufferedMockSink::new(
            2_880,
            PERIOD_FRAMES,
            Arc::clone(&writes),
            Arc::clone(&drops),
        ),
        Arc::new(NoopCb),
        Arc::clone(&stop),
    );

    // Push a 20 ms Siri/Voice chime onto a cold closed ALSA sink: must bypass silence pre-prime
    // completely so frame 0 of write #0 carries Voice PCM with 0 ms extra latency.
    mixer.on_stream_opened(MixerLane::Voice);
    let voice_chime = stereo_tone(PERIOD_FRAMES * 2, 5_000, 5_000);
    mixer.push_pcm(MixerLane::Voice, &voice_chime);

    wait_until(Duration::from_millis(300), || {
        writes.lock().unwrap().len() >= 2
    });
    let recorded = writes.lock().unwrap().clone();
    assert!(recorded.iter().all(|w| w.frames == PERIOD_FRAMES));
    assert_eq!(
        recorded[0].peak, 5_000,
        "Voice must bypass cold-DMA silence pre-prime (0 silence periods before first Voice write): {recorded:?}"
    );
    assert_eq!(recorded[1].peak, 5_000);

    stop.store(true, Ordering::Release);
    mixer.signal_wake();
}

#[test]
fn alt_prompt_forced_flush_late_packet_and_back_to_back_reopen_do_not_count_spurious_underruns() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt_20ms = stereo_tone(PERIOD_FRAMES * 2, 4_500, 4_500);

    // 1) Short chime (< 80 ms) auto-flushes after 80 ms quiet (`forced_flush = true`); a late
    //    20 ms packet arrives mid-drain (total still < 80 ms prefill) and finishes draining cleanly
    //    with 0 underruns.
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 1_000);
    let (had_flush, _) = m.mix_period(&mut out, 1_080);
    assert!(had_flush);
    // 10 ms remains; push another 20 ms -> 30 ms total (< 80 ms prefill).
    m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 1_085);
    for step in 0..4u64 {
        let _ = m.mix_period(&mut out, 1_090 + step * 10);
    }
    assert_eq!(
        m.alt_underrun_count(),
        0,
        "late packet below ALT_PREFILL_FRAMES during forced short-chime flush must not count as underrun"
    );
    m.on_stream_closed(MixerLane::AltPrompt, 1_150);

    // 2) Back-to-back AltPrompt reopen: stream #1 closes with 40 ms buffered tail; stream #2 opens
    //    10 ms later before stream #1's tail finishes and before stream #2's first packet arrives.
    //    Stream #1's tail plays out completely with 0 spurious underruns.
    m.on_stream_opened(MixerLane::AltPrompt, 2_000);
    for i in 0..4u64 {
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_000 + i * 20);
    }
    // Drain 40 ms (40 ms tail still primed).
    for step in 0..4u64 {
        let (had, _) = m.mix_period(&mut out, 2_060 + step * 10);
        assert!(had);
    }
    m.on_stream_closed(MixerLane::AltPrompt, 2_100);
    let (had_t1, _) = m.mix_period(&mut out, 2_110);
    assert!(had_t1);

    // Stream #2 opens while 30 ms of stream #1's tail is still draining.
    m.on_stream_opened(MixerLane::AltPrompt, 2_115);
    for step in 0..4u64 {
        let _ = m.mix_period(&mut out, 2_120 + step * 10);
    }
    assert_eq!(
        m.alt_underrun_count(),
        0,
        "draining prior closed AltPrompt tail after immediate reopen must not trigger spurious underrun"
    );

    // Once stream #2 fills to >= ALT_PREFILL_FRAMES, real mid-stream starvation still counts!
    for i in 0..4u64 {
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_200 + i * 20);
    }
    for step in 0..9u64 {
        let _ = m.mix_period(&mut out, 2_260 + step * 10);
    }
    assert_eq!(m.alt_underrun_count(), 1);
}
