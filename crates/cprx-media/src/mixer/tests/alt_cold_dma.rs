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

#[test]
fn alt_prompt_concurrent_reopen_preserves_flush_guard_and_steady_stream_rearms_underruns() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt_20ms = stereo_tone(PERIOD_FRAMES * 2, 4_200, 4_200);

    // 1) Concurrent 1 -> 2 AltPrompt open while an intentional short-chime flush is active must
    //    NOT clobber the flush guard or trigger a spurious underrun when the chime finishes.
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 1_000);
    let (had_flush, _) = m.mix_period(&mut out, 1_080);
    assert!(had_flush);
    // Second concurrent AltPrompt (e.g. stream_type 101 + 100 alert) opens mid-drain.
    m.on_stream_opened(MixerLane::AltPrompt, 1_085);
    for step in 0..3u64 {
        let _ = m.mix_period(&mut out, 1_090 + step * 10);
    }
    assert_eq!(
        m.alt_underrun_count(),
        0,
        "concurrent 1 -> 2 AltPrompt open must preserve active short-chime flush guard"
    );
    m.on_stream_closed(MixerLane::AltPrompt, 1_120);
    m.on_stream_closed(MixerLane::AltPrompt, 1_120);

    // 2) Steady multi-packet prompt arriving 1:1 after an 80 ms short-chime flush (where
    //    instantaneous depth stays ~10-30 ms < 80 ms!) must clear the flush guard once cumulative
    //    pushed frames reach ALT_PREFILL_FRAMES, so subsequent real starvation counts underrun=1.
    m.on_stream_opened(MixerLane::AltPrompt, 2_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_000);
    let (had0, _) = m.mix_period(&mut out, 2_080); // auto-flush seeds acc = 960 (20 ms)
    assert!(had0);
    // Drain 1:1 with 3 more 20 ms packets (instantaneous depth never exceeds 30 ms < 80 ms,
    // while cumulative frames reaches 4 * 960 = 3_840 = ALT_PREFILL_FRAMES).
    for i in 0..3u64 {
        let t = 2_090 + i * 20;
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, t);
        assert!(m.alt.len_frames() < ALT_PREFILL_FRAMES);
        let (h1, _) = m.mix_period(&mut out, t);
        let (h2, _) = m.mix_period(&mut out, t + 10);
        assert!(h1 && h2);
    }
    // Now starve while stream remains open: must count real mid-stream underrun = 1!
    for step in 0..3u64 {
        let _ = m.mix_period(&mut out, 2_160 + step * 10);
    }
    assert_eq!(
        m.alt_underrun_count(),
        1,
        "steady multi-packet prompt after short-chime flush must re-arm underrun detection"
    );
    m.on_stream_closed(MixerLane::AltPrompt, 2_200);

    // 3) Same 1:1 steady prompt after 0 -> 1 reopen onto a still-draining prior closed tail.
    m.on_stream_opened(MixerLane::AltPrompt, 3_000);
    for i in 0..4u64 {
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 3_000 + i * 20);
    }
    for step in 0..5u64 {
        let _ = m.mix_period(&mut out, 3_060 + step * 10);
    }
    // 30 ms tail left; close and immediately reopen 0 -> 1 (arms guard at acc=0).
    m.on_stream_closed(MixerLane::AltPrompt, 3_110);
    m.on_stream_opened(MixerLane::AltPrompt, 3_115);
    // Feed 4 packets draining 1:1 (depth stays 30-50 ms < 80 ms, cumulative new frames = 3_840).
    for i in 0..4u64 {
        let t = 3_120 + i * 20;
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, t);
        assert!(m.alt.len_frames() < ALT_PREFILL_FRAMES);
        let (h1, _) = m.mix_period(&mut out, t);
        let (h2, _) = m.mix_period(&mut out, t + 10);
        assert!(h1 && h2);
    }
    // Starve -> must increment alt_underrun_count 1 -> 2!
    for step in 0..5u64 {
        let _ = m.mix_period(&mut out, 3_210 + step * 10);
    }
    assert_eq!(
        m.alt_underrun_count(),
        2,
        "steady multi-packet prompt after reopen over prior tail must re-arm underrun detection"
    );
}

#[test]
fn mixer_worker_alsa_open_failure_still_advances_drain_and_clears_alt_audio_state() {
    struct FailingOpenSink {
        open_attempts: Arc<Mutex<u32>>,
    }
    impl StereoPlaybackSink for FailingOpenSink {
        fn ensure_open(&mut self) -> std::io::Result<()> {
            *self.open_attempts.lock().unwrap() += 1;
            Err(std::io::Error::from_raw_os_error(libc::EBUSY))
        }
        fn is_open(&self) -> bool {
            false
        }
        fn write_frames(&mut self, _buf: &[i16]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(libc::EBUSY))
        }
        fn delay_frames(&self) -> Option<isize> {
            None
        }
        fn drop_and_prepare(&mut self) {}
        fn close(&mut self) {}
    }

    struct EdgeRecorder {
        alt_edges: Mutex<Vec<bool>>,
        errors: Mutex<Vec<String>>,
    }
    impl MixerCallbacks for EdgeRecorder {
        fn on_alt_audio_state(&self, active: bool) {
            self.alt_edges.lock().unwrap().push(active);
        }
        fn on_nav_split_state(&self, _active: bool) {}
        fn on_audio_error(&self, msg: &str) {
            self.errors.lock().unwrap().push(msg.to_owned());
        }
    }

    let open_attempts = Arc::new(Mutex::new(0u32));
    let cb = Arc::new(EdgeRecorder {
        alt_edges: Mutex::new(Vec::new()),
        errors: Mutex::new(Vec::new()),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mixer = AudioMixerHandle::spawn(
        false,
        FailingOpenSink {
            open_attempts: Arc::clone(&open_attempts),
        },
        Arc::clone(&cb) as Arc<dyn MixerCallbacks>,
        Arc::clone(&stop),
    );

    // Open AltPrompt, push 80 ms (8 periods) and close while ALSA ensure_open() always fails EBUSY.
    // Even without ALSA, MixerWorker must keep running mix_period() fail-soft so the ring drains,
    // AltAudioState transitions true -> false, and the worker parks idle instead of wedging forever!
    mixer.on_stream_opened(MixerLane::AltPrompt);
    let prompt_80ms = stereo_tone(ALT_PREFILL_FRAMES, 6_000, 6_000);
    mixer.push_pcm(MixerLane::AltPrompt, &prompt_80ms);
    mixer.on_stream_closed(MixerLane::AltPrompt);

    wait_until(Duration::from_millis(800), || {
        let edges = cb.alt_edges.lock().unwrap();
        edges.len() >= 2 && edges.last() == Some(&false)
    });
    assert_eq!(*cb.alt_edges.lock().unwrap(), vec![true, false]);
    assert_eq!(
        cb.errors.lock().unwrap().len(),
        1,
        "repeated ALSA open errors must log once cleanly"
    );
    assert!(*open_attempts.lock().unwrap() >= 8);

    // Verify worker actually parked idle (does not keep hammering ensure_open once drained).
    let attempts_after_drain = *open_attempts.lock().unwrap();
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        *open_attempts.lock().unwrap(),
        attempts_after_drain,
        "worker must park idle once AltPrompt drained under ALSA EBUSY"
    );

    stop.store(true, Ordering::Release);
    mixer.signal_wake();
}

struct TargetedXrunDmaSink {
    inner: DmaBufferedMockSink,
    inject_at_write: Arc<Mutex<Option<usize>>>,
    write_count: usize,
    pending_xrun: u32,
}

impl StereoPlaybackSink for TargetedXrunDmaSink {
    fn ensure_open(&mut self) -> std::io::Result<()> {
        self.inner.ensure_open()
    }
    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
    fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
        let cur = self.write_count;
        self.write_count += 1;
        let hit = {
            let mut g = self.inject_at_write.lock().unwrap();
            if *g == Some(cur) {
                *g = None;
                true
            } else {
                false
            }
        };
        if hit {
            // Model real ALSA EPIPE recovery: prepare() empties the DMA ring, then writes
            // only this single 480-frame period.
            self.inner.started_at = None;
            self.inner.written_since_start = 0;
            self.pending_xrun = self.pending_xrun.saturating_add(1);
        }
        self.inner.write_frames(buf)
    }
    fn delay_frames(&self) -> Option<isize> {
        self.inner.delay_frames()
    }
    fn drop_and_prepare(&mut self) {
        self.inner.drop_and_prepare();
    }
    fn close(&mut self) {
        self.inner.close();
    }
    fn stream_info(&self) -> Option<AlsaStreamInfo> {
        self.inner.stream_info()
    }
    fn take_xrun_count(&mut self) -> u32 {
        std::mem::take(&mut self.pending_xrun)
    }
}

#[test]
fn mixer_worker_idle_silence_xrun_resets_dma_state_and_reprimes_before_next_alt_prompt() {
    // 1) Cold AltPrompt open with an XRUN injected on silence-prime write #2 (index 1):
    //    ALSA EPIPE recovery empties DMA down to 1 period (480 frames), so prime_cold_dma_with_silence
    //    must write 7 total silence periods (not 6) to finish filling the 60 ms DMA ring before
    //    popping AltPrompt audio, preserving 0 underruns under 25 ms jitter!
    let writes = Arc::new(Mutex::new(Vec::new()));
    let drops = Arc::new(Mutex::new(0u32));
    let inject_xrun_at_write = Arc::new(Mutex::new(Some(1usize)));
    let stop = Arc::new(AtomicBool::new(false));

    let mixer = AudioMixerHandle::spawn(
        false,
        TargetedXrunDmaSink {
            inner: DmaBufferedMockSink::new(
                2_880,
                PERIOD_FRAMES,
                Arc::clone(&writes),
                Arc::clone(&drops),
            ),
            inject_at_write: Arc::clone(&inject_xrun_at_write),
            write_count: 0,
            pending_xrun: 0,
        },
        Arc::new(NoopCb),
        Arc::clone(&stop),
    );

    let pkt_20ms = stereo_tone(PERIOD_FRAMES * 2, 7_500, 7_500);
    mixer.on_stream_opened(MixerLane::AltPrompt);
    let t0 = Instant::now();
    let schedule_ms: [u64; 10] = [0, 20, 40, 60, 80, 125, 126, 140, 160, 180];
    for &offset_ms in &schedule_ms {
        sleep_until_ms(t0, offset_ms);
        mixer.push_pcm(MixerLane::AltPrompt, &pkt_20ms);
    }
    sleep_until_ms(t0, 200);
    mixer.on_stream_closed(MixerLane::AltPrompt);

    wait_until(Duration::from_millis(800), || {
        writes
            .lock()
            .unwrap()
            .iter()
            .filter(|w| w.peak == 7_500)
            .count()
            >= 20
    });
    let first_tone_idx = writes
        .lock()
        .unwrap()
        .iter()
        .position(|w| w.peak == 7_500)
        .expect("expected AltPrompt audio");
    assert_eq!(
        first_tone_idx, 7,
        "mid-prime XRUN on write #2 must top up 5 more silence periods (7 total) before AltPrompt"
    );
    assert_eq!(mixer.xrun_count(), 1);
    assert_eq!(mixer.alt_underrun_count(), 0);

    // 2) Now sink is open in the 1.5 s idle-silence keep-warm window: inject an XRUN during an
    //    idle-silence write (resetting dma_primed=false & dma_filled_frames=480) and immediately
    //    push a primed AltPrompt stream; DMA must re-prime with 0 underruns under 25 ms jitter.
    wait_until(Duration::from_millis(300), || {
        writes.lock().unwrap().last().is_some_and(|w| w.peak == 0)
    });
    let idle_target = writes.lock().unwrap().len() + 1;
    *inject_xrun_at_write.lock().unwrap() = Some(idle_target);
    wait_until(Duration::from_millis(300), || mixer.xrun_count() >= 2);
    let baseline = writes.lock().unwrap().len();

    mixer.on_stream_opened(MixerLane::AltPrompt);
    let burst_80ms = stereo_tone(ALT_PREFILL_FRAMES, 7_800, 7_800);
    mixer.push_pcm(MixerLane::AltPrompt, &burst_80ms);
    let t1 = Instant::now();
    let tail_ms: [u64; 6] = [20, 65, 66, 80, 100, 120];
    for &offset_ms in &tail_ms {
        sleep_until_ms(t1, offset_ms);
        mixer.push_pcm(MixerLane::AltPrompt, &pkt_20ms);
    }
    sleep_until_ms(t1, 140);
    mixer.on_stream_closed(MixerLane::AltPrompt);

    wait_until(Duration::from_millis(800), || {
        writes.lock().unwrap()[baseline..]
            .iter()
            .filter(|w| w.peak >= 7_500)
            .count()
            >= 20
    });
    assert_eq!(
        mixer.alt_underrun_count(),
        0,
        "idle-silence XRUN must reset DMA prime state so next AltPrompt suffers 0 underruns"
    );

    stop.store(true, Ordering::Release);
    mixer.signal_wake();
}
