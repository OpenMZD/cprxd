// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for cold ALSA DMA burst suction on `AltPrompt` (OpenMZD/cprxd#8),
//! `Voice` 0 ms instant-attack bypass, ALSA error/XRUN transitions, and `AltFlushGuard`.

use super::super::*;
use crate::alsa::{AlsaStreamInfo, StereoPlaybackSink};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const JITTER_10: [u64; 10] = [0, 20, 40, 60, 80, 125, 126, 140, 160, 180];
const JITTER_14: [u64; 14] = [
    0, 20, 40, 60, 80, 125, 126, 140, 160, 210, 211, 220, 240, 260,
];

#[derive(Default)]
struct ProbeState {
    peaks: Vec<i16>,
    drops: u32,
    open_attempts: u32,
    inject_xrun_at: Option<usize>,
    alt_edges: Vec<bool>,
    errors: u32,
}

#[derive(Default)]
struct Probe(Mutex<ProbeState>);

impl Probe {
    fn lock(&self) -> MutexGuard<'_, ProbeState> {
        self.0.lock().unwrap()
    }
}

impl MixerCallbacks for Probe {
    fn on_alt_audio_state(&self, active: bool, _wait_ms: u64) {
        self.lock().alt_edges.push(active);
    }
    fn on_nav_split_state(&self, _active: bool) {}
    fn on_audio_error(&self, _msg: &str) {
        self.lock().errors += 1;
    }
}

/// Mock kernel ALSA DMA ring (`buf_frames` non-blocking fill, then 48 kHz pacing)
/// with optional `EBUSY` open failure and targeted XRUN injection.
struct TestDmaSink {
    buf_frames: usize,
    fail_open: bool,
    open: bool,
    started_at: Option<Instant>,
    written: u64,
    pending_xrun: u32,
    probe: Arc<Probe>,
}

impl TestDmaSink {
    fn drained(&self) -> u64 {
        self.started_at.map_or(0, |t0| {
            ((t0.elapsed().as_micros() * u128::from(MIXER_RATE_HZ)) / 1_000_000) as u64
        })
    }
    fn queued(&self) -> usize {
        self.written.saturating_sub(self.drained()) as usize
    }
}

impl StereoPlaybackSink for TestDmaSink {
    fn ensure_open(&mut self) -> std::io::Result<()> {
        self.probe.lock().open_attempts += 1;
        if self.fail_open {
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        self.open = true;
        Ok(())
    }
    fn is_open(&self) -> bool {
        self.open
    }
    fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
        if self.fail_open {
            return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
        }
        self.open = true;
        let frames = buf.len() / 2;
        assert_eq!(frames, PERIOD_FRAMES);
        {
            let mut p = self.probe.lock();
            if p.inject_xrun_at == Some(p.peaks.len()) {
                p.inject_xrun_at = None;
                (self.started_at, self.written) = (None, 0);
                self.pending_xrun += 1;
            }
        }
        while self.queued() + frames > self.buf_frames {
            let ms = ((self.queued() + frames - self.buf_frames) as u64 * 1_000
                / u64::from(MIXER_RATE_HZ))
            .max(1);
            thread::sleep(Duration::from_millis(ms));
        }
        if self.started_at.is_some() && self.drained() > self.written {
            (self.started_at, self.written) = (Some(Instant::now()), 0);
        }
        self.written += frames as u64;
        if self.started_at.is_none()
            && self.written >= (PERIOD_FRAMES * 2).min(self.buf_frames) as u64
        {
            self.started_at = Some(Instant::now());
        }
        let peak = buf.iter().map(|&s| s.saturating_abs()).max().unwrap_or(0);
        self.probe.lock().peaks.push(peak);
        Ok(frames)
    }
    fn delay_frames(&self) -> Option<isize> {
        Some(self.queued() as isize)
    }
    fn drop_and_prepare(&mut self) {
        (self.started_at, self.written) = (None, 0);
        self.probe.lock().drops += 1;
    }
    fn close(&mut self) {
        (self.open, self.started_at, self.written) = (false, None, 0);
    }
    fn stream_info(&self) -> Option<AlsaStreamInfo> {
        self.open.then(|| AlsaStreamInfo {
            device: "hw:0,0".into(),
            rate_hz: MIXER_RATE_HZ,
            channels: 2,
            period_frames: PERIOD_FRAMES,
            buffer_frames: self.buf_frames,
        })
    }
    fn take_xrun_count(&mut self) -> u32 {
        std::mem::take(&mut self.pending_xrun)
    }
}

struct TestMixer {
    h: AudioMixerHandle,
    probe: Arc<Probe>,
    stop: Arc<AtomicBool>,
}

impl TestMixer {
    fn spawn(buf_frames: usize, fail_open: bool) -> Self {
        let (probe, stop) = (Arc::<Probe>::default(), Arc::new(AtomicBool::new(false)));
        let sink = TestDmaSink {
            buf_frames,
            fail_open,
            open: false,
            started_at: None,
            written: 0,
            pending_xrun: 0,
            probe: Arc::clone(&probe),
        };
        let h = AudioMixerHandle::spawn(
            false,
            sink,
            Arc::clone(&probe) as Arc<dyn MixerCallbacks>,
            Arc::clone(&stop),
        );
        Self { h, probe, stop }
    }

    fn run_alt(&self, amp: i16, offsets: &[u64], prefill_amp: Option<i16>) {
        let base = self.probe.lock().peaks.len();
        let pkt = vec![amp; PERIOD_FRAMES * 4];
        self.h.on_stream_opened(MixerLane::AltPrompt);
        if let Some(a) = prefill_amp {
            self.h
                .push_pcm(MixerLane::AltPrompt, &vec![a; ALT_PREFILL_FRAMES * 2]);
        }
        let t0 = Instant::now();
        for &ms in offsets {
            sleep_until(t0, ms);
            self.h.push_pcm(MixerLane::AltPrompt, &pkt);
        }
        if let Some(&last) = offsets.last() {
            sleep_until(t0, last + 20);
        }
        self.h.on_stream_closed(MixerLane::AltPrompt);
        let min_peak = prefill_amp.map_or(amp, |a| a.min(amp));
        let want = offsets.len() * 2
            + usize::from(prefill_amp.is_some()) * (ALT_PREFILL_FRAMES / PERIOD_FRAMES);
        wait_until(800, || {
            self.probe.lock().peaks[base..]
                .iter()
                .filter(|&&p| p >= min_peak)
                .count()
                >= want
        });
    }
}

impl Drop for TestMixer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.h.signal_wake();
    }
}

fn sleep_until(origin: Instant, offset_ms: u64) {
    if let Some(rem) =
        (origin + Duration::from_millis(offset_ms)).checked_duration_since(Instant::now())
    {
        thread::sleep(rem);
    }
}

fn wait_until(timeout_ms: u64, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while !pred() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(2));
    }
    assert!(pred(), "timed out waiting for mixer condition");
}

fn push_n(m: &mut MixerCore, pkt: &[i16], t0: u64, n: u64) {
    for i in 0..n {
        m.push_pcm(MixerLane::AltPrompt, pkt, t0 + i * 20);
    }
}

fn mix_n(
    m: &mut MixerCore,
    out: &mut [i16; PERIOD_FRAMES * 2],
    t0: u64,
    step: u64,
    n: u64,
) -> usize {
    (0..n)
        .filter(|&i| m.mix_period(out, t0 + i * step).0)
        .count()
}

fn steady_alt(m: &mut MixerCore, out: &mut [i16; PERIOD_FRAMES * 2], pkt: &[i16], t0: u64, n: u64) {
    for i in 0..n {
        let t = t0 + i * 20;
        m.push_pcm(MixerLane::AltPrompt, pkt, t);
        assert!(m.alt.len_frames() < ALT_PREFILL_FRAMES);
        assert_eq!(mix_n(m, out, t, 10, 2), 2);
    }
}

#[test]
fn cold_dma_suction_repro_silence_prime_fix_and_ceiling() {
    // 1) MixerCore repro without cold-DMA prime: 7 instant pops drain 70/80 ms -> 25 ms jitter
    //    hits alt_underruns = 1, then stays 1 after re-priming on warm sink.
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt = vec![6_000i16; PERIOD_FRAMES * 4];
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    push_n(&mut m, &pkt, 1_000, 4);
    assert!(m.has_drainable_audio());
    assert_eq!(mix_n(&mut m, &mut out, 1_060, 0, 7), 7);
    assert_eq!(m.alt.len_frames(), PERIOD_FRAMES);
    assert!(m.mix_period(&mut out, 1_070).0 && !m.mix_period(&mut out, 1_080).0);
    assert_eq!(m.alt_underrun_count(), 1);
    push_n(&mut m, &pkt, 1_105, 4);
    assert!(m.has_drainable_audio());
    assert_eq!(mix_n(&mut m, &mut out, 1_165, 10, 6), 6);
    assert_eq!(m.alt_underrun_count(), 1);

    // 2) Live MixerWorker + 60 ms DMA: 6 silence periods, >= 70 ms cushion, 0 underruns across
    //    25-30 ms jitter on cold open and after flush() drop_and_prepare().
    let tm = TestMixer::spawn(2_880, false);
    tm.run_alt(7_000, &JITTER_14, None);
    let peaks = tm.probe.lock().peaks.clone();
    assert_eq!(peaks.iter().position(|&p| p == 7_000), Some(6));
    assert!(peaks[..6].iter().all(|&p| p == 0));
    assert_eq!(tm.h.alt_underrun_count(), 0);
    assert!(tm.h.ring_stats().alt_max_ms >= 70);

    tm.h.flush();
    wait_until(300, || tm.probe.lock().drops >= 1);
    tm.run_alt(7_000, &JITTER_10, None);
    assert_eq!(tm.h.alt_underrun_count(), 0);

    // 3) Oversized fallback DMA (9,600 frames) caps silence prime at MAX_COLD_DMA_PRIME_FRAMES.
    let cap = TestMixer::spawn(9_600, false);
    cap.run_alt(6_500, &[], Some(6_500));
    let cp = cap.probe.lock().peaks.clone();
    let ci = MAX_COLD_DMA_PRIME_FRAMES / PERIOD_FRAMES;
    assert_eq!(cp.iter().position(|&p| p == 6_500), Some(ci));
    assert!(cp[..ci].iter().all(|&p| p == 0));
}

#[test]
fn voice_bypass_alsa_ebusy_and_xrun_dma_reprime() {
    // 1) Voice bypasses silence prime (0 leading silence periods).
    let vm = TestMixer::spawn(2_880, false);
    vm.h.on_stream_opened(MixerLane::Voice);
    vm.h.push_pcm(MixerLane::Voice, &vec![5_000i16; PERIOD_FRAMES * 4]);
    wait_until(300, || vm.probe.lock().peaks.len() >= 2);
    assert_eq!(&vm.probe.lock().peaks[..2], &[5_000, 5_000]);

    // 2) ALSA EBUSY still drains fail-soft, clears AltAudioState true -> false, and parks idle.
    let em = TestMixer::spawn(2_880, true);
    em.h.on_stream_opened(MixerLane::AltPrompt);
    em.h.push_pcm(
        MixerLane::AltPrompt,
        &vec![6_000i16; ALT_PREFILL_FRAMES * 2],
    );
    em.h.on_stream_closed(MixerLane::AltPrompt);
    wait_until(800, || em.probe.lock().alt_edges.last() == Some(&false));
    assert_eq!(em.probe.lock().alt_edges, [true, false]);
    assert_eq!(em.probe.lock().errors, 1);
    let attempts = em.probe.lock().open_attempts;
    assert!(attempts >= 8);
    thread::sleep(Duration::from_millis(80));
    assert_eq!(em.probe.lock().open_attempts, attempts);

    // 3) Mid-prime XRUN tops up to 7 silence periods; idle-silence XRUN resets & re-primes DMA.
    let xm = TestMixer::spawn(2_880, false);
    xm.probe.lock().inject_xrun_at = Some(1);
    xm.run_alt(7_500, &JITTER_10, None);
    assert_eq!(
        xm.probe.lock().peaks.iter().position(|&p| p == 7_500),
        Some(7)
    );
    assert_eq!((xm.h.xrun_count(), xm.h.alt_underrun_count()), (1, 0));

    wait_until(300, || xm.probe.lock().peaks.last() == Some(&0));
    {
        let mut p = xm.probe.lock();
        p.inject_xrun_at = Some(p.peaks.len() + 1);
    }
    wait_until(300, || xm.h.xrun_count() >= 2);
    xm.run_alt(7_500, &[20, 65, 66, 80, 100, 120], Some(7_800));
    assert_eq!(xm.h.alt_underrun_count(), 0);
}

#[test]
fn alt_flush_guard_late_packet_concurrent_open_reopen_and_steady_rearm() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    let pkt = vec![4_500i16; PERIOD_FRAMES * 4];

    // 1) Late packet (< 80 ms) during short-chime auto-flush: 0 underruns.
    m.on_stream_opened(MixerLane::AltPrompt, 1_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 1_000);
    assert!(m.mix_period(&mut out, 1_080).0);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 1_085);
    mix_n(&mut m, &mut out, 1_090, 10, 4);
    assert_eq!(m.alt_underrun_count(), 0);
    m.on_stream_closed(MixerLane::AltPrompt, 1_150);

    // 2) Concurrent 1 -> 2 AltPrompt open preserves active short-chime flush guard.
    m.on_stream_opened(MixerLane::AltPrompt, 1_500);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 1_500);
    assert!(m.mix_period(&mut out, 1_580).0);
    m.on_stream_opened(MixerLane::AltPrompt, 1_585);
    mix_n(&mut m, &mut out, 1_590, 10, 3);
    assert_eq!(m.alt_underrun_count(), 0);
    m.on_stream_closed(MixerLane::AltPrompt, 1_630);
    m.on_stream_closed(MixerLane::AltPrompt, 1_630);

    // 3) Back-to-back 0 -> 1 reopen over draining tail: 0 spurious underruns, then real starvation = 1.
    m.on_stream_opened(MixerLane::AltPrompt, 2_000);
    push_n(&mut m, &pkt, 2_000, 4);
    assert_eq!(mix_n(&mut m, &mut out, 2_060, 10, 4), 4);
    m.on_stream_closed(MixerLane::AltPrompt, 2_100);
    assert!(m.mix_period(&mut out, 2_110).0);
    m.on_stream_opened(MixerLane::AltPrompt, 2_115);
    mix_n(&mut m, &mut out, 2_120, 10, 4);
    assert_eq!(m.alt_underrun_count(), 0);
    push_n(&mut m, &pkt, 2_200, 4);
    mix_n(&mut m, &mut out, 2_260, 10, 9);
    assert_eq!(m.alt_underrun_count(), 1);
    m.on_stream_closed(MixerLane::AltPrompt, 2_360);

    // 4) Steady 1:1 streams after short-chime flush AND after 0 -> 1 reopen both stay below
    //    80 ms yet clear AltFlushGuard via cumulative pushed frames.
    m.on_stream_opened(MixerLane::AltPrompt, 3_000);
    m.push_pcm(MixerLane::AltPrompt, &pkt, 3_000);
    assert!(m.mix_period(&mut out, 3_080).0);
    steady_alt(&mut m, &mut out, &pkt, 3_090, 3);
    mix_n(&mut m, &mut out, 3_160, 10, 3);
    assert_eq!(m.alt_underrun_count(), 2);
    m.on_stream_closed(MixerLane::AltPrompt, 3_200);

    m.on_stream_opened(MixerLane::AltPrompt, 4_000);
    push_n(&mut m, &pkt, 4_000, 4);
    mix_n(&mut m, &mut out, 4_060, 10, 5);
    m.on_stream_closed(MixerLane::AltPrompt, 4_110);
    m.on_stream_opened(MixerLane::AltPrompt, 4_115);
    steady_alt(&mut m, &mut out, &pkt, 4_120, 4);
    mix_n(&mut m, &mut out, 4_210, 10, 5);
    assert_eq!(m.alt_underrun_count(), 3);
}
