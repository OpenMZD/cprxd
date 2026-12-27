// SPDX-License-Identifier: GPL-3.0-or-later

use super::dsp::{C32, RealFft256};
use super::*;
use std::f32::consts::PI;
use std::sync::Arc;

/// Deterministic PRNG (xorshift32) for repeatable speech-like colored noise & DSP proof tests.
struct XorShift32(u32);
impl XorShift32 {
    fn next_f32(&mut self) -> f32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        // Uniform [-1.0, 1.0]
        ((x as f32) / (u32::MAX as f32)) * 2.0 - 1.0
    }
}

/// Generates speech-shaped band-limited colored excitation at `rate_hz` (`~300..3400 Hz`
/// voice envelope with syllable modulation) so AEC tests exercise realistic voice spectra.
fn synth_voice_signal(seed: u32, len: usize, rate_hz: f32, amp: f32) -> Vec<f32> {
    let mut rng = XorShift32(seed);
    let mut lp1 = 0.0f32;
    let mut lp2 = 0.0f32;
    let mut hp_x = 0.0f32;
    let mut hp_y = 0.0f32;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let t = (i as f32) / rate_hz;
        // Voiced formant-like harmonic carrier + colored fricative noise with syllable envelope
        let env = 0.55 + 0.45 * (2.0 * PI * 3.2 * t).sin().abs();
        let voiced = 0.35 * (2.0 * PI * 185.0 * t).sin()
            + 0.25 * (2.0 * PI * 540.0 * t).sin()
            + 0.15 * (2.0 * PI * 1_120.0 * t).sin();
        let white = rng.next_f32();
        lp1 = 0.65 * lp1 + 0.35 * white;
        lp2 = 0.55 * lp2 + 0.45 * lp1;
        let raw = env * (voiced + 1.3 * lp2);
        // ~250 Hz gentle high-pass
        let y = 0.92 * (hp_y + raw - hp_x);
        hp_x = raw;
        hp_y = y;
        out.push((y * amp).clamp(-0.95, 0.95));
    }
    out
}

/// Convolves `x` with a realistic multi-tap automotive cabin Room Impulse Response (`15–40 ms`
/// direct path + multiple reflections @ `16 kHz`).
fn apply_cabin_rir_16k(far: &[f32]) -> Vec<f32> {
    // Direct arrival at 22 ms (352 taps) + reflections at 26 ms, 31 ms, 36 ms, 42 ms, 51 ms
    const RIR_TAPS: &[(usize, f32)] = &[
        (352, 0.42),  // 22.0 ms direct speaker -> cabin mic
        (368, -0.18), // 23.0 ms windshield early reflection
        (416, 0.21),  // 26.0 ms dash reflection
        (496, -0.13), // 31.0 ms door glass reflection
        (576, 0.09),  // 36.0 ms headliner reflection
        (672, -0.06), // 42.0 ms rear cabin reflection
        (816, 0.035), // 51.0 ms late tail reflection
    ];
    let mut echo = vec![0.0f32; far.len()];
    for i in 0..far.len() {
        let mut acc = 0.0f32;
        for &(delay, gain) in RIR_TAPS {
            if i >= delay {
                acc += far[i - delay] * gain;
            }
        }
        echo[i] = acc;
    }
    echo
}

fn signal_energy_i16(xs: &[i16]) -> f64 {
    xs.iter().map(|&s| f64::from(s) * f64::from(s)).sum()
}

fn run_48k_chunks(
    aec: &mut TelephonyAec,
    mic_stereo: &[i16],
    ref_mono: &[i16],
    out: &mut Vec<i16>,
) {
    let frames = ref_mono.len();
    for chunk in 0..(frames / 480) {
        let off = chunk * 480;
        aec.process_48k_interleaved(
            &mic_stereo[off * 2..(off + 480) * 2],
            2,
            &ref_mono[off..off + 480],
            out,
        );
    }
}

#[test]
fn real_fft_256_roundtrips_to_machine_precision() {
    let fft = RealFft256::new();
    let mut rng = XorShift32(0xDEAD_BEEF);
    let mut time_in = [0.0f32; AEC_FFT_LEN];
    for s in &mut time_in {
        *s = rng.next_f32();
    }
    let mut freq = [C32::default(); AEC_HALF_BINS];
    let mut time_out = [0.0f32; AEC_FFT_LEN];
    fft.forward(&time_in, &mut freq);
    fft.inverse(&freq, &mut time_out);
    let max_err = time_in
        .iter()
        .zip(time_out.iter())
        .map(|(a, b)| (a - b).abs())
        .fold(0.0f32, f32::max);
    assert!(
        max_err < 1.0e-5,
        "256-pt real FFT roundtrip error too high: {max_err}"
    );
}

#[test]
fn aec_ref_ring_wraparound_backlog_trim_and_inactive_noop() {
    let ring = Arc::new(AecRefRing::new());
    // Inactive ring ignores pushes with zero side effects
    ring.push_stereo_48k_if_active(&[1000i16; 960]);
    assert!(!ring.is_active());

    let guard = ring.try_activate().expect("first consumer must claim ring");
    assert!(ring.is_active());
    assert!(
        ring.try_activate().is_none(),
        "second overlapping consumer must fail cleanly"
    );

    // Push & pop > 2x ring capacity to verify wraparound across AEC_REF_RING_CAP
    let mut out = [0i16; 480];
    for blk in 0..40i16 {
        let val = blk.wrapping_mul(300);
        let stereo = [val; 480 * 2];
        ring.push_stereo_48k_if_active(&stereo);
        let got = ring.pop_48k_frame(&mut out);
        assert_eq!(got, 480);
        assert!(out.iter().all(|&s| s == val));
    }

    // Shortfall zero-fills cleanly when far-end is idle
    let got_empty = ring.pop_48k_frame(&mut out);
    assert_eq!(got_empty, 0);
    assert!(out.iter().all(|&s| s == 0));

    // Backlog > AEC_REF_MAX_BACKLOG (1,920) trims stale frames to keep delay bounded
    for blk in 0..6i16 {
        let mono = [blk + 1; 480];
        ring.push_mono_48k_if_active(&mono);
    }
    let got_trimmed = ring.pop_48k_frame(&mut out);
    assert_eq!(got_trimmed, 480);
    assert!(
        out.iter().all(|&s| s == 6),
        "expected newest frame 6 after backlog trim, got {}",
        out[0]
    );

    drop(guard);
    assert!(!ring.is_active());
    // Re-activation after drop succeeds and ignores prior state
    let _guard2 = ring.try_activate().expect("re-activate after drop");
}

#[test]
fn aec_achieves_ge_18db_erle_within_1s_on_cabin_rir_and_meets_cpu_budget() {
    let n_samples = 16_000 * 2; // 2.0 s @ 16 kHz
    let far = synth_voice_signal(0x1234_5678, n_samples, 16_000.0, 0.65);
    let echo = apply_cabin_rir_16k(&far);

    let mut aec = Box::new(TelephonyAec::new(16_000));
    let mut mic_i16 = vec![0i16; n_samples];
    let mut ref_i16 = vec![0i16; n_samples];
    let mut out_i16 = vec![0i16; n_samples];
    for i in 0..n_samples {
        mic_i16[i] = (echo[i] * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        ref_i16[i] = (far[i] * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
    }

    let t0 = std::time::Instant::now();
    for blk in 0..(n_samples / AEC_BLOCK_SIZE) {
        let off = blk * AEC_BLOCK_SIZE;
        let mic_arr: &[i16; AEC_BLOCK_SIZE] =
            mic_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
        let ref_arr: &[i16; AEC_BLOCK_SIZE] =
            ref_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
        let mut out_arr = [0i16; AEC_BLOCK_SIZE];
        aec.process_block_16k_i16(mic_arr, ref_arr, &mut out_arr);
        out_i16[off..off + AEC_BLOCK_SIZE].copy_from_slice(&out_arr);
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    let ms_per_10ms_frame = elapsed_ms / 200.0;

    // Measure ERLE on [0.75 s .. 1.00 s] (within <= 1.0 s of convergence!) and [1.0 s .. 2.0 s]
    let win1_start = 12_000; // 0.75 s
    let win1_end = 16_000; // 1.00 s
    let e_in_1s = signal_energy_i16(&mic_i16[win1_start..win1_end]);
    let e_out_1s = signal_energy_i16(&out_i16[win1_start..win1_end]).max(1.0);
    let erle_1s_db = 10.0 * (e_in_1s / e_out_1s).log10();

    let e_in_2s = signal_energy_i16(&mic_i16[16_000..32_000]);
    let e_out_2s = signal_energy_i16(&out_i16[16_000..32_000]).max(1.0);
    let erle_2s_db = 10.0 * (e_in_2s / e_out_2s).log10();

    assert!(
        erle_1s_db >= 18.0,
        "ERLE within <= 1.0 s must be >= 18.0 dB, got {erle_1s_db:.2} dB (2 s ERLE={erle_2s_db:.2} dB, {ms_per_10ms_frame:.3} ms/10ms)"
    );
    assert!(
        erle_2s_db >= 22.0,
        "steady-state ERLE must stay strong, got {erle_2s_db:.2} dB"
    );
    // Host/CI sanity check (on Apple Silicon / x86_64 this runs in < 0.05 ms per 10 ms frame)
    assert!(
        ms_per_10ms_frame < 1.5,
        "AEC exceeded 1.5 ms per 10 ms frame budget: {ms_per_10ms_frame:.3} ms"
    );
}

#[test]
fn aec_double_talk_does_not_diverge_and_preserves_near_end_speech() {
    // 0.0..1.2 s: far-end only (converge)
    // 1.2..2.4 s: simultaneous double-talk (far-end echo + uncorrelated near-end speech!)
    // 2.4..3.2 s: far-end only again (verify filter did NOT diverge during double-talk!)
    let n_samples = (16_000.0 * 3.2) as usize;
    let far = synth_voice_signal(0xA1B2_C3D4, n_samples, 16_000.0, 0.60);
    let echo = apply_cabin_rir_16k(&far);
    let near_full = synth_voice_signal(0x55AA_33CC, n_samples, 16_000.0, 0.45);

    let dt_start = (16_000.0 * 1.2) as usize;
    let dt_end = (16_000.0 * 2.4) as usize;

    let mut mic_i16 = vec![0i16; n_samples];
    let mut ref_i16 = vec![0i16; n_samples];
    let mut near_i16 = vec![0i16; n_samples];
    let mut out_i16 = vec![0i16; n_samples];
    for i in 0..n_samples {
        let near_s = if (dt_start..dt_end).contains(&i) {
            near_full[i]
        } else {
            0.0
        };
        let mic = (echo[i] + near_s).clamp(-0.99, 0.99);
        mic_i16[i] = (mic * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        ref_i16[i] = (far[i] * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        near_i16[i] = (near_s * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
    }

    let mut aec = Box::new(TelephonyAec::new(16_000));
    for blk in 0..(n_samples / AEC_BLOCK_SIZE) {
        let off = blk * AEC_BLOCK_SIZE;
        let mic_arr: &[i16; AEC_BLOCK_SIZE] =
            mic_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
        let ref_arr: &[i16; AEC_BLOCK_SIZE] =
            ref_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
        let mut out_arr = [0i16; AEC_BLOCK_SIZE];
        aec.process_block_16k_i16(mic_arr, ref_arr, &mut out_arr);
        out_i16[off..off + AEC_BLOCK_SIZE].copy_from_slice(&out_arr);
    }

    // 1. Near-end speech during double-talk must be preserved (energy within [-2.5 dB, +2.5 dB]
    //    and strong correlation > 0.90 with true near-end speech!)
    let e_near = signal_energy_i16(&near_i16[dt_start..dt_end]);
    let e_out_dt = signal_energy_i16(&out_i16[dt_start..dt_end]);
    let ratio_db = 10.0 * (e_out_dt / e_near).log10();
    let dot: f64 = near_i16[dt_start..dt_end]
        .iter()
        .zip(out_i16[dt_start..dt_end].iter())
        .map(|(&a, &b)| f64::from(a) * f64::from(b))
        .sum();
    let corr = dot / (e_near * e_out_dt).sqrt();
    assert!(
        (-2.5..=2.5).contains(&ratio_db),
        "near-end speech energy must be preserved during double-talk, got {ratio_db:.2} dB"
    );
    assert!(
        corr > 0.90,
        "near-end speech waveform must remain clean during double-talk, got corr={corr:.3}"
    );

    // 2. Immediately AFTER double-talk ends ([2.45 s .. 3.20 s]), ERLE must STILL be >= 18 dB
    //    proving the adaptive filter did NOT diverge during simultaneous near-end speech!
    let post_start = (16_000.0 * 2.45) as usize;
    let e_post_in = signal_energy_i16(&mic_i16[post_start..n_samples]);
    let e_post_out = signal_energy_i16(&out_i16[post_start..n_samples]).max(1.0);
    let post_erle_db = 10.0 * (e_post_in / e_post_out).log10();
    assert!(
        post_erle_db >= 18.0,
        "filter diverged during double-talk! post-DT ERLE={post_erle_db:.2} dB"
    );
}

#[test]
fn aec_pure_near_end_speech_passes_through_under_1db_loss_and_48k_pipeline_works() {
    // Test full 48 kHz stereo capture -> 16 kHz AEC -> 16 kHz & 24 kHz uplink pipeline!
    let n_48k = 48_000; // 1.0 s @ 48 kHz
    let near_48k = synth_voice_signal(0x7777_9999, n_48k, 48_000.0, 0.50);
    let mut stereo_48k = vec![0i16; n_48k * 2];
    let silence_ref = vec![0i16; n_48k];
    for i in 0..n_48k {
        let s = (near_48k[i] * F32_TO_PCM)
            .round()
            .clamp(-32_768.0, 32_767.0) as i16;
        stereo_48k[i * 2] = s;
        stereo_48k[i * 2 + 1] = s;
    }

    let mut aec16 = Box::new(TelephonyAec::new(16_000));
    let mut out16 = Vec::with_capacity(16_000);
    run_48k_chunks(&mut aec16, &stereo_48k, &silence_ref, &mut out16);
    assert!(out16.len() >= 15_800 && out16.len() <= 16_000);

    // Compare steady-state RMS against reference 48 kHz -> 16 kHz decimation (skip 10 ms startup)
    let mut ref_down = Vec::with_capacity(16_000);
    crate::codecs::downsample_48k_to_mono(&stereo_48k, 2, 16_000, &mut ref_down);
    let e_ref = signal_energy_i16(&ref_down[400..15_600]);
    let e_out = signal_energy_i16(&out16[400..15_600]);
    let loss_db = (10.0 * (e_ref / e_out).log10()).abs();
    assert!(
        loss_db < 1.0,
        "pure near-end speech must pass through with < 1.0 dB loss, got {loss_db:.3} dB"
    );

    // Verify 48 kHz -> 16 kHz AEC -> 24 kHz uplink rate conversion produces exact 24 kHz count
    let mut aec24 = Box::new(TelephonyAec::new(24_000));
    let mut out24 = Vec::with_capacity(24_000);
    run_48k_chunks(&mut aec24, &stereo_48k, &silence_ref, &mut out24);
    assert!(
        out24.len() >= 23_700 && out24.len() <= 24_100,
        "expected ~24,000 samples @ 24 kHz, got {}",
        out24.len()
    );

    // End-to-end 48 kHz stereo capture -> 3:1 FIR decimation -> 16 kHz AEC on 48 kHz cabin RIR
    // (proving decimator alignment & reset() cleanly re-arms convergence!)
    let n2 = 48_000 * 2;
    let far48 = synth_voice_signal(0xCAFE_BABE, n2, 48_000.0, 0.65);
    // Cabin RIR @ 48 kHz: 25 ms (1200) + 32 ms (1536) + 41 ms (1968)
    let mut mic48_stereo = vec![0i16; n2 * 2];
    let mut ref48_mono = vec![0i16; n2];
    for i in 0..n2 {
        let r = far48[i];
        let mut e = 0.0f32;
        if i >= 1200 {
            e += 0.45 * far48[i - 1200];
        }
        if i >= 1536 {
            e -= 0.20 * far48[i - 1536];
        }
        if i >= 1968 {
            e += 0.11 * far48[i - 1968];
        }
        let ms = (e * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        let rs = (r * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        mic48_stereo[i * 2] = ms;
        mic48_stereo[i * 2 + 1] = ms;
        ref48_mono[i] = rs;
    }
    aec16.reset();
    let mut out48_to_16 = Vec::with_capacity(32_000);
    run_48k_chunks(&mut aec16, &mic48_stereo, &ref48_mono, &mut out48_to_16);
    let mut mic_down = Vec::with_capacity(32_000);
    crate::codecs::downsample_48k_to_mono(&mic48_stereo, 2, 16_000, &mut mic_down);
    let e_in_48 = signal_energy_i16(&mic_down[16_000..31_600]);
    let e_out_48 = signal_energy_i16(&out48_to_16[16_000..31_600]).max(1.0);
    let erle_48_db = 10.0 * (e_in_48 / e_out_48).log10();
    assert!(
        erle_48_db >= 18.0,
        "end-to-end 48 kHz -> 16 kHz AEC ERLE must be >= 18.0 dB, got {erle_48_db:.2} dB"
    );
}
