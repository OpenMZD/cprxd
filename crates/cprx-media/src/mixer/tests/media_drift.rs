// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::*;

#[test]
fn lane_prefill_thresholds_media_70ms_alt_80ms_and_voice_immediate() {
    assert_eq!(PREFILL_FRAMES, 3_360);
    assert_eq!(ALT_PREFILL_FRAMES, 3_840);
    assert_eq!(ALT_SHORT_CHIME_FLUSH_MS, 80);
    assert_eq!(
        MediaLaneProfile::for_stream_type(102),
        MediaLaneProfile::MainHighBurst
    );
    assert_eq!(
        MediaLaneProfile::for_stream_type(100),
        MediaLaneProfile::MainLowLatency
    );
    let mut out = [0i16; PERIOD_FRAMES * 2];

    // MainAudio (100) Media stays unprimed below 3,360 frames (70 ms @ 48 kHz).
    let mut m = MixerCore::new(false);
    let below = vec![3_000i16; (PREFILL_FRAMES - 1) * 2];
    m.push_pcm(MixerLane::Media, &below, 100);
    assert!(m.has_pending_audio());
    assert!(!m.has_drainable_audio());
    let (had_before, _) = m.mix_period(&mut out, 110);
    assert!(!had_before);
    assert_eq!(out[0], 0);

    // 1 additional stereo frame reaches 3,360 frames -> primes and drains cleanly (FIFO).
    m.push_pcm(MixerLane::Media, &[3_000, -3_000], 120);
    assert!(m.has_drainable_audio());
    let (had_after, _) = m.mix_period(&mut out, 130);
    assert!(had_after);
    assert_eq!((out[0], out[1]), (3_000, 3_000));

    // AltPrompt accumulates 80 ms (3,840 frames) jitter prefill before priming!
    let mut m_alt = MixerCore::new(false);
    m_alt.on_stream_opened(MixerLane::AltPrompt, 100);
    let alt_below = vec![4_200i16; (ALT_PREFILL_FRAMES - 1) * 2];
    m_alt.push_pcm(MixerLane::AltPrompt, &alt_below, 100);
    assert!(m_alt.has_pending_audio());
    assert!(!m_alt.has_drainable_audio());
    let (had_alt_before, _) = m_alt.mix_period(&mut out, 110);
    assert!(!had_alt_before);
    m_alt.push_pcm(MixerLane::AltPrompt, &[4_200, 4_200], 120);
    assert!(m_alt.has_drainable_audio());
    let (had_alt, _) = m_alt.mix_period(&mut out, 130);
    assert!(had_alt);
    assert_eq!((out[0], out[1]), (4_200, 4_200));

    // Voice (Siri / phone call) stays 0 ms instant attack on even 1 stereo frame!
    let mut m_voice = MixerCore::new(false);
    m_voice.on_stream_opened(MixerLane::Voice, 100);
    m_voice.push_pcm(MixerLane::Voice, &[-2_500, -2_500], 100);
    assert!(m_voice.has_drainable_audio());
    let (had_voice, _) = m_voice.mix_period(&mut out, 110);
    assert!(had_voice);
    assert_eq!((out[0], out[1]), (-2_500, -2_500));
}

#[test]
fn media_ring_absorbs_2000ms_main_high_burst_without_trims_and_prefills_550ms() {
    assert_eq!(MEDIA_MAX_RING_FRAMES, 96_000);
    assert_eq!(MAIN_HIGH_PREFILL_FRAMES, 26_400);
    assert_eq!(MAIN_HIGH_TARGET_FRAMES, 28_800);
    assert_eq!(MAIN_HIGH_DRIFT_DEADBAND_FRAMES, 12_000.0);
    assert_eq!(MAX_RING_FRAMES, 19_200);

    assert_eq!(
        MediaLaneProfile::MainLowLatency.prefill_frames(),
        PREFILL_FRAMES
    );
    assert_eq!(
        MediaLaneProfile::MainLowLatency.target_frames(),
        MEDIA_TARGET_FRAMES
    );
    assert_eq!(
        MediaLaneProfile::MainLowLatency.deadband_frames(),
        MEDIA_DRIFT_DEADBAND_FRAMES
    );
    assert_eq!(
        MediaLaneProfile::MainHighBurst.prefill_frames(),
        MAIN_HIGH_PREFILL_FRAMES
    );
    assert_eq!(
        MediaLaneProfile::MainHighBurst.target_frames(),
        MAIN_HIGH_TARGET_FRAMES
    );
    assert_eq!(
        MediaLaneProfile::MainHighBurst.deadband_frames(),
        MAIN_HIGH_DRIFT_DEADBAND_FRAMES
    );

    let mut m = MixerCore::new(false);
    assert_eq!(m.media_profile(), MediaLaneProfile::MainLowLatency);
    let mut out = [0i16; PERIOD_FRAMES * 2];
    m.on_stream_opened_with_profile(MixerLane::Media, Some(MediaLaneProfile::MainHighBurst), 100);
    assert_eq!(m.media_profile(), MediaLaneProfile::MainHighBurst);

    // At 26,399 frames (< 550 ms), MainHighAudio stays unprimed.
    let below = vec![2_000i16; (MAIN_HIGH_PREFILL_FRAMES - 1) * 2];
    m.push_pcm(MixerLane::Media, &below, 100);
    assert!(!m.has_drainable_audio());
    let (had_before, _) = m.mix_period(&mut out, 110);
    assert!(!had_before);

    // Crossing 26,400 frames (550 ms) primes and drains cleanly.
    m.push_pcm(MixerLane::Media, &[2_000, -2_000], 120);
    assert!(m.has_drainable_audio());
    let (had_after, _) = m.mix_period(&mut out, 130);
    assert!(had_after);

    // Full 1,000 ms (48,000 frames) + 900 ms headroom burst (total 1,900 ms <= 2,000 ms) -> ZERO trims!
    m.flush();
    let burst_1000ms = vec![1_234i16; 48_000 * 2];
    m.push_pcm(MixerLane::Media, &burst_1000ms, 200);
    let burst_900ms = vec![5_678i16; 43_200 * 2];
    m.push_pcm(MixerLane::Media, &burst_900ms, 210);
    assert_eq!(
        m.total_trim_count(),
        0,
        "1,900 ms MainHighAudio burst must fit within 96,000-frame Media ring with 0 trims"
    );

    // Exceeding 96,000 frames trims oldest frames cleanly without growing unbounded.
    let overflow = vec![9_000i16; 8_000 * 2];
    m.push_pcm(MixerLane::Media, &overflow, 220);
    assert_eq!(m.total_trim_count(), 1);
    assert_eq!(m.media.samples.len(), MEDIA_MAX_RING_FRAMES * 2);

    // AltPrompt & Voice remain bounded at 19,200 frames (400 ms).
    let alt_over = vec![1_000i16; (MAX_RING_FRAMES + 100) * 2];
    m.push_pcm(MixerLane::AltPrompt, &alt_over, 230);
    assert_eq!(m.alt.samples.len(), MAX_RING_FRAMES * 2);
    assert!(m.alt.trim_count >= 1);
}

#[test]
fn main_high_420ms_burst_sawtooth_120s_has_zero_underruns_trims_and_drift() {
    for &(burst_ms, chunks_per_burst, label) in &[
        (420.0f64, 1usize, "exact_420ms_volley"),
        (
            18.0 * 1024.0 * 1_000.0 / 44_100.0,
            18usize,
            "packetized_18x1024_aac44k1_418ms",
        ),
    ] {
        let mut m = MixerCore::new(false);
        m.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            1_000,
        );
        let mut out = [0i16; PERIOD_FRAMES * 2];
        let mut primed_seen = false;
        let mut min_primed_ms = u32::MAX;
        let mut max_primed_ms = 0u32;
        let mut next_burst_ms: f64 = 0.0;
        let mut produced_frames_acc: f64 = 0.0;

        for step in 0..12_000u64 {
            let elapsed_ms = (step * 10) as f64;
            let now_ms = 1_000 + step * 10;
            if elapsed_ms + 1e-6 >= next_burst_ms {
                next_burst_ms += burst_ms;
                produced_frames_acc += burst_ms * (MIXER_RATE_HZ as f64) / 1_000.0;
                let burst_frames = produced_frames_acc.floor() as usize;
                produced_frames_acc -= burst_frames as f64;
                let burst_pcm = vec![7_500i16; burst_frames * 2];
                let chunk_frames = (burst_frames / chunks_per_burst).max(1);
                for chunk in burst_pcm.chunks(chunk_frames * 2) {
                    m.push_pcm(MixerLane::Media, chunk, now_ms);
                }
            }
            let (had, _) = m.mix_period(&mut out, now_ms);
            if had {
                primed_seen = true;
                let depth_ms = m.ring_stats_snapshot().media_ring_ms;
                min_primed_ms = min_primed_ms.min(depth_ms);
                max_primed_ms = max_primed_ms.max(depth_ms);
                assert_eq!(
                    m.media_drift_ppm(),
                    0,
                    "{label}: step {step} depth={depth_ms}ms must stay bit-exact 0 ppm"
                );
            } else {
                assert!(
                    !primed_seen,
                    "{label}: step {step} starved dry after priming!"
                );
            }
        }

        assert!(primed_seen, "{label}: stream must prime on burst #2");
        let stats = m.ring_stats_snapshot();
        assert_eq!(stats.media_underruns, 0, "{label}: expected 0 underruns");
        assert_eq!(stats.media_trims, 0, "{label}: expected 0 trims");
        assert_eq!(stats.media_drift_ppm, 0, "{label}: expected 0 drift_ppm");
        assert_eq!(stats.media_target_ms, 600, "{label}: target_ms must be 600");
        assert!(
            min_primed_ms >= 350 && max_primed_ms <= 900,
            "{label}: sawtooth depth [{min_primed_ms}..{max_primed_ms}] ms out of healthy band"
        );
    }
}

#[test]
fn media_drift_control_absorbs_plus_and_minus_250ppm_clock_mismatch_with_zero_underruns_or_trims() {
    for &(profile, mismatch_ppm, seed_frames, pre_drain_periods, periods, lo_ms, hi_ms) in &[
        (
            MediaLaneProfile::MainLowLatency,
            -250.0f64,
            PREFILL_FRAMES,
            0u64,
            25_000u64,
            25u32,
            180u32,
        ),
        (
            MediaLaneProfile::MainLowLatency,
            250.0f64,
            PREFILL_FRAMES,
            0u64,
            45_000u64,
            25u32,
            180u32,
        ),
        (
            MediaLaneProfile::MainHighBurst,
            -250.0f64,
            MAIN_HIGH_PREFILL_FRAMES,
            20u64,
            25_000u64,
            280u32,
            920u32,
        ),
        (
            MediaLaneProfile::MainHighBurst,
            250.0f64,
            40_800usize,
            0u64,
            25_000u64,
            280u32,
            920u32,
        ),
    ] {
        let mut m = MixerCore::new(false);
        m.on_stream_opened_with_profile(MixerLane::Media, Some(profile), 1_000);
        assert_eq!(m.media_profile(), profile);
        let mut phase_in: usize = 0;
        let mut make_frames = |count: usize| -> Vec<i16> {
            let mut buf = Vec::with_capacity(count * 2);
            for _ in 0..count {
                let s = ((phase_in as f32 * 0.06283185).sin() * 12_000.0) as i16;
                buf.push(s);
                buf.push(-s);
                phase_in += 1;
            }
            buf
        };

        let seed = make_frames(seed_frames);
        m.push_pcm(MixerLane::Media, &seed, 1_000);

        let mut out = [0i16; PERIOD_FRAMES * 2];
        for d in 0..pre_drain_periods {
            let (had, _) = m.mix_period(&mut out, 1_010 + d * 10);
            assert!(had);
        }

        let mut frac_acc: f64 = 0.0;
        let producer_frames_per_period = (PERIOD_FRAMES as f64) * (1.0 + mismatch_ppm * 1e-6);

        for step in 0..periods {
            frac_acc += producer_frames_per_period;
            let produce = frac_acc.floor() as usize;
            frac_acc -= produce as f64;
            let chunk = make_frames(produce);
            let now_ms = 1_500 + step * 10;
            m.push_pcm(MixerLane::Media, &chunk, now_ms);
            let (had, _) = m.mix_period(&mut out, now_ms);
            assert!(
                had,
                "profile={profile:?} step {step} under {mismatch_ppm} ppm must never dry out"
            );
        }

        let stats = m.ring_stats_snapshot();
        assert_eq!(
            stats.media_underruns, 0,
            "profile={profile:?} under {mismatch_ppm} ppm must suffer ZERO underruns"
        );
        assert_eq!(
            stats.media_trims, 0,
            "profile={profile:?} under {mismatch_ppm} ppm must suffer ZERO trims"
        );
        assert!(
            (lo_ms..=hi_ms).contains(&stats.media_ring_ms),
            "profile={profile:?} under {mismatch_ppm} ppm steady depth {} ms outside [{lo_ms}..={hi_ms}]",
            stats.media_ring_ms
        );
        let expected_ppm = mismatch_ppm as i32;
        assert!(
            (stats.media_drift_ppm - expected_ppm).abs() <= 75,
            "profile={profile:?} drift ppm under {mismatch_ppm} ppm should converge near {expected_ppm}, got {}",
            stats.media_drift_ppm
        );
    }
}

#[test]
fn media_underrun_resets_cleanly_without_stuck_sample_and_alt_lane_stays_bit_exact() {
    let mut m = MixerCore::new(false);
    let mut out = [0i16; PERIOD_FRAMES * 2];

    m.on_stream_opened_with_profile(MixerLane::Media, Some(MediaLaneProfile::MainHighBurst), 100);
    let media = vec![5_000i16; MAIN_HIGH_PREFILL_FRAMES * 2];
    m.push_pcm(MixerLane::Media, &media, 100);

    let mut saw_silence_after_drain = false;
    for step in 0..60u64 {
        let (had, _) = m.mix_period(&mut out, 110 + step * 10);
        if !had {
            saw_silence_after_drain = true;
            assert!(
                out.iter().all(|&s| s == 0),
                "dry Media ring must emit pure silence, never a stuck sample"
            );
        }
    }
    assert!(saw_silence_after_drain);
    assert_eq!(m.media_underrun_count(), 1);
    assert_eq!(m.media_drift_ppm(), 0);

    // Push a massive Media burst past the 850 ms upper deadband alongside an exact ramp on AltPrompt
    let burst = vec![0i16; 50_000 * 2];
    m.push_pcm(MixerLane::Media, &burst, 800);
    m.on_stream_opened(MixerLane::AltPrompt, 800);
    let mut alt_ramp = Vec::with_capacity(ALT_PREFILL_FRAMES * 2);
    for i in 0..ALT_PREFILL_FRAMES {
        let v = ((i % PERIOD_FRAMES) as i16) * 10;
        alt_ramp.push(v);
        alt_ramp.push(-v);
    }
    m.push_pcm(MixerLane::AltPrompt, &alt_ramp, 800);
    let (had, _) = m.mix_period(&mut out, 810);
    assert!(had);
    assert!(
        m.media_drift_ppm() > 500 && m.media_drift_ppm() <= 1_000,
        "50,000-frame Media burst should engage capped +500..+1000 ppm drift nudge, got {}",
        m.media_drift_ppm()
    );
    assert_eq!(
        out.as_slice(),
        &alt_ramp[..PERIOD_FRAMES * 2],
        "AltPrompt must bypass Media drift control and remain 100% bit-exact"
    );
}
