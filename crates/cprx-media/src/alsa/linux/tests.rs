// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::{
    ALSA_PLAYBACK_PERIOD_FRAMES, ALSA_PLAYBACK_PERIODS, alsa_fallback_stage_error,
    parse_alsa_card_dev,
};
use super::abi::{
    HW_PARAM_BUFFER_SIZE, HW_PARAM_PERIOD_SIZE, HW_PARAM_PERIODS, SndInterval, SndMask,
    SndPcmHwParams, SndPcmSwParams, SndXferi, negotiate_hw_params_with, set_interval_exact,
    set_interval_range,
};
#[cfg(target_pointer_width = "32")]
use super::abi::{
    SNDRV_PCM_IOCTL_DELAY, SNDRV_PCM_IOCTL_DROP, SNDRV_PCM_IOCTL_HW_PARAMS,
    SNDRV_PCM_IOCTL_HW_REFINE, SNDRV_PCM_IOCTL_PREPARE, SNDRV_PCM_IOCTL_READI_FRAMES,
    SNDRV_PCM_IOCTL_SW_PARAMS, SNDRV_PCM_IOCTL_WRITEI_FRAMES,
};
use std::io;
use std::mem::size_of;

#[test]
fn kernel_alsa_struct_sizes_match_platform_abi() {
    assert_eq!(size_of::<SndMask>(), 32);
    assert_eq!(size_of::<SndInterval>(), 12);
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(size_of::<SndPcmHwParams>(), 604);
        assert_eq!(size_of::<SndPcmSwParams>(), 104);
        assert_eq!(size_of::<SndXferi>(), 12);
        assert_eq!(SNDRV_PCM_IOCTL_HW_REFINE, 0xc25c4110);
        assert_eq!(SNDRV_PCM_IOCTL_HW_PARAMS, 0xc25c4111);
        assert_eq!(SNDRV_PCM_IOCTL_SW_PARAMS, 0xc0684113);
        assert_eq!(SNDRV_PCM_IOCTL_DELAY, 0x80044121);
        assert_eq!(SNDRV_PCM_IOCTL_PREPARE, 0x00004140);
        assert_eq!(SNDRV_PCM_IOCTL_DROP, 0x00004143);
        assert_eq!(SNDRV_PCM_IOCTL_WRITEI_FRAMES, 0x400c4150);
        assert_eq!(SNDRV_PCM_IOCTL_READI_FRAMES, 0x800c4151);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(size_of::<SndPcmHwParams>(), 608);
        assert_eq!(size_of::<SndPcmSwParams>(), 136);
        assert_eq!(size_of::<SndXferi>(), 24);
    }
    assert_eq!(parse_alsa_card_dev("hw:0,0"), (0, 0));
    assert_eq!(parse_alsa_card_dev("plughw:1,2"), (1, 2));
    assert_eq!(parse_alsa_card_dev("default"), (0, 0));
}

/// Deterministic mock Linux ALSA `hw_refine` / `hw_params` driver enforcing a discrete
/// set of valid period sizes, `[min_periods..=max_periods]`, and `max_buffer_frames`.
struct MockAlsaDriver {
    valid_periods: Vec<u32>,
    min_n: u32,
    max_n: u32,
    max_buf: u32,
    fail_final_params: bool,
    refine_calls: std::cell::Cell<u32>,
    params_calls: std::cell::Cell<u32>,
}

impl MockAlsaDriver {
    fn refine(&self, hw: &mut SndPcmHwParams) -> io::Result<()> {
        // Kernel ABI invariant: caller MUST set rmask = u32::MAX before every HW_REFINE.
        assert_eq!(hw.rmask, u32::MAX, "rmask must be reset before HW_REFINE");
        self.refine_calls.set(self.refine_calls.get() + 1);
        let req_p = hw.intervals[HW_PARAM_PERIOD_SIZE];
        let req_n = hw.intervals[HW_PARAM_PERIODS];
        let req_b = hw.intervals[HW_PARAM_BUFFER_SIZE];

        let mut valid_pairs = Vec::new();
        for &p in &self.valid_periods {
            if p < req_p.min || p > req_p.max {
                continue;
            }
            for n in self.min_n..=self.max_n {
                if n < req_n.min || n > req_n.max {
                    continue;
                }
                let b = p.saturating_mul(n);
                if b > self.max_buf || b < req_b.min || b > req_b.max {
                    continue;
                }
                valid_pairs.push((p, n, b));
            }
        }
        if valid_pairs.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let p_min = valid_pairs.iter().map(|t| t.0).min().unwrap();
        let p_max = valid_pairs.iter().map(|t| t.0).max().unwrap();
        let n_min = valid_pairs.iter().map(|t| t.1).min().unwrap();
        let n_max = valid_pairs.iter().map(|t| t.1).max().unwrap();
        let b_min = valid_pairs.iter().map(|t| t.2).min().unwrap();
        let b_max = valid_pairs.iter().map(|t| t.2).max().unwrap();
        set_interval_range(hw, HW_PARAM_PERIOD_SIZE, p_min, p_max);
        set_interval_range(hw, HW_PARAM_PERIODS, n_min, n_max);
        set_interval_range(hw, HW_PARAM_BUFFER_SIZE, b_min, b_max);
        // Real Linux `snd_pcm_hw_refine()` clears rmask to 0 on return!
        hw.rmask = 0;
        Ok(())
    }

    fn apply_params(&self, hw: &mut SndPcmHwParams) -> io::Result<()> {
        assert_eq!(hw.rmask, u32::MAX, "rmask must be reset before HW_PARAMS");
        self.params_calls.set(self.params_calls.get() + 1);
        if self.fail_final_params {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }
        // Refine first, then choose smallest driver-valid `(p, n)` inside refined range.
        let req_p = hw.intervals[HW_PARAM_PERIOD_SIZE];
        let req_n = hw.intervals[HW_PARAM_PERIODS];
        let req_b = hw.intervals[HW_PARAM_BUFFER_SIZE];
        for &p in &self.valid_periods {
            if p < req_p.min || p > req_p.max {
                continue;
            }
            for n in self.min_n..=self.max_n {
                if n < req_n.min || n > req_n.max {
                    continue;
                }
                let b = p.saturating_mul(n);
                if b <= self.max_buf && b >= req_b.min && b <= req_b.max {
                    set_interval_exact(hw, HW_PARAM_PERIOD_SIZE, p);
                    set_interval_exact(hw, HW_PARAM_PERIODS, n);
                    set_interval_exact(hw, HW_PARAM_BUFFER_SIZE, b);
                    hw.rmask = 0;
                    return Ok(());
                }
            }
        }
        Err(io::Error::from_raw_os_error(libc::EINVAL))
    }
}

#[test]
fn negotiate_hw_params_prefers_exact_when_supported() {
    let drv = MockAlsaDriver {
        valid_periods: vec![240, 480, 960],
        min_n: 2,
        max_n: 8,
        max_buf: 8192,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let hw = negotiate_hw_params_with(
        48_000,
        2,
        480,
        4,
        |h| drv.refine(h),
        |h| drv.apply_params(h),
    )
    .expect("exact 480x4 should succeed immediately");
    assert_eq!(hw.intervals[HW_PARAM_PERIOD_SIZE].min, 480);
    assert_eq!(hw.intervals[HW_PARAM_BUFFER_SIZE].min, 1920);
    assert_eq!(drv.refine_calls.get(), 0);
    assert_eq!(drv.params_calls.get(), 1);
}

#[test]
fn negotiate_hw_params_power_of_two_driver_picks_512x4_via_intermediate_refine() {
    // Simulates DMA engine rejecting non-power-of-2 480 (old fallback re-clamped to 480 and failed!)
    let drv = MockAlsaDriver {
        valid_periods: vec![256, 512, 1024],
        min_n: 2,
        max_n: 8,
        max_buf: 8192,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let hw = negotiate_hw_params_with(
        48_000,
        2,
        480,
        4,
        |h| drv.refine(h),
        |h| drv.apply_params(h),
    )
    .expect("power-of-2 fallback must succeed without re-clamping to 480");
    assert_eq!(hw.intervals[HW_PARAM_PERIOD_SIZE].min, 512);
    assert_eq!(hw.intervals[HW_PARAM_PERIODS].min, 4);
    assert_eq!(hw.intervals[HW_PARAM_BUFFER_SIZE].min, 2048);
    assert!(
        drv.refine_calls.get() >= 2,
        "must run intermediate HW_REFINE"
    );
}

#[test]
fn negotiate_hw_params_respects_tight_buffer_and_large_period_fallbacks() {
    // Tight buffer (`max_buf=1536`) allows 512x2=1024, NOT 512x4=2048
    let tight = MockAlsaDriver {
        valid_periods: vec![256, 512, 1024],
        min_n: 2,
        max_n: 8,
        max_buf: 1536,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let hw_tight = negotiate_hw_params_with(
        48_000,
        2,
        480,
        4,
        |h| tight.refine(h),
        |h| tight.apply_params(h),
    )
    .expect("tight-buffer driver must succeed with 512x2");
    assert_eq!(hw_tight.intervals[HW_PARAM_PERIOD_SIZE].min, 512);
    assert_eq!(hw_tight.intervals[HW_PARAM_PERIODS].min, 2);
    assert_eq!(hw_tight.intervals[HW_PARAM_BUFFER_SIZE].min, 1024);

    // Large-period-only driver (`period=2048`, outside bounded `[240..=1024]`) falls back to Stage 3
    let large = MockAlsaDriver {
        valid_periods: vec![2048],
        min_n: 2,
        max_n: 4,
        max_buf: 8192,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let hw_large = negotiate_hw_params_with(
        48_000,
        2,
        480,
        4,
        |h| large.refine(h),
        |h| large.apply_params(h),
    )
    .expect("unconstrained fallback must handle period=2048");
    assert_eq!(hw_large.intervals[HW_PARAM_PERIOD_SIZE].min, 2048);
    assert_eq!(hw_large.intervals[HW_PARAM_BUFFER_SIZE].min, 4096);
}

#[test]
fn negotiate_hw_params_returns_exact_failing_stage_on_error() {
    let no_valid = MockAlsaDriver {
        valid_periods: vec![],
        min_n: 2,
        max_n: 4,
        max_buf: 4096,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let (stage, exact_err, ref_err) = negotiate_hw_params_with(
        48_000,
        2,
        480,
        4,
        |h| no_valid.refine(h),
        |h| no_valid.apply_params(h),
    )
    .err()
    .expect("empty valid_periods must fail at HW_REFINE");
    assert_eq!(stage, "HW_REFINE");
    let formatted = alsa_fallback_stage_error(stage, "/dev/snd/pcmC0D0p", &exact_err, ref_err);
    let msg = formatted.to_string();
    assert!(msg.contains("stage=HW_REFINE"), "got: {msg}");
    assert!(msg.contains("HW_PARAMS_exact="), "got: {msg}");

    let params_busy = MockAlsaDriver {
        valid_periods: vec![512],
        min_n: 2,
        max_n: 4,
        max_buf: 4096,
        fail_final_params: true,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let (stage2, exact_err2, fb_err) = negotiate_hw_params_with(
        48_000,
        2,
        480,
        4,
        |h| params_busy.refine(h),
        |h| params_busy.apply_params(h),
    )
    .err()
    .expect("failing HW_PARAMS must fail at HW_PARAMS_fallback");
    assert_eq!(stage2, "HW_PARAMS_fallback");
    let formatted2 = alsa_fallback_stage_error(stage2, "/dev/snd/pcmC0D0p", &exact_err2, fb_err);
    assert!(formatted2.to_string().contains("stage=HW_PARAMS_fallback"));
    assert!(formatted2.to_string().contains("HW_PARAMS_exact="));
}

#[test]
fn playback_defaults_negotiate_60ms_six_period_ring_with_graceful_fallback() {
    assert_eq!(ALSA_PLAYBACK_PERIOD_FRAMES, 480);
    assert_eq!(ALSA_PLAYBACK_PERIODS, 6);

    let standard = MockAlsaDriver {
        valid_periods: vec![240, 480, 960],
        min_n: 2,
        max_n: 8,
        max_buf: 8_192,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let hw = negotiate_hw_params_with(
        48_000,
        2,
        ALSA_PLAYBACK_PERIOD_FRAMES,
        ALSA_PLAYBACK_PERIODS,
        |h| standard.refine(h),
        |h| standard.apply_params(h),
    )
    .expect("6x480 (60 ms) exact playback target must succeed on standard driver");
    assert_eq!(hw.intervals[HW_PARAM_PERIOD_SIZE].min, 480);
    assert_eq!(hw.intervals[HW_PARAM_BUFFER_SIZE].min, 2_880);

    // Driver capped at 4 periods (max_buf = 2048) cleanly falls back via Stage 2.
    let tight = MockAlsaDriver {
        valid_periods: vec![256, 480, 512],
        min_n: 2,
        max_n: 4,
        max_buf: 2_048,
        fail_final_params: false,
        refine_calls: std::cell::Cell::new(0),
        params_calls: std::cell::Cell::new(0),
    };
    let hw_fb = negotiate_hw_params_with(
        48_000,
        2,
        ALSA_PLAYBACK_PERIOD_FRAMES,
        ALSA_PLAYBACK_PERIODS,
        |h| tight.refine(h),
        |h| tight.apply_params(h),
    )
    .expect("6-period target must gracefully fall back on 4-period-capped driver");
    assert!(hw_fb.intervals[HW_PARAM_BUFFER_SIZE].min <= 2_048);
}
