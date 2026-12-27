// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-alloc DSP building blocks for telephony AEC: packed 256-point real FFT,
//! 13-tap 3:1 anti-aliasing FIR decimator, and phase-continuous 16 kHz output converter.

use super::{AEC_FFT_LEN, AEC_HALF_BINS, AEC_INTERNAL_RATE_HZ};
use std::f32::consts::PI;

/// Symmetric 13-tap Hamming-windowed sinc anti-aliasing low-pass FIR (`fc ≈ 6.8 kHz` @ 48 kHz,
/// exact unity DC gain) for clean `3:1` decimation (`48 kHz -> 16 kHz`).
const DECIM_TAPS: usize = 13;
const DECIM_FIR: [f32; DECIM_TAPS] = [
    -0.003_518_1,
    -0.008_745_9,
    -0.010_053_8,
    0.025_947_5,
    0.120_584_1,
    0.233_324_4,
    0.284_923_6,
    0.233_324_4,
    0.120_584_1,
    0.025_947_5,
    -0.010_053_8,
    -0.008_745_9,
    -0.003_518_1,
];

#[derive(Clone, Copy, Default)]
pub(crate) struct C32 {
    pub(crate) re: f32,
    pub(crate) im: f32,
}

impl C32 {
    #[inline]
    pub(crate) const fn new(re: f32, im: f32) -> Self {
        Self { re, im }
    }

    #[inline]
    pub(crate) fn add(self, o: Self) -> Self {
        Self::new(self.re + o.re, self.im + o.im)
    }

    #[inline]
    pub(crate) fn sub(self, o: Self) -> Self {
        Self::new(self.re - o.re, self.im - o.im)
    }

    #[inline]
    pub(crate) fn mul(self, o: Self) -> Self {
        Self::new(
            self.re * o.re - self.im * o.im,
            self.re * o.im + self.im * o.re,
        )
    }

    #[inline]
    pub(crate) fn conj(self) -> Self {
        Self::new(self.re, -self.im)
    }

    #[inline]
    pub(crate) fn norm_sq(self) -> f32 {
        self.re * self.re + self.im * self.im
    }
}

/// Pure-Rust zero-alloc 256-point real FFT implemented via a packed 128-point radix-2 complex FFT.
pub(crate) struct RealFft256 {
    /// Twiddle factors `W_128^k = exp(-j * 2*pi*k / 128)` for `k = 0..64`.
    tw128: [C32; 64],
    /// Unpack twiddle factors `W_256^k = exp(-j * 2*pi*k / 256)` for `k = 0..128`.
    tw256: [C32; 128],
    /// Bit-reversal permutation indices for `M = 128` (`log2(128) = 7`).
    bitrev128: [u8; 128],
}

impl RealFft256 {
    pub(crate) fn new() -> Self {
        let mut tw128 = [C32::default(); 64];
        for (k, slot) in tw128.iter_mut().enumerate() {
            let ang = -2.0 * PI * (k as f32) / 128.0;
            *slot = C32::new(ang.cos(), ang.sin());
        }
        let mut tw256 = [C32::default(); 128];
        for (k, slot) in tw256.iter_mut().enumerate() {
            let ang = -2.0 * PI * (k as f32) / 256.0;
            *slot = C32::new(ang.cos(), ang.sin());
        }
        let mut bitrev128 = [0u8; 128];
        for (i, slot) in bitrev128.iter_mut().enumerate() {
            *slot = (i as u8).reverse_bits() >> 1;
        }
        Self {
            tw128,
            tw256,
            bitrev128,
        }
    }

    #[inline(never)]
    fn cfft128_in_place(&self, buf: &mut [C32; 128]) {
        for (i, &rev) in self.bitrev128.iter().enumerate() {
            let j = usize::from(rev);
            if i < j {
                buf.swap(i, j);
            }
        }
        let mut half = 1usize;
        let mut step = 64usize;
        while half < 128 {
            let span = half * 2;
            let mut base = 0usize;
            while base < 128 {
                for j in 0..half {
                    let w = self.tw128[j * step];
                    let u = buf[base + j];
                    let t = buf[base + j + half].mul(w);
                    buf[base + j] = u.add(t);
                    buf[base + j + half] = u.sub(t);
                }
                base += span;
            }
            half = span;
            step >>= 1;
        }
    }

    /// Computes forward 256-point real FFT (`time[0..256]` -> `freq[0..129]`).
    #[inline(never)]
    pub(crate) fn forward(&self, time: &[f32; AEC_FFT_LEN], freq: &mut [C32; AEC_HALF_BINS]) {
        let mut z = [C32::default(); 128];
        for k in 0..128 {
            z[k] = C32::new(time[k * 2], time[k * 2 + 1]);
        }
        self.cfft128_in_place(&mut z);
        freq[0] = C32::new(z[0].re + z[0].im, 0.0);
        freq[128] = C32::new(z[0].re - z[0].im, 0.0);
        for k in 1..128 {
            let a = z[k];
            let b = z[128 - k].conj();
            let even = C32::new(0.5 * (a.re + b.re), 0.5 * (a.im + b.im));
            // `odd = -j * 0.5 * (a - b) * W_256^k`
            let diff = C32::new(0.5 * (a.re - b.re), 0.5 * (a.im - b.im));
            let neg_j_diff = C32::new(diff.im, -diff.re);
            let odd = neg_j_diff.mul(self.tw256[k]);
            freq[k] = even.add(odd);
        }
    }

    /// Computes inverse 256-point real FFT (`freq[0..129]` -> `time[0..256]`, normalized by `1/256`).
    #[inline(never)]
    pub(crate) fn inverse(&self, freq: &[C32; AEC_HALF_BINS], time: &mut [f32; AEC_FFT_LEN]) {
        let mut z = [C32::default(); 128];
        z[0] = C32::new(
            0.5 * (freq[0].re + freq[128].re),
            0.5 * (freq[0].re - freq[128].re),
        );
        for k in 1..128 {
            let a = freq[k];
            let b = freq[128 - k].conj();
            let even = C32::new(0.5 * (a.re + b.re), 0.5 * (a.im + b.im));
            // `j * 0.5 * (a - b) * conj(W_256^k)`
            let diff = C32::new(0.5 * (a.re - b.re), 0.5 * (a.im - b.im));
            let rot = diff.mul(self.tw256[k].conj());
            let j_rot = C32::new(-rot.im, rot.re);
            z[k] = even.add(j_rot);
        }
        // Inverse 128-pt FFT via conjugate -> forward -> conjugate / 128
        for c in &mut z {
            c.im = -c.im;
        }
        self.cfft128_in_place(&mut z);
        const INV_128: f32 = 1.0 / 128.0;
        for (k, c) in z.iter().enumerate() {
            time[k * 2] = c.re * INV_128;
            time[k * 2 + 1] = -c.im * INV_128;
        }
    }
}

/// Phase-continuous 13-tap FIR `3:1` decimator (`48 kHz -> 16 kHz`) with zero allocations.
pub(crate) struct Decimator48To16 {
    hist: [f32; DECIM_TAPS - 1],
    phase: usize,
}

impl Default for Decimator48To16 {
    fn default() -> Self {
        Self {
            hist: [0.0; DECIM_TAPS - 1],
            phase: 0,
        }
    }
}

impl Decimator48To16 {
    pub(crate) fn reset(&mut self) {
        self.hist.fill(0.0);
        self.phase = 0;
    }

    #[inline]
    pub(crate) fn push_sample(&mut self, x: f32) -> Option<f32> {
        // Compute FIR output on every 3rd sample using [hist[0..12], x]
        let out = if self.phase == 0 {
            let mut acc = DECIM_FIR[DECIM_TAPS - 1] * x;
            for i in 0..(DECIM_TAPS - 1) {
                acc += DECIM_FIR[i] * self.hist[i];
            }
            Some(acc)
        } else {
            None
        };
        // Shift 12-element history by 1 (tiny, register-friendly)
        self.hist.copy_within(1.., 0);
        self.hist[DECIM_TAPS - 2] = x;
        self.phase += 1;
        if self.phase == 3 {
            self.phase = 0;
        }
        out
    }
}

/// Phase-continuous mono rate converter from internal `16 kHz` AEC output to the negotiated
/// uplink telephony stream rate (`8 / 16 / 24 / 32 / 48 kHz`).
pub(crate) struct Mono16kConverter {
    target_rate: u32,
    phase: f64,
    prev: f32,
    has_prev: bool,
}

impl Mono16kConverter {
    pub(crate) fn new(target_rate: u32) -> Self {
        Self {
            target_rate: target_rate.max(8_000),
            phase: 0.0,
            prev: 0.0,
            has_prev: false,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.phase = 0.0;
        self.prev = 0.0;
        self.has_prev = false;
    }

    pub(crate) fn push_16k(&mut self, samples_16k: &[i16], out: &mut Vec<i16>) {
        if samples_16k.is_empty() {
            return;
        }
        if self.target_rate == AEC_INTERNAL_RATE_HZ {
            out.extend_from_slice(samples_16k);
            return;
        }
        if self.target_rate == 8_000 {
            let pairs = samples_16k.len() / 2;
            for i in 0..pairs {
                let s = (i32::from(samples_16k[i * 2]) + i32::from(samples_16k[i * 2 + 1])) / 2;
                out.push(s as i16);
            }
            return;
        }
        let step = f64::from(AEC_INTERNAL_RATE_HZ) / f64::from(self.target_rate);
        if !self.has_prev {
            self.prev = f32::from(samples_16k[0]);
            self.has_prev = true;
        }
        let n = samples_16k.len();
        let limit = n as f64;
        while self.phase < limit {
            let i0 = self.phase.floor() as usize;
            let frac = (self.phase - (i0 as f64)) as f32;
            let s0 = if i0 == 0 {
                self.prev
            } else {
                f32::from(samples_16k[i0 - 1])
            };
            let s1 = f32::from(samples_16k[i0.min(n - 1)]);
            let y = (s0 + (s1 - s0) * frac).round().clamp(-32_768.0, 32_767.0) as i16;
            out.push(y);
            self.phase += step;
        }
        self.phase -= limit;
        self.prev = f32::from(samples_16k[n - 1]);
    }
}
