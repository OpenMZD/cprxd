// SPDX-License-Identifier: GPL-3.0-or-later
//! Two-path constrained Partitioned Block Frequency-Domain Adaptive Filter (PBFDAF) for telephony AEC.

use super::dsp::{C32, Decimator48To16, Mono16kConverter, RealFft256};
use super::{
    AEC_BLOCK_SIZE, AEC_FFT_LEN, AEC_HALF_BINS, AEC_PARTITIONS, CONSTRAIN_PER_BLOCK,
    DC_BLOCK_ALPHA, DOUBLE_TALK_HOLD_BLOCKS, F32_TO_PCM, FAR_ACTIVE_TAIL_ENERGY, NLMS_MU,
    NLMS_REG_EPS, PCM_TO_F32,
};

#[derive(Clone, Copy)]
struct BlockErrorMetrics {
    e_d: f32,
    e_ebg: f32,
    e_efg: f32,
    e_yfg: f32,
    dot_dy: f32,
}

/// Pure-Rust two-path constrained PBFDAF Acoustic Echo Canceller (`16 kHz` internal, `96 ms` tail).
///
/// Allocated once per telephony stream (`TelephonyAec::new_boxed(...)`), performing **zero** heap
/// allocations inside the real-time audio loop and keeping thread stack usage minimal (`< 8 KiB`).
pub struct TelephonyAec {
    fft: RealFft256,
    decim_mic: Decimator48To16,
    decim_ref: Decimator48To16,
    dc_mic_x: f32,
    dc_mic_y: f32,
    dc_ref_x: f32,
    dc_ref_y: f32,
    prev_ref_128: [f32; AEC_BLOCK_SIZE],
    x_hist: Box<[[C32; AEC_HALF_BINS]]>,
    x_energy_hist: [f32; AEC_PARTITIONS],
    hist_head: usize,
    w_bg: Box<[[C32; AEC_HALF_BINS]]>,
    w_fg: Box<[[C32; AEC_HALF_BINS]]>,
    power_x: [f32; AEC_HALF_BINS],
    constraint_idx: usize,
    fg_converged: bool,
    dt_hold_blocks: u8,
    bg_win_err: f32,
    fg_win_err: f32,
    d_win_err: f32,
    win_blocks: u8,
    res_gain: f32,
    mic_in: [f32; AEC_FFT_LEN],
    ref_in: [f32; AEC_FFT_LEN],
    in_len: usize,
    scratch_time: [f32; AEC_FFT_LEN],
    scratch_y_bg: [f32; AEC_FFT_LEN],
    scratch_y_fg: [f32; AEC_FFT_LEN],
    scratch_freq_a: [C32; AEC_HALF_BINS],
    scratch_freq_b: [C32; AEC_HALF_BINS],
    scratch_out_16k: [i16; AEC_BLOCK_SIZE],
    out_conv: Mono16kConverter,
}

impl TelephonyAec {
    #[inline(never)]
    pub fn new(target_uplink_rate_hz: u32) -> Self {
        Self {
            fft: RealFft256::new(),
            decim_mic: Decimator48To16::default(),
            decim_ref: Decimator48To16::default(),
            dc_mic_x: 0.0,
            dc_mic_y: 0.0,
            dc_ref_x: 0.0,
            dc_ref_y: 0.0,
            prev_ref_128: [0.0; AEC_BLOCK_SIZE],
            x_hist: vec![[C32::default(); AEC_HALF_BINS]; AEC_PARTITIONS].into_boxed_slice(),
            x_energy_hist: [0.0; AEC_PARTITIONS],
            hist_head: 0,
            w_bg: vec![[C32::default(); AEC_HALF_BINS]; AEC_PARTITIONS].into_boxed_slice(),
            w_fg: vec![[C32::default(); AEC_HALF_BINS]; AEC_PARTITIONS].into_boxed_slice(),
            power_x: [0.0; AEC_HALF_BINS],
            constraint_idx: 0,
            fg_converged: false,
            dt_hold_blocks: 0,
            bg_win_err: 0.0,
            fg_win_err: 0.0,
            d_win_err: 0.0,
            win_blocks: 0,
            res_gain: 1.0,
            mic_in: [0.0; AEC_FFT_LEN],
            ref_in: [0.0; AEC_FFT_LEN],
            in_len: 0,
            scratch_time: [0.0; AEC_FFT_LEN],
            scratch_y_bg: [0.0; AEC_FFT_LEN],
            scratch_y_fg: [0.0; AEC_FFT_LEN],
            scratch_freq_a: [C32::default(); AEC_HALF_BINS],
            scratch_freq_b: [C32::default(); AEC_HALF_BINS],
            scratch_out_16k: [0; AEC_BLOCK_SIZE],
            out_conv: Mono16kConverter::new(target_uplink_rate_hz),
        }
    }

    #[inline(never)]
    pub fn new_boxed(target_uplink_rate_hz: u32) -> Box<Self> {
        Box::new(Self::new(target_uplink_rate_hz))
    }

    pub fn reset(&mut self) {
        self.decim_mic.reset();
        self.decim_ref.reset();
        self.dc_mic_x = 0.0;
        self.dc_mic_y = 0.0;
        self.dc_ref_x = 0.0;
        self.dc_ref_y = 0.0;
        self.prev_ref_128.fill(0.0);
        for p in &mut self.x_hist {
            p.fill(C32::default());
        }
        self.x_energy_hist.fill(0.0);
        self.hist_head = 0;
        for p in &mut self.w_bg {
            p.fill(C32::default());
        }
        for p in &mut self.w_fg {
            p.fill(C32::default());
        }
        self.power_x.fill(0.0);
        self.constraint_idx = 0;
        self.fg_converged = false;
        self.dt_hold_blocks = 0;
        self.clear_supervisor_window();
        self.res_gain = 1.0;
        self.in_len = 0;
        self.out_conv.reset();
    }

    /// Processes an interleaved `48 kHz` (`1` or `2` channel) ALSA capture chunk paired with the
    /// same-clock-domain `48 kHz` mono far-end reference chunk, appending echo-cancelled mono PCM
    /// at the configured uplink rate into `out_uplink` (zero allocations when `out_uplink` has
    /// pre-reserved capacity).
    #[inline(never)]
    pub fn process_48k_interleaved(
        &mut self,
        mic_48k: &[i16],
        mic_channels: u16,
        ref_48k_mono: &[i16],
        out_uplink: &mut Vec<i16>,
    ) {
        let ch = usize::from(mic_channels.clamp(1, 2));
        let frames = (mic_48k.len() / ch).min(ref_48k_mono.len());
        for i in 0..frames {
            let m_i16 = if ch == 2 {
                ((i32::from(mic_48k[i * 2]) + i32::from(mic_48k[i * 2 + 1])) >> 1) as i16
            } else {
                mic_48k[i]
            };
            let m_f = f32::from(m_i16) * PCM_TO_F32;
            let r_f = f32::from(ref_48k_mono[i]) * PCM_TO_F32;
            let dm = self.decim_mic.push_sample(m_f);
            let dr = self.decim_ref.push_sample(r_f);
            if let (Some(m16), Some(r16)) = (dm, dr) {
                let (my, ry) = self.dc_block_pair(m16, r16);
                self.mic_in[self.in_len] = my;
                self.ref_in[self.in_len] = ry;
                self.in_len += 1;
                if self.in_len == AEC_BLOCK_SIZE {
                    self.process_block_16k();
                    self.out_conv.push_16k(&self.scratch_out_16k, out_uplink);
                    self.in_len = 0;
                }
            }
        }
    }

    /// Processes a single `16 kHz` `128`-sample (`8 ms`) frame directly (convenience entry point
    /// for 16 kHz unit tests and DSP verification).
    #[cfg(test)]
    pub(crate) fn process_block_16k_i16(
        &mut self,
        mic_16k: &[i16; AEC_BLOCK_SIZE],
        ref_16k: &[i16; AEC_BLOCK_SIZE],
        out_16k: &mut [i16; AEC_BLOCK_SIZE],
    ) {
        for i in 0..AEC_BLOCK_SIZE {
            let m16 = f32::from(mic_16k[i]) * PCM_TO_F32;
            let r16 = f32::from(ref_16k[i]) * PCM_TO_F32;
            let (my, ry) = self.dc_block_pair(m16, r16);
            self.mic_in[i] = my;
            self.ref_in[i] = ry;
        }
        self.process_block_16k();
        out_16k.copy_from_slice(&self.scratch_out_16k);
    }

    #[inline]
    fn dc_block_pair(&mut self, m16: f32, r16: f32) -> (f32, f32) {
        // Lightweight 50 Hz DC-blocker at 16 kHz (< 0.05 dB attenuation at 300 Hz)
        let my = DC_BLOCK_ALPHA * (self.dc_mic_y + m16 - self.dc_mic_x);
        self.dc_mic_x = m16;
        self.dc_mic_y = my;
        let ry = DC_BLOCK_ALPHA * (self.dc_ref_y + r16 - self.dc_ref_x);
        self.dc_ref_x = r16;
        self.dc_ref_y = ry;
        (my, ry)
    }

    #[inline]
    fn clear_supervisor_window(&mut self) {
        self.bg_win_err = 0.0;
        self.fg_win_err = 0.0;
        self.d_win_err = 0.0;
        self.win_blocks = 0;
    }

    fn push_ref_block(&mut self) -> f32 {
        // 1. Build 256-sample overlap-save reference frame `[prev_ref_128, cur_ref_128]`
        self.scratch_time[..AEC_BLOCK_SIZE].copy_from_slice(&self.prev_ref_128);
        self.scratch_time[AEC_BLOCK_SIZE..].copy_from_slice(&self.ref_in[..AEC_BLOCK_SIZE]);
        self.prev_ref_128
            .copy_from_slice(&self.ref_in[..AEC_BLOCK_SIZE]);

        let mut cur_x_energy = 0.0f32;
        for &s in &self.prev_ref_128 {
            cur_x_energy += s * s;
        }

        self.hist_head = (self.hist_head + 1) % AEC_PARTITIONS;
        self.x_energy_hist[self.hist_head] = cur_x_energy;
        self.fft
            .forward(&self.scratch_time, &mut self.x_hist[self.hist_head]);

        let mut tail_x_energy = 0.0f32;
        for &e in &self.x_energy_hist {
            tail_x_energy += e;
        }
        tail_x_energy
    }

    fn convolve_filters(&mut self) {
        // 2. Partitioned frequency-domain convolution for both Background and Foreground filters
        self.scratch_freq_a.fill(C32::default()); // Y_bg
        self.scratch_freq_b.fill(C32::default()); // Y_fg
        for m in 0..AEC_PARTITIONS {
            let slot = (self.hist_head + AEC_PARTITIONS - m) % AEC_PARTITIONS;
            let x_m = &self.x_hist[slot];
            let w_b = &self.w_bg[m];
            let w_f = &self.w_fg[m];
            for k in 0..AEC_HALF_BINS {
                let xk = x_m[k];
                let p_bg = w_b[k].mul(xk);
                self.scratch_freq_a[k].re += p_bg.re;
                self.scratch_freq_a[k].im += p_bg.im;
                let p_fg = w_f[k].mul(xk);
                self.scratch_freq_b[k].re += p_fg.re;
                self.scratch_freq_b[k].im += p_fg.im;
            }
        }
        self.fft
            .inverse(&self.scratch_freq_a, &mut self.scratch_y_bg);
        self.fft
            .inverse(&self.scratch_freq_b, &mut self.scratch_y_fg);
    }

    fn compute_block_errors(
        &self,
        e_bg_arr: &mut [f32; AEC_BLOCK_SIZE],
        e_fg_arr: &mut [f32; AEC_BLOCK_SIZE],
    ) -> BlockErrorMetrics {
        // 3. Compute time-domain errors & block energies on the linear-convolution second half
        let mut metrics = BlockErrorMetrics {
            e_d: 0.0,
            e_ebg: 0.0,
            e_efg: 0.0,
            e_yfg: 0.0,
            dot_dy: 0.0,
        };
        for i in 0..AEC_BLOCK_SIZE {
            let d = self.mic_in[i];
            let y_b = self.scratch_y_bg[AEC_BLOCK_SIZE + i];
            let y_f = self.scratch_y_fg[AEC_BLOCK_SIZE + i];
            let eb = d - y_b;
            let ef = d - y_f;
            e_bg_arr[i] = eb;
            e_fg_arr[i] = ef;
            metrics.e_d += d * d;
            metrics.e_ebg += eb * eb;
            metrics.e_efg += ef * ef;
            metrics.e_yfg += y_f * y_f;
            metrics.dot_dy += d * y_f;
        }
        metrics
    }

    fn detect_double_talk(&mut self, m: BlockErrorMetrics, tail_x_energy: f32) -> bool {
        // 4. Double-Talk Detector (DTD): normalized cross-correlation + Geigel energy guard.
        //    During single-talk echo (even partially converged at 6+ dB ERLE), `corr(d, y_fg)`
        //    stays >= 0.85; when uncorrelated near-end speech joins (`d = echo + s_near`),
        //    `corr` drops sharply and `e_efg` surges relative to `e_yfg`.
        let mut dt_now = false;
        if self.fg_converged && m.e_yfg > 1.0e-5 && m.e_d > 1.0e-5 {
            let denom = (m.e_d * m.e_yfg).sqrt().max(1.0e-12);
            let corr = m.dot_dy / denom;
            if corr < 0.78 && m.e_efg > 0.20 * m.e_yfg {
                dt_now = true;
            }
        }
        if m.e_d > 3.5 * tail_x_energy {
            dt_now = true;
        }
        if dt_now {
            self.dt_hold_blocks = DOUBLE_TALK_HOLD_BLOCKS;
        } else {
            self.dt_hold_blocks = self.dt_hold_blocks.saturating_sub(1);
        }
        self.dt_hold_blocks > 0
    }

    fn update_two_path_supervisor(&mut self, m: BlockErrorMetrics, double_talk: bool) -> bool {
        // 5. Two-path divergence rescue & background->foreground promotion
        if m.e_ebg > m.e_efg * 1.5 && m.e_ebg > m.e_d * 1.05 {
            self.w_bg.copy_from_slice(&self.w_fg);
            self.clear_supervisor_window();
            return false;
        }
        if double_talk {
            self.clear_supervisor_window();
            return false;
        }
        self.bg_win_err += m.e_ebg;
        self.fg_win_err += m.e_efg;
        self.d_win_err += m.e_d;
        self.win_blocks += 1;
        if self.win_blocks < 2 {
            return false;
        }
        let mut promoted_fg = false;
        if self.bg_win_err < self.fg_win_err * 0.98 && self.bg_win_err < self.d_win_err * 0.90 {
            self.w_fg.copy_from_slice(&self.w_bg);
            promoted_fg = true;
            if self.bg_win_err < self.d_win_err * 0.10 {
                self.fg_converged = true;
            }
        }
        self.clear_supervisor_window();
        promoted_fg
    }

    fn adapt_background_nlms(&mut self, e_bg_arr: &[f32; AEC_BLOCK_SIZE], e_d: f32, e_ebg: f32) {
        // 6. Background PBFDAF NLMS adaptation (frozen completely during double-talk)
        self.scratch_time[..AEC_BLOCK_SIZE].fill(0.0);
        self.scratch_time[AEC_BLOCK_SIZE..].copy_from_slice(e_bg_arr);
        self.fft
            .forward(&self.scratch_time, &mut self.scratch_freq_a);

        let mu_eff = if e_ebg > 2.0 * e_d { 0.15 } else { NLMS_MU };
        let mut inv_norm = [0.0f32; AEC_HALF_BINS];
        for k in 0..AEC_HALF_BINS {
            let mut inst_p = 0.0f32;
            for part in &self.x_hist {
                inst_p += part[k].norm_sq();
            }
            let sm = 0.7 * self.power_x[k] + 0.3 * inst_p;
            self.power_x[k] = sm;
            inv_norm[k] = mu_eff / (sm.max(inst_p) + NLMS_REG_EPS);
        }

        for m in 0..AEC_PARTITIONS {
            let slot = (self.hist_head + AEC_PARTITIONS - m) % AEC_PARTITIONS;
            let x_m = &self.x_hist[slot];
            let w_m = &mut self.w_bg[m];
            for k in 0..AEC_HALF_BINS {
                let grad = x_m[k].conj().mul(self.scratch_freq_a[k]);
                let s = inv_norm[k];
                w_m[k].re += grad.re * s;
                w_m[k].im += grad.im * s;
            }
        }

        // Round-robin time-domain gradient constraint (zero upper half `[128..256]`)
        for _ in 0..CONSTRAIN_PER_BLOCK {
            let p = self.constraint_idx;
            self.constraint_idx = (self.constraint_idx + 1) % AEC_PARTITIONS;
            self.fft.inverse(&self.w_bg[p], &mut self.scratch_time);
            self.scratch_time[AEC_BLOCK_SIZE..].fill(0.0);
            self.fft.forward(&self.scratch_time, &mut self.w_bg[p]);
        }
    }

    fn render_active_output(
        &mut self,
        e_bg_arr: &[f32; AEC_BLOCK_SIZE],
        e_fg_arr: &[f32; AEC_BLOCK_SIZE],
        m: BlockErrorMetrics,
        double_talk: bool,
        promoted_fg: bool,
    ) {
        // 7. Gentle single-talk residual echo suppressor (strictly 1.0 during double-talk)
        let g_target =
            if !double_talk && self.fg_converged && m.e_yfg > 1.0e-5 && m.e_efg < 0.25 * m.e_yfg {
                let ratio = (m.e_efg / (m.e_yfg + 1.0e-9)).clamp(0.0, 1.0);
                (0.30 + 0.70 * ratio.sqrt()).clamp(0.30, 1.0)
            } else {
                1.0
            };

        // Output cleaned foreground error (click-free crossfade on FG promotion)
        for i in 0..AEC_BLOCK_SIZE {
            let raw_e = if promoted_fg {
                let t = (i as f32) * (1.0 / (AEC_BLOCK_SIZE as f32));
                e_fg_arr[i] * (1.0 - t) + e_bg_arr[i] * t
            } else {
                e_fg_arr[i]
            };
            let alpha = if g_target > self.res_gain {
                0.08
            } else {
                0.005
            };
            self.res_gain += alpha * (g_target - self.res_gain);
            let out_s = (raw_e * self.res_gain * F32_TO_PCM)
                .round()
                .clamp(-32_768.0, 32_767.0) as i16;
            self.scratch_out_16k[i] = out_s;
        }
    }

    #[inline(never)]
    fn process_block_16k(&mut self) {
        let tail_x_energy = self.push_ref_block();
        self.convolve_filters();

        let mut e_bg_arr = [0.0f32; AEC_BLOCK_SIZE];
        let mut e_fg_arr = [0.0f32; AEC_BLOCK_SIZE];
        let metrics = self.compute_block_errors(&mut e_bg_arr, &mut e_fg_arr);

        if tail_x_energy >= FAR_ACTIVE_TAIL_ENERGY {
            let double_talk = self.detect_double_talk(metrics, tail_x_energy);
            let promoted_fg = self.update_two_path_supervisor(metrics, double_talk);
            if !double_talk {
                self.adapt_background_nlms(&e_bg_arr, metrics.e_d, metrics.e_ebg);
            }
            self.render_active_output(&e_bg_arr, &e_fg_arr, metrics, double_talk, promoted_fg);
            return;
        }

        // Pure near-end speech or silence: freeze adaptation & force unity gain (< 0.1 dB loss)
        self.dt_hold_blocks = 0;
        self.clear_supervisor_window();
        self.res_gain = 1.0;

        for i in 0..AEC_BLOCK_SIZE {
            let out_s = (e_fg_arr[i] * F32_TO_PCM)
                .round()
                .clamp(-32_768.0, 32_767.0) as i16;
            self.scratch_out_16k[i] = out_s;
        }
    }
}
