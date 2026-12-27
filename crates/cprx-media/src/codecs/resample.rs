// SPDX-License-Identifier: GPL-3.0-or-later
//! Phase-continuous stereo 48 kHz downlink resampler and uplink capture decimator.

/// Phase-continuous linear resampler converting any `(src_rate, 1|2 ch)` PCM to `48,000 Hz` stereo.
pub struct Stereo48kResampler {
    src_rate: u32,
    channels: u8,
    phase: f64,
    prev_l: f32,
    prev_r: f32,
    has_prev: bool,
}

impl Stereo48kResampler {
    pub fn new(src_rate: u32, channels: u8) -> Self {
        Self {
            src_rate: src_rate.max(8_000),
            channels: channels.clamp(1, 2),
            phase: 0.0,
            prev_l: 0.0,
            prev_r: 0.0,
            has_prev: false,
        }
    }

    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.prev_l = 0.0;
        self.prev_r = 0.0;
        self.has_prev = false;
    }

    /// Resamples `input` (`channels`-interleaved `i16`) into `out_48k_stereo` (interleaved `[L, R]`).
    pub fn process(&mut self, input: &[i16], out_48k_stereo: &mut Vec<i16>) {
        out_48k_stereo.clear();
        let ch = usize::from(self.channels);
        let in_frames = input.len() / ch;
        if in_frames == 0 {
            return;
        }

        // Fast path: 48 kHz stereo passthrough (0 math!)
        if self.src_rate == 48_000 && ch == 2 {
            out_48k_stereo.extend_from_slice(&input[..in_frames * 2]);
            return;
        }
        // Fast path: 48 kHz mono -> stereo duplicate
        if self.src_rate == 48_000 && ch == 1 {
            out_48k_stereo.reserve(in_frames * 2);
            for &s in &input[..in_frames] {
                out_48k_stereo.push(s);
                out_48k_stereo.push(s);
            }
            return;
        }

        let step = (self.src_rate as f64) / 48_000.0;
        let est = ((in_frames as f64) / step).ceil() as usize + 4;
        out_48k_stereo.reserve(est * 2);

        let get_lr = |idx: usize| -> (f32, f32) {
            if ch == 2 {
                (f32::from(input[idx * 2]), f32::from(input[idx * 2 + 1]))
            } else {
                let s = f32::from(input[idx]);
                (s, s)
            }
        };

        if !self.has_prev {
            let (l0, r0) = get_lr(0);
            self.prev_l = l0;
            self.prev_r = r0;
            self.has_prev = true;
        }

        // Index 0 represents `prev`, indices 1..=in_frames represent `input[0..in_frames]`
        let limit = in_frames as f64;
        while self.phase < limit {
            let i0 = self.phase.floor() as usize;
            let frac = (self.phase - (i0 as f64)) as f32;
            let (l0, r0) = if i0 == 0 {
                (self.prev_l, self.prev_r)
            } else {
                get_lr(i0 - 1)
            };
            let (l1, r1) = get_lr(i0.min(in_frames - 1));
            let l = (l0 + (l1 - l0) * frac).round().clamp(-32768.0, 32767.0) as i16;
            let r = (r0 + (r1 - r0) * frac).round().clamp(-32768.0, 32767.0) as i16;
            out_48k_stereo.push(l);
            out_48k_stereo.push(r);
            self.phase += step;
        }

        self.phase -= limit;
        let (last_l, last_r) = get_lr(in_frames - 1);
        self.prev_l = last_l;
        self.prev_r = last_r;
    }
}

/// Anti-aliased decimator converting 48 kHz stereo/mono ALSA capture to 8/16/24/32/48 kHz mono.
pub fn downsample_48k_to_mono(
    in_48k: &[i16],
    in_channels: u16,
    target_rate: u32,
    out_mono: &mut Vec<i16>,
) {
    let ch = usize::from(in_channels.clamp(1, 2));
    let frames = in_48k.len() / ch;
    let mono_at = |idx: usize| -> i32 {
        let base = idx * ch;
        if ch == 2 {
            (i32::from(in_48k[base]) + i32::from(in_48k[base + 1])) / 2
        } else {
            i32::from(in_48k[base])
        }
    };

    if target_rate == 32_000 {
        // Exact 3:2 rational downsample (48 kHz -> 32 kHz): every 3 input frames -> 2 output samples
        let groups = frames / 3;
        out_mono.reserve(groups * 2);
        for g in 0..groups {
            let s0 = mono_at(g * 3);
            let s1 = mono_at(g * 3 + 1);
            let s2 = mono_at(g * 3 + 2);
            let y0 = (2 * s0 + s1) / 3;
            let y1 = (s1 + 2 * s2) / 3;
            out_mono.push(y0.clamp(-32768, 32767) as i16);
            out_mono.push(y1.clamp(-32768, 32767) as i16);
        }
        return;
    }

    let factor = match target_rate {
        8_000 => 6usize,
        16_000 => 3usize,
        24_000 => 2usize,
        _ => 1usize,
    };
    let out_n = frames / factor;
    out_mono.reserve(out_n);
    for i in 0..out_n {
        let mut acc: i32 = 0;
        for k in 0..factor {
            acc += mono_at(i * factor + k);
        }
        out_mono.push((acc / (factor as i32)).clamp(-32768, 32767) as i16);
    }
}
