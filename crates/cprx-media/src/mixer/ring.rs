// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-lane stereo PCM ring buffer, fractional `Media` clock-drift resampler, and typed
//! track-switch de-click fade state.

use super::{MEDIA_DECLICK_FADE_FRAMES, PREFILL_FRAMES};
use std::collections::VecDeque;

pub(super) struct LaneRing {
    /// Interleaved `[L, R]` samples (`frames * 2`).
    pub(super) samples: VecDeque<i16>,
    max_frames: usize,
    prefill_frames: usize,
    pub(super) primed: bool,
    pub(super) trim_count: u64,
}

impl LaneRing {
    pub(super) fn new(max_frames: usize, prefill_frames: usize) -> Self {
        let initial_cap = max_frames.min(PREFILL_FRAMES * 4) * 2;
        Self {
            samples: VecDeque::with_capacity(initial_cap),
            max_frames,
            prefill_frames: prefill_frames.min(max_frames),
            primed: false,
            trim_count: 0,
        }
    }

    pub(super) fn set_prefill_frames(&mut self, prefill_frames: usize) {
        self.prefill_frames = prefill_frames.min(self.max_frames);
    }

    pub(super) fn push_stereo(&mut self, interleaved_lr: &[i16]) {
        let even_len = interleaved_lr.len() & !1;
        if even_len == 0 {
            return;
        }
        let slice = &interleaved_lr[..even_len];
        let max_samples = self.max_frames * 2;
        if self.samples.len() + slice.len() > max_samples {
            let drop_n = ((self.samples.len() + slice.len()) - max_samples) & !1;
            let actual = drop_n.min(self.samples.len());
            self.samples.drain(..actual);
            if actual > 0 {
                self.trim_count += 1;
            }
        }
        if slice.len() > max_samples {
            let keep_start = (slice.len() - max_samples) & !1;
            self.samples.extend(slice[keep_start..].iter().copied());
            self.trim_count += 1;
        } else {
            self.samples.extend(slice.iter().copied());
        }
        if self.samples.len() >= self.prefill_frames * 2 {
            self.primed = true;
        }
    }

    pub(super) fn pop_frame(&mut self) -> Option<(i16, i16)> {
        if !self.primed && self.samples.len() < self.prefill_frames * 2 {
            return None;
        }
        if self.samples.len() >= 2
            && let (Some(l), Some(r)) = (self.samples.pop_front(), self.samples.pop_front())
        {
            Some((l, r))
        } else {
            self.primed = false;
            None
        }
    }

    pub(super) fn force_prime_if_nonempty(&mut self) {
        if self.samples.len() >= 2 {
            self.primed = true;
        }
    }

    pub(super) fn clear(&mut self) {
        self.samples.clear();
        self.primed = false;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.samples.len() < 2
    }

    pub(super) fn len_frames(&self) -> usize {
        self.samples.len() / 2
    }

    pub(super) fn is_drainable(&self) -> bool {
        self.samples.len() >= 2 && (self.primed || self.samples.len() >= self.prefill_frames * 2)
    }
}

/// Phase-continuous fractional-step micro-resampler used exclusively on the `Media` lane to absorb
/// crystal clock drift (`±50..150 ppm`) and initial buffered bursts without zero-fill underruns or
/// hard trims. Passes samples through bit-exact when `ratio == 1.0` and `phase == 0.0`.
#[derive(Default)]
pub(super) struct MediaDriftResampler {
    initialized: bool,
    prev: (i16, i16),
    next: Option<(i16, i16)>,
    phase: f64,
}

impl MediaDriftResampler {
    pub(super) fn reset(&mut self) {
        self.initialized = false;
        self.prev = (0, 0);
        self.next = None;
        self.phase = 0.0;
    }

    pub(super) fn has_next(&self) -> bool {
        self.next.is_some()
    }

    pub(super) fn pop_frame(&mut self, ring: &mut LaneRing, ratio: f64) -> Option<(i16, i16)> {
        if !self.initialized {
            let first = ring.pop_frame()?;
            self.prev = first;
            self.next = None;
            self.phase = 0.0;
            self.initialized = true;
            return Some(first);
        }

        let step = ratio.clamp(0.995, 1.005);
        let next_phase = self.phase + step;
        let steps = next_phase.floor() as usize;
        let mut frac = next_phase - (steps as f64);
        if frac < 1e-9 {
            frac = 0.0;
        }

        for _ in 0..steps {
            if let Some(n) = self.next.take() {
                self.prev = n;
            } else if let Some(n) = ring.pop_frame() {
                self.prev = n;
            } else {
                self.reset();
                return None;
            }
        }

        if frac == 0.0 {
            self.phase = 0.0;
            return Some(self.prev);
        }

        let next = match self.next {
            Some(n) => n,
            None => match ring.pop_frame() {
                Some(n) => {
                    self.next = Some(n);
                    n
                }
                None => {
                    if steps > 0 {
                        // `self.prev` is a newly popped final frame — deliver it once, then reset
                        // cleanly so the next call observes the empty ring without repeating it.
                        let last = self.prev;
                        self.reset();
                        return Some(last);
                    }
                    // `steps == 0` means `self.prev` was already emitted; ring is dry.
                    self.reset();
                    return None;
                }
            },
        };

        self.phase = frac;
        let (l0, r0) = self.prev;
        let (l1, r1) = next;
        let f = frac as f32;
        let l = (f32::from(l0) + (f32::from(l1) - f32::from(l0)) * f)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        let r = (f32::from(r0) + (f32::from(r1) - f32::from(r0)) * f)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        Some((l, r))
    }
}

/// Typed click-free linear fade-out state (`MEDIA_DECLICK_FADE_FRAMES` = `96` frames = `2 ms`)
/// emitted when a freshly reopened `Media` stream clears a draining prior-track tail and re-arms
/// jitter prefill.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MediaDeclickFade {
    #[default]
    Idle,
    Fading {
        start: (i16, i16),
        remaining: u16,
    },
}

impl MediaDeclickFade {
    /// Arms a 2 ms de-click fade-out from `start` when non-zero audio was actively draining;
    /// resets to `Idle` if `start == (0, 0)`.
    pub fn arm(&mut self, start: (i16, i16)) {
        if start != (0, 0) {
            *self = Self::Fading {
                start,
                remaining: MEDIA_DECLICK_FADE_FRAMES,
            };
        } else {
            *self = Self::Idle;
        }
    }

    pub fn cancel(&mut self) {
        *self = Self::Idle;
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Fading { .. })
    }

    /// Emits the next linearly faded sample pair, transitioning back to `Idle` after the final
    /// exact-zero sample.
    pub fn next_sample(&mut self) -> Option<(i16, i16)> {
        let Self::Fading { start, remaining } = *self else {
            return None;
        };
        let next_rem = remaining.saturating_sub(1);
        let scale = f32::from(next_rem) / f32::from(MEDIA_DECLICK_FADE_FRAMES);
        let fl = (f32::from(start.0) * scale)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        let fr = (f32::from(start.1) * scale)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        *self = if next_rem > 0 {
            Self::Fading {
                start,
                remaining: next_rem,
            }
        } else {
            Self::Idle
        };
        Some((fl, fr))
    }
}
