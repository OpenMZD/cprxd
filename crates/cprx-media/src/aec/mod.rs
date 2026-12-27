// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room pure-Rust Acoustic Echo Canceller (AEC) for CarPlay duplex telephony uplink.
//!
//! Architecture:
//! - Same-clock-domain 48 kHz mono far-end playback reference tap (`AecRefRing`), strictly lock-free
//!   SPSC using only 32-bit atomics (`AtomicU32` + `AtomicBool`, zero 64-bit atomics, zero `unsafe`).
//! - Zero overhead when idle or on non-telephony streams (Siri / `speechRecognition` / media bypass
//!   the AEC completely; `cprx-alsa-mix` performs only a single `AtomicBool` load per 10 ms period).
//! - 13-tap anti-aliased `3:1` FIR decimation (`48 kHz -> 16 kHz`) + 50 Hz DC-blocker on both near-end
//!   microphone and far-end reference.
//! - Two-path (Foreground + Background) Constrained Partitioned Block Frequency-Domain Adaptive Filter
//!   (PBFDAF, `B = 128`, `N = 256`, `M = 12` partitions = `1,536` taps = `96 ms` acoustic + ALSA tail)
//!   using a clean-room radix-2 real-to-complex 256-point FFT (packed 128-point complex FFT).
//! - Correlation + energy Double-Talk Detector (DTD) freezing background adaptation during near-end
//!   speech while the two-path foreground supervisor prevents filter divergence, followed by a gentle
//!   single-talk residual echo suppressor that stays strictly transparent (`1.0`) during double-talk
//!   and pure near-end speech.

mod dsp;
mod filter;
mod ref_ring;

#[cfg(test)]
mod tests;

pub use filter::TelephonyAec;
pub use ref_ring::{AecRefConsumerGuard, AecRefRing};

/// Capacity of the 48 kHz mono far-end reference SPSC ring (`170.6 ms`, power of 2).
pub const AEC_REF_RING_CAP: usize = 8_192;
pub(crate) const AEC_REF_RING_MASK: usize = AEC_REF_RING_CAP - 1;
/// Trim backlog if capture lags playback by more than `40 ms` (`1,920` samples @ 48 kHz), keeping
/// reference-to-mic offset well inside the `96 ms` adaptive tail.
pub(crate) const AEC_REF_MAX_BACKLOG: usize = 1_920;

/// Internal AEC processing rate (`16 kHz` wideband telephony).
pub const AEC_INTERNAL_RATE_HZ: u32 = 16_000;
/// Overlap-save PBFDAF block length (`128` samples = `8 ms` @ 16 kHz).
pub const AEC_BLOCK_SIZE: usize = 128;
pub(crate) const AEC_FFT_LEN: usize = AEC_BLOCK_SIZE * 2; // 256
pub(crate) const AEC_HALF_BINS: usize = AEC_BLOCK_SIZE + 1; // 129
/// Number of `8 ms` frequency-domain partitions (`12 * 128 = 1,536` taps = `96 ms` tail).
pub const AEC_PARTITIONS: usize = 12;
/// Number of partitions constrained per `8 ms` block (full `12`-partition sweep every `16 ms`).
pub(crate) const CONSTRAIN_PER_BLOCK: usize = 6;

pub(crate) const PCM_TO_F32: f32 = 1.0 / 32_768.0;
pub(crate) const F32_TO_PCM: f32 = 32_768.0;
/// Far-end active energy threshold across the 96 ms tail (~RMS 22 / 32768).
pub(crate) const FAR_ACTIVE_TAIL_ENERGY: f32 = 6.0e-5;
/// Overlap-save PBFDAF step size (`N = 2*B` zero-padded error halves gradient norm, so `1.1`
/// equals an effective `0.55` normalized NLMS step size: rapid convergence, unconditional stability).
pub(crate) const NLMS_MU: f32 = 1.1;
pub(crate) const NLMS_REG_EPS: f32 = 1.0e-3;
pub(crate) const DC_BLOCK_ALPHA: f32 = 0.98;
pub(crate) const DOUBLE_TALK_HOLD_BLOCKS: u8 = 10; // 80 ms hangover
