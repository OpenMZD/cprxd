// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-dependency direct Linux kernel ALSA PCM ioctl driver (`/dev/snd/pcmC<card>D<dev>{p,c}`).
//!
//! Bypasses `libasound.so` and `/usr/share/alsa/alsa.conf` completely so `cprxd` runs natively
//! inside minimal initramfs environments with zero shared-library bloat. Struct layouts and
//! ioctl numbers are exact matches to Linux `<sound/asound.h>` (verified against 32-bit
//! `arm-linux-gnueabihf` GCC headers: `hw_params=604 B`, `sw_params=104 B`, `xferi=12 B`).

use std::io;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(test)]
mod tests;

/// Parses `"hw:0,0"`, `"plughw:1,2"`, `"default"`, etc. into `(card, device)`.
pub fn parse_alsa_card_dev(spec: &str) -> (u32, u32) {
    let s = spec.trim();
    if let Some(rest) = s
        .strip_prefix("hw:")
        .or_else(|| s.strip_prefix("plughw:"))
        .or_else(|| s.strip_prefix("front:"))
    {
        let mut parts = rest.split(',');
        let card = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0);
        let dev = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0);
        return (card, dev);
    }
    (0, 0)
}

/// Computes bounded low-latency fallback `PERIOD_SIZE` limits `(min_frames, max_frames)` around
/// `period_frames` (e.g. `480 -> (240, 1024)` = `5..21.3 ms @ 48 kHz`).
pub const fn fallback_period_bounds(period_frames: u32) -> (u32, u32) {
    let min_p = if period_frames / 2 > 128 {
        period_frames / 2
    } else {
        128
    };
    let doubled = period_frames.saturating_mul(2);
    let max_p = if doubled > 1024 { doubled } else { 1024 };
    (min_p, max_p)
}

/// Wraps an ALSA OS error with its exact failing stage (`open`, `HW_PARAMS_exact`, `HW_REFINE`,
/// `HW_PARAMS_fallback`, `SW_PARAMS`, `PREPARE`) and PCM device path while preserving `ErrorKind`.
pub fn alsa_stage_error(stage: &str, path: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("ALSA stage={stage} path={path}: {err}"))
}

/// Wraps a fallback ALSA negotiation error (`HW_REFINE` or `HW_PARAMS_fallback`) while preserving
/// both the `HW_PARAMS_exact` failure reason and the terminal fallback error's `ErrorKind`.
pub fn alsa_fallback_stage_error(
    stage: &str,
    path: &str,
    exact_err: &io::Error,
    err: io::Error,
) -> io::Error {
    io::Error::new(
        err.kind(),
        format!("ALSA stage={stage} path={path} (HW_PARAMS_exact={exact_err}): {err}"),
    )
}

/// Default ALSA playback period size (`10 ms @ 48 kHz`) preserving crisp Nav/Voice attack.
pub const ALSA_PLAYBACK_PERIOD_FRAMES: u32 = 480;
/// Default ALSA playback period count (`6 × 10 ms = 60 ms` DMA buffer, `20 ms` `start_threshold`)
/// protecting continuous playback against scheduling spikes without raising prompt latency.
pub const ALSA_PLAYBACK_PERIODS: u32 = 6;

/// Resolved Linux ALSA PCM stream parameters emitted once per playback open (`ALSA_PLAYBACK_OPEN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlsaStreamInfo {
    pub device: String,
    pub rate_hz: u32,
    pub channels: u16,
    pub period_frames: usize,
    pub buffer_frames: usize,
}

/// Abstract 48 kHz S16_LE stereo audio output sink (real Linux ALSA or deterministic test mock).
pub trait StereoPlaybackSink: Send {
    fn ensure_open(&mut self) -> io::Result<()>;
    fn is_open(&self) -> bool;
    fn write_frames(&mut self, interleaved_lr: &[i16]) -> io::Result<usize>;
    fn delay_frames(&self) -> Option<isize>;
    fn drop_and_prepare(&mut self);
    fn close(&mut self);
    /// Returns resolved stream parameters when currently open (for `ALSA_PLAYBACK_OPEN`).
    fn stream_info(&self) -> Option<AlsaStreamInfo> {
        None
    }
    /// Returns and resets the number of ALSA XRUN (`EPIPE`/`ESTRPIPE`) recoveries since the
    /// previous call.
    fn take_xrun_count(&mut self) -> u32 {
        0
    }
}
