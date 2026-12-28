// SPDX-License-Identifier: GPL-3.0-or-later
//! 100% GPL-3.0-compatible CarPlay Audio Codecs (`L16 BE PCM`, `AAC-LC`, `Opus`) & Resamplers
//! (`docs/WIRE_SPEC.md` §§8.2 & 11.1 — ZERO `fdk-aac`).

mod downlink;
mod pcm;
mod resample;
mod uplink;

#[cfg(test)]
mod tests;

pub use downlink::{DownlinkDecoder, OPUS_NATIVE_DECODE_RATE_HZ, extract_rfc3640_aac_hbr_aus};
pub use pcm::{decode_l16_be_to_i16, encode_i16_to_l16_be};
pub use resample::{Stereo48kResampler, downsample_48k_to_mono};
pub use uplink::UplinkEncoder;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodecKind {
    L16Be,
    AacLc,
    Opus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormatSpec {
    pub codec: AudioCodecKind,
    pub sample_rate: u32,
    pub channels: u8,
}

impl AudioFormatSpec {
    /// Decodes an AirPlay `SETUP` `audioFormat` single-bit mask (`docs/WIRE_SPEC.md` §8.2).
    pub fn from_airplay_mask(mask: u64) -> Option<Self> {
        // Check Opus first, then AAC-LC, then L16 PCM
        if (mask & (1 << 30)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 48_000,
                channels: 1,
            });
        }
        if (mask & (1 << 29)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 24_000,
                channels: 1,
            });
        }
        if (mask & (1 << 28)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 16_000,
                channels: 1,
            });
        }
        if (mask & (1 << 23)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::AacLc,
                sample_rate: 48_000,
                channels: 2,
            });
        }
        if (mask & (1 << 22)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::AacLc,
                sample_rate: 44_100,
                channels: 2,
            });
        }
        if (mask & (1 << 15)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 48_000,
                channels: 2,
            });
        }
        if (mask & (1 << 14)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 48_000,
                channels: 1,
            });
        }
        if (mask & (1 << 11)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 44_100,
                channels: 2,
            });
        }
        if (mask & (1 << 10)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 44_100,
                channels: 1,
            });
        }
        if (mask & (1 << 8)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 32_000,
                channels: 1,
            });
        }
        if (mask & (1 << 6)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 24_000,
                channels: 1,
            });
        }
        if (mask & (1 << 4)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 16_000,
                channels: 1,
            });
        }
        if (mask & (1 << 2)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 8_000,
                channels: 1,
            });
        }
        None
    }
}
