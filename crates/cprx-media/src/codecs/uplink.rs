// SPDX-License-Identifier: GPL-3.0-or-later
//! Uplink microphone RTP audio encoder (`Opus` VoIP preferred or `L16Be` PCM).

use super::pcm::encode_i16_to_l16_be;
use super::{AudioCodecKind, AudioFormatSpec};
use opus_pure::{Application, OpusEncoder};

/// Uplink microphone encoder (Opus VoIP preferred or L16 BE PCM).
pub enum UplinkEncoder {
    L16Be,
    Opus { enc: Box<OpusEncoder>, spf: usize },
}

impl UplinkEncoder {
    pub fn new(spec: AudioFormatSpec, spf: u32) -> Result<Self, String> {
        match spec.codec {
            AudioCodecKind::Opus => {
                let sr = match spec.sample_rate {
                    16_000 | 24_000 | 48_000 => spec.sample_rate as i32,
                    _ => 48_000,
                };
                let mut enc = OpusEncoder::new(sr, 1, Application::Voip)
                    .map_err(|e| format!("Opus enc init: {e:?}"))?;
                enc.bitrate_bps = if spec.sample_rate <= 16_000 {
                    24_000
                } else {
                    32_000
                };
                enc.complexity = 4;
                let default_spf = (spec.sample_rate / 50) as usize;
                let frame_spf = if spf > 0 { spf as usize } else { default_spf };
                Ok(Self::Opus {
                    enc: Box::new(enc),
                    spf: frame_spf.clamp(160, 960),
                })
            }
            _ => Ok(Self::L16Be),
        }
    }

    pub fn encode(&mut self, mono_pcm: &[i16], out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::L16Be => {
                encode_i16_to_l16_be(mono_pcm, out);
                Ok(())
            }
            Self::Opus { enc, spf } => {
                out.clear();
                out.resize(512, 0);
                let n = enc
                    .encode_s16(mono_pcm, *spf, out)
                    .map_err(|e| format!("Opus encode error: {e:?}"))?;
                out.truncate(n);
                Ok(())
            }
        }
    }
}
