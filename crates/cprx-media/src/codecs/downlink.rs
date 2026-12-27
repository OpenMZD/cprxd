// SPDX-License-Identifier: GPL-3.0-or-later
//! Downlink RTP audio decoders (`L16Be`, `AacLc`, `Opus`) and uplink microphone encoder.

use super::pcm::{decode_l16_be_to_i16, encode_i16_to_l16_be};
use super::{AudioCodecKind, AudioFormatSpec};
use opus_pure::{Application, OpusDecoder, OpusEncoder};
use symphonia_codec_aac::AacDecoder;
use symphonia_core::audio::SampleBuffer;
use symphonia_core::codecs::{CODEC_TYPE_AAC, CodecParameters, Decoder, DecoderOptions};
use symphonia_core::formats::Packet;

/// Native Opus downlink decode output sample rate (48 kHz matches the ALSA mixer directly).
pub const OPUS_NATIVE_DECODE_RATE_HZ: u32 = 48_000;

/// Extracts ISO/IEC 14496-3 AAC Access Unit slices from an RFC 3640 `AAC-hbr` RTP payload
/// (`2 B` `AU-headers-length` in bits + `N * 2 B` 13-bit AU-size / 3-bit AU-index headers + AUs).
/// Returns `None` unless the header length is a valid non-zero multiple of 16 bits (`1..=16` AUs),
/// every AU has non-zero size, and the sum of all AU sizes matches the exact payload tail length.
pub fn extract_rfc3640_aac_hbr_aus(payload: &[u8]) -> Option<Vec<&[u8]>> {
    if payload.len() < 5 {
        return None;
    }
    let au_hdr_bits = u16::from_be_bytes([payload[0], payload[1]]);
    if au_hdr_bits == 0 || !au_hdr_bits.is_multiple_of(16) {
        return None;
    }
    let au_count = usize::from(au_hdr_bits / 16);
    if au_count > 16 {
        return None;
    }
    let data_start = 2usize.checked_add(au_count.checked_mul(2)?)?;
    if payload.len() <= data_start {
        return None;
    }
    let mut aus = Vec::with_capacity(au_count);
    let mut offset = data_start;
    for i in 0..au_count {
        let hdr_off = 2 + i * 2;
        let au_hdr = u16::from_be_bytes([payload[hdr_off], payload[hdr_off + 1]]);
        let au_size = usize::from(au_hdr >> 3);
        if au_size == 0 {
            return None;
        }
        let end = offset.checked_add(au_size)?;
        if end > payload.len() {
            return None;
        }
        aus.push(&payload[offset..end]);
        offset = end;
    }
    if offset != payload.len() {
        return None;
    }
    Some(aus)
}

fn decode_single_aac_au(
    dec: &mut AacDecoder,
    sample_buf: &mut Option<SampleBuffer<i16>>,
    au: &[u8],
    out: &mut Vec<i16>,
) -> Result<(), String> {
    let pkt = Packet::new_from_slice(0, 0, 1024, au);
    let decoded = dec
        .decode(&pkt)
        .map_err(|e| format!("AAC-LC decode error: {e}"))?;
    let frames = decoded.frames();
    if frames == 0 {
        return Ok(());
    }
    let spec = *decoded.spec();
    let sbuf = sample_buf.get_or_insert_with(|| SampleBuffer::new(frames as u64, spec));
    if sbuf.capacity() < frames * spec.channels.count() {
        *sbuf = SampleBuffer::new(frames as u64, spec);
    }
    sbuf.copy_interleaved_ref(decoded);
    out.extend_from_slice(sbuf.samples());
    Ok(())
}

/// Unified stateful downlink RTP audio decoder (L16 BE PCM, AAC-LC raw/RFC 3640 AU, or Opus RFC 6716).
///
/// All Opus streams (16 kHz, 24 kHz, or 48 kHz wire format) are decoded natively at `48,000 Hz` so
/// RFC 6716's built-in high-order SILK/CELT resampler eliminates linear upsampling aliasing.
pub enum DownlinkDecoder {
    L16Be,
    AacLc {
        dec: Box<AacDecoder>,
        sample_buf: Option<SampleBuffer<i16>>,
    },
    Opus {
        dec: Box<OpusDecoder>,
        channels: usize,
        plc_spf: usize,
        max_frame_size: usize,
    },
}

impl DownlinkDecoder {
    pub fn new(spec: AudioFormatSpec, spf: u32) -> Result<Self, String> {
        match spec.codec {
            AudioCodecKind::L16Be => Ok(Self::L16Be),
            AudioCodecKind::AacLc => {
                // Out-of-band 2-byte ISO 14496-3 AudioSpecificConfig (no ADTS on wire!)
                let asc: [u8; 2] = match spec.sample_rate {
                    44_100 => [0x12, 0x10],
                    _ => [0x11, 0x90], // 48 kHz stereo AAC-LC
                };
                let mut params = CodecParameters::new();
                params
                    .for_codec(CODEC_TYPE_AAC)
                    .with_sample_rate(spec.sample_rate)
                    .with_extra_data(Box::from(asc));
                let dec = AacDecoder::try_new(&params, &DecoderOptions::default())
                    .map_err(|e| format!("AAC-LC init failed: {e}"))?;
                Ok(Self::AacLc {
                    dec: Box::new(dec),
                    sample_buf: None,
                })
            }
            AudioCodecKind::Opus => {
                let sr = OPUS_NATIVE_DECODE_RATE_HZ as i32;
                let ch = usize::from(spec.channels.clamp(1, 2));
                let dec = OpusDecoder::new(sr, ch).map_err(|e| format!("Opus dec init: {e:?}"))?;
                // Scale advertised `spf` (expressed at negotiated wire `spec.sample_rate`) to 48 kHz,
                // defaulting to 960 frames (20 ms @ 48 kHz) when `spf == 0`.
                let default_spf = (OPUS_NATIVE_DECODE_RATE_HZ as usize) / 50; // 960 (20 ms)
                let scaled_spf = if spf > 0 {
                    let wire_sr = u64::from(spec.sample_rate.max(8_000));
                    let raw = (u64::from(spf).saturating_mul(u64::from(OPUS_NATIVE_DECODE_RATE_HZ))
                        / wire_sr) as usize;
                    // Opus PLC requires a multiple of 2.5 ms (120 frames @ 48 kHz).
                    if (120..=2_880).contains(&raw) && raw.is_multiple_of(120) {
                        raw
                    } else {
                        default_spf
                    }
                } else {
                    default_spf
                };
                // Always size Opus decode capacity for up to max RFC 6716 60 ms packets (2880 @ 48 kHz)
                // so 20/40/60 ms frames or omitted `spf` never trigger `BufferTooSmall`.
                let max_frame_size =
                    ((OPUS_NATIVE_DECODE_RATE_HZ as usize * 60) / 1000).max(scaled_spf);
                Ok(Self::Opus {
                    dec: Box::new(dec),
                    channels: ch,
                    plc_spf: scaled_spf,
                    max_frame_size,
                })
            }
        }
    }

    /// Returns the actual PCM output sample rate produced by [`Self::decode`] and [`Self::decode_plc`].
    ///
    /// Opus always decodes natively at `48,000 Hz` regardless of negotiated wire rate (`16/24/48 kHz`).
    pub const fn output_sample_rate(&self, spec: AudioFormatSpec) -> u32 {
        match self {
            Self::Opus { .. } => OPUS_NATIVE_DECODE_RATE_HZ,
            Self::L16Be | Self::AacLc { .. } => spec.sample_rate,
        }
    }

    /// Decodes one decrypted RTP payload into native `i16` interleaved samples.
    pub fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> Result<(), String> {
        match self {
            Self::L16Be => {
                decode_l16_be_to_i16(payload, out);
                Ok(())
            }
            Self::AacLc { dec, sample_buf } => {
                out.clear();
                if payload.is_empty() {
                    return Ok(());
                }
                if let Some(aus) = extract_rfc3640_aac_hbr_aus(payload) {
                    let mut rfc_ok = true;
                    let mut first_err: Option<String> = None;
                    for (idx, au) in aus.iter().enumerate() {
                        if let Err(e) = decode_single_aac_au(dec, sample_buf, au, out) {
                            if idx == 0 {
                                // Guard against a rare raw-AU prefix collision: fall back to raw AU.
                                out.clear();
                                rfc_ok = false;
                                first_err = Some(e);
                                break;
                            }
                            out.clear();
                            return Err(e);
                        }
                    }
                    if rfc_ok {
                        return Ok(());
                    }
                    // Fallback to direct raw AU decode; if that also fails, surface the error.
                    return decode_single_aac_au(dec, sample_buf, payload, out)
                        .map_err(|raw_err| first_err.unwrap_or(raw_err));
                }
                decode_single_aac_au(dec, sample_buf, payload, out)
            }
            Self::Opus {
                dec,
                channels,
                plc_spf,
                max_frame_size,
            } => {
                out.clear();
                out.resize((*max_frame_size) * (*channels), 0);
                let n = dec
                    .decode_s16(payload, *max_frame_size, out)
                    .map_err(|e| format!("Opus decode error: {e:?}"))?;
                // Track live decoded packet duration at 48 kHz so PLC matches 20/40/60 ms frames.
                if (120..=2_880).contains(&n) && n.is_multiple_of(120) {
                    *plc_spf = n;
                }
                out.truncate(n * (*channels));
                Ok(())
            }
        }
    }

    /// Generates one packet-loss concealment frame (supported natively at 48 kHz on Opus).
    pub fn decode_plc(&mut self, out: &mut Vec<i16>) -> bool {
        if let Self::Opus {
            dec,
            channels,
            plc_spf,
            ..
        } = self
        {
            out.clear();
            out.resize((*plc_spf) * (*channels), 0);
            if let Ok(n) = dec.decode_s16(&[], *plc_spf, out) {
                out.truncate(n * (*channels));
                return true;
            }
        }
        false
    }
}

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
