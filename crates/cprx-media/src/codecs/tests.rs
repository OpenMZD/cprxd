// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use opus_pure::{Application, OpusEncoder};

// Valid ISO/IEC 14496-3 raw AAC-LC stereo CPE (`max_sfb=0`) + `ID_END` access unit (1024 spf).
const RAW_AAC_LC_STEREO_SILENT: [u8; 6] = [0x21, 0x00, 0x00, 0x00, 0x00, 0x1C];
// Synthetic 1 kHz L / 1.5 kHz R stereo sine raw AAC-LC frames (44.1 kHz & 48 kHz).
const RAW_AAC_LC_44K1_SINE: &[u8] = &[
    0x21, 0x69, 0xC8, 0x00, 0x00, 0xFB, 0xFF, 0xF9, 0x92, 0x55, 0x88, 0x82, 0x10, 0x10, 0x80, 0x84,
    0x60, 0x46, 0xC6, 0xF1, 0x9E, 0xEB, 0xCF, 0xFF, 0xF1, 0x70, 0xB7, 0x8F, 0x31, 0xF9, 0x70, 0x09,
    0xDF, 0x7F, 0x7D, 0x07, 0xF8, 0xF8, 0xF8, 0x77, 0x3A, 0x16, 0x9F, 0x55, 0xA9, 0x8B, 0x97, 0xA0,
    0xCB, 0x49, 0xBE, 0x0D, 0x00, 0x50, 0x03, 0x41, 0x9C, 0x38, 0x2C, 0x0B, 0x45, 0xA3, 0x2C, 0x60,
    0xE1, 0x38, 0x0C, 0xF4, 0x37, 0x87, 0xAC, 0xF5, 0xCD, 0x7F, 0xFF, 0x79, 0x01, 0x6F, 0x22, 0x62,
    0x03, 0xD0, 0x2F, 0x45, 0xF3, 0xA0, 0xA0, 0xA3, 0xB6, 0x82, 0x82, 0x82, 0xA2, 0x14, 0x14, 0x76,
    0xD1, 0x45, 0x4A, 0xC2, 0x96, 0x23, 0xB0, 0x7C, 0xC9, 0xA9, 0x30, 0xC3, 0x01, 0x28, 0x82, 0x82,
    0x60, 0x66, 0x24, 0x26, 0x6D, 0x0E, 0x0C, 0xE0, 0xB0, 0x44, 0x70,
];
const RAW_AAC_LC_48K_SINE: &[u8] = &[
    0x21, 0x69, 0x84, 0x8B, 0x22, 0xC6, 0x41, 0x08, 0x08, 0x41, 0x28, 0xFE, 0x0C, 0xF9, 0x94, 0xEF,
    0xFF, 0xF7, 0xAE, 0x55, 0xCC, 0x44, 0x9B, 0xE2, 0x02, 0x1E, 0x72, 0xC0, 0x17, 0xF7, 0x36, 0x66,
    0x64, 0x7A, 0xDD, 0xD2, 0xB0, 0xBB, 0x63, 0x1F, 0x4D, 0x20, 0xB3, 0x4F, 0x4E, 0xAF, 0x81, 0xFD,
    0x7F, 0x30, 0x47, 0x33, 0x2C, 0x40, 0xE1, 0x08, 0x24, 0xBD, 0xF6, 0x9E, 0xB1, 0x3D, 0xFD, 0xE7,
    0xFF, 0xF8, 0x5B, 0xE7, 0x98, 0xC5, 0x3B, 0xC4, 0x0E, 0xEE, 0xE6, 0xD4, 0xB3, 0x33, 0x23, 0x93,
    0xBB, 0xB8, 0x81, 0xE3, 0xD6, 0xD4, 0xE3, 0xD6, 0x30, 0xC7, 0xBC, 0xA3, 0xAB, 0xC4, 0x2C, 0x60,
    0x3E, 0xFC,
];

#[test]
fn vector_7_l16_big_endian_roundtrip() {
    // Vector 7: stereo L = +0x1234, R = -1 (0xFFFF) -> 12 34 FF FF
    let wire = [0x12, 0x34, 0xFF, 0xFF, 0x80, 0x00, 0x7F, 0xFF];
    let mut pcm = Vec::new();
    decode_l16_be_to_i16(&wire, &mut pcm);
    assert_eq!(pcm, vec![0x1234i16, -1i16, i16::MIN, i16::MAX]);

    let mut re = Vec::new();
    encode_i16_to_l16_be(&pcm, &mut re);
    assert_eq!(re, wire);
}

#[test]
fn opus_16k_and_24k_decode_natively_at_48khz_with_plc_roundtrip() {
    // 1) 16 kHz Opus (AltAudio 101 nav voice, `format=0x10000000`, `spf=0` and `spf=320`)
    let spec16 = AudioFormatSpec::from_airplay_mask(1 << 28).unwrap();
    assert_eq!(spec16.codec, AudioCodecKind::Opus);
    assert_eq!(spec16.sample_rate, 16_000);
    assert_eq!(spec16.channels, 1);

    let mut enc16 = UplinkEncoder::new(spec16, 320).unwrap();
    let mut dec16 = DownlinkDecoder::new(spec16, 0).unwrap();
    assert_eq!(dec16.output_sample_rate(spec16), 48_000);

    let pcm16: Vec<i16> = (0..320)
        .map(|i| ((i as f32 * 0.25).sin() * 12_000.0) as i16)
        .collect();
    let mut pkt16 = Vec::new();
    enc16.encode(&pcm16, &mut pkt16).unwrap();
    assert!(!pkt16.is_empty() && pkt16.len() < 200);

    let mut out = Vec::new();
    dec16.decode(&pkt16, &mut out).unwrap();
    assert_eq!(
        out.len(),
        960,
        "16 kHz 20 ms Opus packet must decode natively to 960 samples @ 48 kHz"
    );
    assert!(dec16.decode_plc(&mut out));
    assert_eq!(
        out.len(),
        960,
        "16 kHz Opus PLC must emit 960 samples @ 48 kHz"
    );

    // 2) 24 kHz Opus (Siri voice, `format=0x20000000`, `spf=480`)
    let spec24 = AudioFormatSpec::from_airplay_mask(1 << 29).unwrap();
    assert_eq!(spec24.codec, AudioCodecKind::Opus);
    assert_eq!(spec24.sample_rate, 24_000);
    assert_eq!(spec24.channels, 1);

    let mut enc24 = UplinkEncoder::new(spec24, 480).unwrap();
    let mut dec24 = DownlinkDecoder::new(spec24, 480).unwrap();
    assert_eq!(dec24.output_sample_rate(spec24), 48_000);

    let pcm24: Vec<i16> = (0..480)
        .map(|i| ((i as f32 * 0.15).sin() * 12_000.0) as i16)
        .collect();
    let mut pkt24 = Vec::new();
    enc24.encode(&pcm24, &mut pkt24).unwrap();
    assert!(!pkt24.is_empty() && pkt24.len() < 200);

    dec24.decode(&pkt24, &mut out).unwrap();
    assert_eq!(
        out.len(),
        960,
        "24 kHz 20 ms Opus packet must decode natively to 960 samples @ 48 kHz"
    );
    assert!(dec24.decode_plc(&mut out));
    assert_eq!(
        out.len(),
        960,
        "24 kHz Opus PLC must emit 960 samples @ 48 kHz"
    );
}

#[test]
fn opus_48khz_omitted_spf_and_long_frames_decode_without_buffer_too_small() {
    let spec = AudioFormatSpec::from_airplay_mask(1 << 30).unwrap();
    assert_eq!(spec.codec, AudioCodecKind::Opus);
    assert_eq!(spec.sample_rate, 48_000);

    // Omitted spf (0) must derive 960 (20 ms @ 48 kHz) — NOT 480!
    let mut enc20 = UplinkEncoder::new(spec, 0).unwrap();
    let mut dec = DownlinkDecoder::new(spec, 0).unwrap();

    let pcm20: Vec<i16> = (0..960)
        .map(|i| ((i as f32 * 0.1).sin() * 10_000.0) as i16)
        .collect();
    let mut pkt20 = Vec::new();
    enc20.encode(&pcm20, &mut pkt20).unwrap();
    let mut out = Vec::new();
    dec.decode(&pkt20, &mut out).unwrap();
    assert_eq!(out.len(), 960);

    // Even a 40 ms (1920-sample) Opus frame must decode without BufferTooSmall (matches ios_wire_15_18_26.json)
    let fixture = include_str!("../../../../fixtures/ios_wire_15_18_26.json");
    assert!(fixture.contains("\"ios26_alert_40ms_omitted_spf\""));
    assert!(fixture.contains("\"encode_frame_samples\": 1920"));
    let mut enc40 = OpusEncoder::new(48_000, 1, Application::Voip).unwrap();
    let pcm40 = vec![1200i16; 1920];
    let mut pkt40 = vec![0u8; 512];
    let n40 = enc40.encode_s16(&pcm40, 1920, &mut pkt40).unwrap();
    dec.decode(&pkt40[..n40], &mut out).unwrap();
    assert_eq!(out.len(), 1920);
}

#[test]
fn aac_lc_decodes_44k1_and_48k_raw_frames_through_resampler() {
    // 1) 44.1 kHz stereo (`FMT_AAC_LC_44100_STEREO = 1 << 22`, ASC `[0x12, 0x10]`) raw AU + resampler
    let spec_44k = AudioFormatSpec::from_airplay_mask(1 << 22).unwrap();
    assert_eq!(spec_44k.codec, AudioCodecKind::AacLc);
    assert_eq!(spec_44k.sample_rate, 44_100);
    assert_eq!(spec_44k.channels, 2);
    let mut dec_44k = DownlinkDecoder::new(spec_44k, 1024).unwrap();
    let mut pcm_44k = Vec::new();
    dec_44k
        .decode(&RAW_AAC_LC_STEREO_SILENT, &mut pcm_44k)
        .expect("44.1 kHz silent raw AAC-LC stereo frame must decode");
    assert_eq!(pcm_44k.len(), 1024 * 2);
    // Decode 2 consecutive sine frames (IMDCT overlap-add primes on frame 1 -> full amplitude on frame 2)
    dec_44k
        .decode(RAW_AAC_LC_44K1_SINE, &mut pcm_44k)
        .expect("44.1 kHz sine frame 1 must decode");
    dec_44k
        .decode(RAW_AAC_LC_44K1_SINE, &mut pcm_44k)
        .expect("44.1 kHz sine frame 2 must decode");
    assert_eq!(
        pcm_44k.len(),
        1024 * 2,
        "1024 stereo frames = 2048 i16 samples"
    );
    let peak_44k = pcm_44k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    assert!(
        peak_44k > 2_000,
        "44.1 kHz AAC-LC sine must produce non-zero PCM signal, got peak={peak_44k}"
    );
    let mut rs_44k = Stereo48kResampler::new(spec_44k.sample_rate, spec_44k.channels);
    let mut out_48k = Vec::new();
    rs_44k.process(&pcm_44k, &mut out_48k);
    // 1024 frames @ 44.1 kHz -> ~1114..=1115 stereo frames @ 48 kHz (2228..=2230 samples)
    assert!(
        (2226..=2232).contains(&out_48k.len()),
        "unexpected 44.1k->48k resampled length: {}",
        out_48k.len()
    );
    assert!(out_48k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0) > 2_000);

    // 2) 48 kHz stereo (`FMT_AAC_LC_48000_STEREO = 1 << 23`, ASC `[0x11, 0x90]`) raw AU -> exact passthrough
    let spec_48k = AudioFormatSpec::from_airplay_mask(1 << 23).unwrap();
    assert_eq!(spec_48k.codec, AudioCodecKind::AacLc);
    assert_eq!(spec_48k.sample_rate, 48_000);
    assert_eq!(spec_48k.channels, 2);
    let mut dec_48k = DownlinkDecoder::new(spec_48k, 1024).unwrap();
    let mut pcm_48k = Vec::new();
    dec_48k
        .decode(RAW_AAC_LC_48K_SINE, &mut pcm_48k)
        .expect("48 kHz sine frame 1 must decode");
    dec_48k
        .decode(RAW_AAC_LC_48K_SINE, &mut pcm_48k)
        .expect("48 kHz sine frame 2 must decode");
    assert_eq!(pcm_48k.len(), 1024 * 2);
    let peak_48k = pcm_48k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    assert!(
        peak_48k > 2_000,
        "48 kHz AAC-LC sine must produce non-zero PCM signal, got peak={peak_48k}"
    );
    let mut rs_48k = Stereo48kResampler::new(spec_48k.sample_rate, spec_48k.channels);
    rs_48k.process(&pcm_48k, &mut out_48k);
    assert_eq!(out_48k.len(), 1024 * 2);
    assert_eq!(out_48k, pcm_48k);
}

#[test]
fn aac_lc_rfc3640_framing_and_resampler_rate_conversions() {
    let spec_44k = AudioFormatSpec::from_airplay_mask(1 << 22).unwrap();
    let mut dec_44k = DownlinkDecoder::new(spec_44k, 1024).unwrap();
    let mut pcm_44k = Vec::new();
    dec_44k.decode(RAW_AAC_LC_44K1_SINE, &mut pcm_44k).unwrap();

    // 1) Single-AU RFC 3640 AAC-hbr framed packet (`AU-headers-length = 16 bits`)
    let mut rfc_single = Vec::new();
    rfc_single.extend_from_slice(&16u16.to_be_bytes());
    rfc_single.extend_from_slice(&((RAW_AAC_LC_44K1_SINE.len() as u16) << 3).to_be_bytes());
    rfc_single.extend_from_slice(RAW_AAC_LC_44K1_SINE);
    assert_eq!(
        extract_rfc3640_aac_hbr_aus(&rfc_single),
        Some(vec![RAW_AAC_LC_44K1_SINE])
    );
    dec_44k
        .decode(&rfc_single, &mut pcm_44k)
        .expect("single-AU RFC 3640 AAC-LC must decode");
    assert_eq!(pcm_44k.len(), 1024 * 2);
    assert!(pcm_44k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0) > 2_000);

    // 2) Multi-AU (2 AUs) RFC 3640 AAC-hbr packet (`AU-headers-length = 32 bits`)
    let spec_48k = AudioFormatSpec::from_airplay_mask(1 << 23).unwrap();
    let mut dec_48k = DownlinkDecoder::new(spec_48k, 1024).unwrap();
    let mut pcm_48k = Vec::new();
    let mut rfc_multi = Vec::new();
    rfc_multi.extend_from_slice(&32u16.to_be_bytes());
    rfc_multi.extend_from_slice(&((RAW_AAC_LC_48K_SINE.len() as u16) << 3).to_be_bytes());
    rfc_multi.extend_from_slice(&((RAW_AAC_LC_STEREO_SILENT.len() as u16) << 3).to_be_bytes());
    rfc_multi.extend_from_slice(RAW_AAC_LC_48K_SINE);
    rfc_multi.extend_from_slice(&RAW_AAC_LC_STEREO_SILENT);
    dec_48k
        .decode(&rfc_multi, &mut pcm_48k)
        .expect("multi-AU RFC 3640 AAC-LC must decode");
    assert_eq!(pcm_48k.len(), 2048 * 2);

    // 3) Malformed / out-of-bounds RFC 3640 headers must never match or panic
    assert_eq!(extract_rfc3640_aac_hbr_aus(&[]), None);
    assert_eq!(
        extract_rfc3640_aac_hbr_aus(&[0x00, 0x00, 0x00, 0x30, 0x21]),
        None
    );
    assert_eq!(
        extract_rfc3640_aac_hbr_aus(&[0x00, 0x18, 0x00, 0x30, 0x21]),
        None
    );
    assert_eq!(
        extract_rfc3640_aac_hbr_aus(&[0x00, 0x10, 0xFF, 0xF8, 0x21]),
        None
    );
    assert_eq!(
        extract_rfc3640_aac_hbr_aus(&[0x00, 0x10, 0x00, 0x00, 0x21]),
        None
    );
    assert_eq!(extract_rfc3640_aac_hbr_aus(&RAW_AAC_LC_STEREO_SILENT), None);

    // 4) Verify 24 kHz -> 48 kHz mono-to-stereo & 48 kHz -> 16/32 kHz mic downsampling
    let mut rs = Stereo48kResampler::new(24_000, 1);
    let in_24k: Vec<i16> = (0..480).map(|i| (i * 20) as i16).collect();
    let mut out_rs = Vec::new();
    rs.process(&in_24k, &mut out_rs);
    // 480 mono frames @ 24k -> 960 stereo frames @ 48k (1920 i16 samples)
    assert_eq!(out_rs.len(), 960 * 2);

    let mut mono16 = Vec::new();
    downsample_48k_to_mono(&out_rs, 2, 16_000, &mut mono16);
    assert_eq!(mono16.len(), 320);

    // Exact 3:2 rational downsample for 32 kHz telephony (960 stereo frames @ 48k -> 640 @ 32k)
    let mut mono32 = Vec::new();
    let dc_48k = vec![10_000i16; 960 * 2];
    downsample_48k_to_mono(&dc_48k, 2, 32_000, &mut mono32);
    assert_eq!(mono32.len(), 640);
    assert!(mono32.iter().all(|&s| s == 10_000));
}
