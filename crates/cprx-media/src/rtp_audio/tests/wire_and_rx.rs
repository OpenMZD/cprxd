// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::wire::ip_matches_peer;
use super::super::*;
use super::{RAW_AAC_LC_STEREO_SILENT, base_stream_cfg, spawn_dummy_mixer};
use crate::codecs::{AudioFormatSpec, UplinkEncoder, encode_i16_to_l16_be};
use cprx_hap::hkdf::derive_data_stream_keys;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn vector_7_rtp_chacha20_poly1305_encrypt_decrypt_and_aad_binding() {
    let key = [0x42u8; 32];
    let l16_wire = [0x12u8, 0x34, 0xFF, 0xFF];
    let mut pkt = Vec::new();
    encrypt_rtp_packet(
        &key,
        RtpPacketHeader {
            pt: 100,
            marker: true,
            seq: 1,
            timestamp: 960,
            ssrc: 0x1234_5678,
            nonce_counter: 0,
        },
        &l16_wire,
        &mut pkt,
    );

    // Exact Vector 7 12-byte RTP header
    assert_eq!(
        &pkt[..12],
        &[
            0x80, 0xE4, 0x00, 0x01, 0x00, 0x00, 0x03, 0xC0, 0x12, 0x34, 0x56, 0x78
        ]
    );
    assert_eq!(pkt.len(), l16_wire.len() + 36);
    assert_eq!(&pkt[pkt.len() - 8..], &[0u8; 8]);

    // Tampering with timestamp (AAD) must fail authentication
    let mut tampered = pkt.clone();
    tampered[7] ^= 0x01;
    assert!(decrypt_rtp_in_place(&key, &mut tampered).is_none());

    // Valid decrypt returns exact PT=100, seq=1, ts=960, L16 BE payload
    let (pt, seq, ts, pt_bytes) = decrypt_rtp_in_place(&key, &mut pkt).unwrap();
    assert_eq!((pt, seq, ts), (100, 1, 960));
    assert_eq!(pt_bytes, &l16_wire);
}

#[test]
fn rtcp_0xd6_decrypt_accepts_ios_zeroed_prefix_and_standard_header_and_rejects_tampered() {
    let key = [0x5Au8; 32];
    let payload_plain = [0x21u8, 0x00, 0x00, 0x00, 0x00, 0x1C];
    let mut enc_rtp = Vec::new();
    encrypt_rtp_packet(
        &key,
        RtpPacketHeader {
            pt: 0x60,
            marker: false,
            seq: 0x5b1f,
            timestamp: 0x0000_f000,
            ssrc: 0,
            nonce_counter: 0x3c,
        },
        &payload_plain,
        &mut enc_rtp,
    );

    // 1) Standard encapsulated RTP header (`[0x80, 0x60]`): decrypts cleanly via 0xD6
    let mut std_d6 = Vec::with_capacity(4 + enc_rtp.len());
    let words = ((enc_rtp.len() / 4) as u16).to_be_bytes();
    std_d6.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
    std_d6.extend_from_slice(&enc_rtp);
    let (pt, seq, ts, plain) =
        decrypt_rtcp_retransmit_in_place(&key, &mut std_d6).expect("standard 0xD6 must pass");
    assert_eq!((pt, seq, ts), (0x60, 0x5b1f, 0x0000_f000));
    assert_eq!(plain, &payload_plain);

    // 2) Live iOS CarPlay MainHighAudio 0xD6 wire layout (`inner[0..2] == [0x00, 0x00]`)
    let mut ios_d6 = Vec::with_capacity(4 + enc_rtp.len());
    ios_d6.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
    ios_d6.extend_from_slice(&enc_rtp);
    ios_d6[4] = 0x00;
    ios_d6[5] = 0x00;
    let mut ios_d6_for_decrypt = ios_d6.clone();
    let (pt2, seq2, ts2, plain2) = decrypt_rtcp_retransmit_in_place(&key, &mut ios_d6_for_decrypt)
        .expect("iOS zeroed-prefix 0xD6 must pass Poly1305 AEAD");
    assert_eq!((pt2, seq2, ts2), (0x00, 0x5b1f, 0x0000_f000));
    assert_eq!(plain2, &payload_plain);

    // 3) Strict dataPort `decrypt_rtp_in_place` MUST still reject `[0x00, 0x00]` prefix!
    let mut zero_data = enc_rtp.clone();
    zero_data[0] = 0x00;
    zero_data[1] = 0x00;
    assert!(decrypt_rtp_in_place(&key, &mut zero_data).is_none());

    // 4) Tampered inner prefix -> rejected
    for bad in [[0x00u8, 0x60], [0x40, 0x00], [0x01, 0x00]] {
        let mut tampered = ios_d6.clone();
        tampered[4] = bad[0];
        tampered[5] = bad[1];
        assert!(decrypt_rtcp_retransmit_in_place(&key, &mut tampered).is_none());
    }

    // 5) Bad outer PT / version / truncated / tampered AAD / tampered Poly1305 tag -> rejected
    let mut bad_pt = ios_d6.clone();
    bad_pt[1] = RTCP_PT_RETRANSMIT_REQ;
    assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_pt).is_none());

    let mut bad_ver = ios_d6.clone();
    bad_ver[0] = 0x00;
    assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_ver).is_none());

    let mut truncated = ios_d6[..39].to_vec();
    assert!(decrypt_rtcp_retransmit_in_place(&key, &mut truncated).is_none());

    let mut bad_aad = ios_d6.clone();
    bad_aad[8] ^= 0x01;
    assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_aad).is_none());

    let mut bad_tag = ios_d6.clone();
    let tag_idx = bad_tag.len() - 10;
    bad_tag[tag_idx] ^= 0x80;
    assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_tag).is_none());

    // 6) Dual-stack peer IP matching (IPv4 vs IPv4-mapped IPv6)
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103));
    let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 100, 103).to_ipv6_mapped());
    let other_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 200));
    let v6_ll = IpAddr::V6("fe80::14ea:835b:9d90:20aa".parse::<Ipv6Addr>().unwrap());
    assert!(ip_matches_peer(mapped, v4));
    assert!(ip_matches_peer(v4, mapped));
    assert!(!ip_matches_peer(other_v4, v4));
    assert!(!ip_matches_peer(v6_ll, v4));
    assert!(ip_matches_peer(v6_ll, v6_ll));
}

#[test]
fn audio_rx_err_limiter_logs_first_and_reports_suppressed_after_interval() {
    let t0 = Instant::now();
    let mut lim = AudioRxErrLimiter::new(Duration::from_secs(5));
    assert_eq!(lim.record(t0), Some(0));
    assert_eq!(lim.record(t0 + Duration::from_secs(1)), None);
    assert_eq!(lim.record(t0 + Duration::from_secs(4)), None);
    assert_eq!(lim.record(t0 + Duration::from_secs(5)), Some(2));
    assert_eq!(lim.record(t0 + Duration::from_secs(10)), Some(0));
}

#[test]
fn rtp_audio_stream_logs_decrypt_and_decode_errors_instead_of_swallowing() {
    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let secret = [0x33u8; 32];
    let conn_id = 42u64;
    let logs: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_c = Arc::clone(&logs);

    let cfg = base_stream_cfg(102, conn_id, 1 << 22, "media", 1024, secret);
    let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |ev| {
        logs_c.lock().unwrap().push(ev);
    })
    .expect("spawn rtp audio stream");
    assert!(ports.control_port.is_some());

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx.send_to(
        &[0x80, 0x66, 0x00, 0x01, 0xAA, 0xBB],
        ("127.0.0.1", ports.data_port),
    )
    .unwrap();

    let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
    let mut bad_aac_pkt = Vec::new();
    encrypt_rtp_packet(
        &rx_key,
        RtpPacketHeader {
            pt: 102,
            marker: true,
            seq: 1,
            timestamp: 1024,
            ssrc: 0,
            nonce_counter: 0,
        },
        &[0x21, 0x00],
        &mut bad_aac_pkt,
    );
    tx.send_to(&bad_aac_pkt, ("127.0.0.1", ports.data_port))
        .unwrap();

    for _ in 0..40 {
        let g = logs.lock().unwrap();
        if g.iter()
            .any(|ev| matches!(ev, RtpAudioEvent::Error(l) if l.contains("kind=decrypt")))
            && g.iter()
                .any(|ev| matches!(ev, RtpAudioEvent::Error(l) if l.contains("kind=decode")))
        {
            break;
        }
        drop(g);
        thread::sleep(Duration::from_millis(15));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let got = logs.lock().unwrap();
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Error(l) if l.contains("AUDIO_RX_ERR: stream_type=102 kind=decrypt"))
    }));
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Error(l) if l.contains("AUDIO_RX_ERR: stream_type=102 kind=decode") && l.contains("hex_prefix=2100"))
    }));
    let snap = handle.stats_snapshot();
    assert_eq!(snap.decrypt_errs, 1);
    assert_eq!(snap.decode_errs, 1);
    assert_eq!(snap.rx_packets, 0);
    assert_eq!(snap.rx_frames, 0);
}

#[test]
fn rtp_audio_stream_logs_peak_i16_signal_and_tracks_close_totals() {
    assert_eq!(peak_abs_i16(&[]), 0);
    assert_eq!(peak_abs_i16(&[0, 0, -500, 1200]), 1200);
    assert_eq!(peak_abs_i16(&[i16::MIN, 100]), 32_768);

    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let secret = [0x55u8; 32];
    let conn_id = 77u64;
    let logs: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_c = Arc::clone(&logs);

    let cfg = base_stream_cfg(100, conn_id, 1 << 15, "media", 0, secret);
    let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |ev| {
        logs_c.lock().unwrap().push(ev);
    })
    .expect("spawn rtp L16 stream");
    assert_eq!(ports.control_port, None);

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;

    let mut wire = Vec::new();
    let mut pkt = Vec::new();
    let mut send_pcm = |seq: u16, ts: u32, nonce: u64, samples: &[i16]| {
        encode_i16_to_l16_be(samples, &mut wire);
        encrypt_rtp_packet(
            &rx_key,
            RtpPacketHeader {
                pt: 100,
                marker: seq == 1,
                seq,
                timestamp: ts,
                ssrc: 1,
                nonce_counter: nonce,
            },
            &wire,
            &mut pkt,
        );
        tx.send_to(&pkt, ("127.0.0.1", ports.data_port)).unwrap();
    };

    send_pcm(1, 0, 0, &[0i16; 16]);
    let mut samples2 = [0i16; 16];
    samples2[3] = -18_432;
    send_pcm(2, 8, 1, &samples2);
    let mut samples3 = [0i16; 16];
    samples3[4] = 25_000;
    send_pcm(3, 16, 2, &samples3);

    for _ in 0..40 {
        if handle.stats_snapshot().rx_packets >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap = handle.stats_snapshot();
    assert_eq!(snap.rx_packets, 3);
    assert_eq!(snap.rx_frames, 24);
    assert_eq!(snap.max_peak_i16, 25_000);
    assert_eq!(snap.decrypt_errs, 0);
    assert_eq!(snap.decode_errs, 0);

    let got = logs.lock().unwrap();
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_AUDIO_RX_ACTIVE", detail }
            if detail.contains("stream_type=100")
                && detail.contains("samples=16")
                && detail.contains("peak_i16=0"))
    }));
    let signal_logs: Vec<_> = got
        .iter()
        .filter_map(|ev| match ev {
            RtpAudioEvent::Life {
                tag: "CARPLAY_AUDIO_RX_SIGNAL",
                detail,
            } => Some(detail.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(signal_logs.len(), 1);
    assert!(signal_logs[0].contains("peak_i16=18432") && signal_logs[0].contains("after_pkts=2"));
}

#[test]
fn main_high_audio_102_control_port_drains_sync_0xd4_and_decodes_retransmit_0xd6() {
    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let secret = [0x77u8; 32];
    let conn_id = 10201u64;
    let logs: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_c = Arc::clone(&logs);

    let mut cfg = base_stream_cfg(102, conn_id, 1 << 22, "media", 1024, secret);
    cfg.peer_control_port = Some(57249);
    let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |ev| {
        logs_c.lock().unwrap().push(ev);
    })
    .expect("spawn MainHighAudio 102 stream");
    let ctrl_port = ports
        .control_port
        .expect("MainHighAudio 102 must bind controlPort");
    assert_ne!(ports.data_port, ctrl_port);

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut sync_pkt = [0u8; 20];
    sync_pkt[0] = 0x80;
    sync_pkt[1] = RTCP_PT_AUDIO_SYNC;
    sync_pkt[3] = 0x04;
    tx.send_to(&sync_pkt, ("127.0.0.1", ctrl_port)).unwrap();

    let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
    let mut enc_rtp = Vec::new();
    encrypt_rtp_packet(
        &rx_key,
        RtpPacketHeader {
            pt: 102,
            marker: true,
            seq: 1,
            timestamp: 1024,
            ssrc: 0x1122_3344,
            nonce_counter: 0,
        },
        &RAW_AAC_LC_STEREO_SILENT,
        &mut enc_rtp,
    );
    let mut rtx_pkt = Vec::with_capacity(4 + enc_rtp.len());
    rtx_pkt.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, 0x00, 0x00]);
    rtx_pkt.extend_from_slice(&enc_rtp);
    tx.send_to(&rtx_pkt, ("127.0.0.1", ctrl_port)).unwrap();

    for _ in 0..40 {
        let snap = handle.stats_snapshot();
        if snap.ctrl_rx_packets >= 2 && snap.rx_packets >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap = handle.stats_snapshot();
    assert_eq!(snap.ctrl_rx_packets, 2);
    assert_eq!(snap.rx_packets, 1);
    assert_eq!(snap.rx_frames, 1024);
    assert_eq!(snap.rtp_rtx_ok, 1);
    assert_eq!(snap.rtp_ooo, 0);
    assert_eq!(snap.rtp_lost, 0);
    assert_eq!(snap.decrypt_errs, 0);
    assert_eq!(snap.decode_errs, 0);

    let got = logs.lock().unwrap();
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_AUDIO_CTRL_RX", detail }
            if detail.contains("stream_type=102") && detail.contains("pt=0xd4"))
    }));
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_AUDIO_RX_ACTIVE", detail }
            if detail.contains("stream_type=102") && detail.contains("codec=AacLc"))
    }));
}

#[test]
fn alt_audio_101_opus_16k_decodes_natively_at_48khz_over_udp() {
    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let secret = [0x88u8; 32];
    let conn_id = 10101u64;
    let logs: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_c = Arc::clone(&logs);

    let spec16 = AudioFormatSpec::from_airplay_mask(1 << 28).unwrap();
    let mut enc16 = UplinkEncoder::new(spec16, 320).unwrap();
    let pcm16: Vec<i16> = (0..320)
        .map(|i| ((i as f32 * 0.25).sin() * 14_000.0) as i16)
        .collect();
    let mut opus_payload = Vec::new();
    enc16.encode(&pcm16, &mut opus_payload).unwrap();

    let cfg = base_stream_cfg(101, conn_id, 1 << 28, "default", 0, secret);
    let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |ev| {
        logs_c.lock().unwrap().push(ev);
    })
    .expect("spawn AltAudio 101 Opus 16k stream");

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
    let mut enc_rtp = Vec::new();
    encrypt_rtp_packet(
        &rx_key,
        RtpPacketHeader {
            pt: 101,
            marker: true,
            seq: 1,
            timestamp: 0,
            ssrc: 9,
            nonce_counter: 0,
        },
        &opus_payload,
        &mut enc_rtp,
    );
    tx.send_to(&enc_rtp, ("127.0.0.1", ports.data_port))
        .unwrap();

    for _ in 0..40 {
        if handle.stats_snapshot().rx_packets >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap = handle.stats_snapshot();
    assert_eq!(snap.rx_packets, 1);
    assert_eq!(snap.rx_frames, 960);
    assert_eq!(snap.decrypt_errs, 0);
    assert_eq!(snap.decode_errs, 0);
    let got = logs.lock().unwrap();
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_AUDIO_RX_ACTIVE", detail }
            if detail.contains("stream_type=101")
                && detail.contains("codec=Opus")
                && detail.contains("rate=16000 dec_rate=48000")
                && detail.contains("samples=960"))
    }));
}
