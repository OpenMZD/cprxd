// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::uplink::try_activate_aec_with_retry;
use super::super::*;
use super::{base_stream_cfg, send_aac_seq, spawn_dummy_mixer};
use crate::aec::AecRefRing;
use crate::codecs::{AudioFormatSpec, UplinkEncoder, encode_i16_to_l16_be};
use cprx_hap::hkdf::derive_data_stream_keys;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn alt_audio_101_supports_fullband_opus_48k_end_to_end() {
    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let logs = Arc::new(Mutex::new(Vec::<RtpAudioEvent>::new()));
    let logs_c = Arc::clone(&logs);

    let secret = [0x33u8; 32];
    let conn_id_opus = 0x1122_3344_5566_7788u64;
    let spec48 = AudioFormatSpec::from_airplay_mask(1 << 30).unwrap();
    let mut enc48 = UplinkEncoder::new(spec48, 960).unwrap();
    let pcm48_mono: Vec<i16> = (0..960)
        .map(|i| ((i as f32 * 0.12).sin() * 14_000.0) as i16)
        .collect();
    let mut opus_payload = Vec::new();
    enc48.encode(&pcm48_mono, &mut opus_payload).unwrap();

    let cfg_opus = base_stream_cfg(101, conn_id_opus, 1 << 30, "default", 960, secret);
    let (ports_opus, handle_opus) = spawn_rtp_audio_stream(cfg_opus, mixer, move |ev| {
        logs_c.lock().unwrap().push(ev);
    })
    .expect("spawn AltAudio 101 Opus 48k stream");

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_key_opus = derive_data_stream_keys(&secret, conn_id_opus).server_read_key;
    let mut enc_rtp = Vec::new();
    encrypt_rtp_packet(
        &rx_key_opus,
        RtpPacketHeader {
            pt: 101,
            marker: true,
            seq: 1,
            timestamp: 0,
            ssrc: 11,
            nonce_counter: 0,
        },
        &opus_payload,
        &mut enc_rtp,
    );
    tx.send_to(&enc_rtp, ("127.0.0.1", ports_opus.data_port))
        .unwrap();

    for _ in 0..40 {
        if handle_opus.stats_snapshot().rx_packets >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    handle_opus.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap_opus = handle_opus.stats_snapshot();
    assert_eq!(snap_opus.rx_packets, 1);
    assert_eq!(snap_opus.rx_frames, 960);
    assert_eq!(snap_opus.decrypt_errs, 0);
    assert_eq!(snap_opus.decode_errs, 0);
    let got = logs.lock().unwrap();
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_AUDIO_RX_ACTIVE", detail }
            if detail.contains("stream_type=101")
                && detail.contains("codec=Opus")
                && detail.contains("rate=48000 dec_rate=48000")
                && detail.contains("samples=960"))
    }));
}

#[test]
fn alt_audio_101_supports_fullband_pcm_48k_stereo_end_to_end() {
    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let logs_pcm = Arc::new(Mutex::new(Vec::<RtpAudioEvent>::new()));
    let logs_pcm_c = Arc::clone(&logs_pcm);
    let secret = [0x33u8; 32];
    let conn_id_pcm = 0x8877_6655_4433_2211u64;
    let pcm48_stereo: Vec<i16> = (0..480)
        .flat_map(|i| {
            let v = ((i as f32 * 0.2).sin() * 12_000.0) as i16;
            [v, -v]
        })
        .collect();
    let mut l16_payload = Vec::new();
    encode_i16_to_l16_be(&pcm48_stereo, &mut l16_payload);

    let cfg_pcm = base_stream_cfg(101, conn_id_pcm, 1 << 15, "default", 480, secret);
    let (ports_pcm, handle_pcm) = spawn_rtp_audio_stream(cfg_pcm, mixer, move |ev| {
        logs_pcm_c.lock().unwrap().push(ev);
    })
    .expect("spawn AltAudio 101 PCM 48k stereo stream");

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_key_pcm = derive_data_stream_keys(&secret, conn_id_pcm).server_read_key;
    let mut enc_rtp = Vec::new();
    encrypt_rtp_packet(
        &rx_key_pcm,
        RtpPacketHeader {
            pt: 96,
            marker: true,
            seq: 1,
            timestamp: 0,
            ssrc: 12,
            nonce_counter: 0,
        },
        &l16_payload,
        &mut enc_rtp,
    );
    tx.send_to(&enc_rtp, ("127.0.0.1", ports_pcm.data_port))
        .unwrap();

    for _ in 0..40 {
        if handle_pcm.stats_snapshot().rx_packets >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    handle_pcm.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap_pcm = handle_pcm.stats_snapshot();
    assert_eq!(snap_pcm.rx_packets, 1);
    assert_eq!(snap_pcm.rx_frames, 480);
    assert_eq!(snap_pcm.decrypt_errs, 0);
    assert_eq!(snap_pcm.decode_errs, 0);
    assert!(snap_pcm.max_peak_i16 > 10_000);
    let got_pcm = logs_pcm.lock().unwrap();
    assert!(got_pcm.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_AUDIO_RX_ACTIVE", detail }
            if detail.contains("stream_type=101")
                && detail.contains("codec=L16Be")
                && detail.contains("rate=48000 dec_rate=48000 ch=2 samples=960")
                && detail.contains("lane=AltPrompt"))
    }));
}

#[test]
fn main_high_102_udp_rtx_0xd5_roundtrip_and_ooo_recovery_end_to_end() {
    let peer_ctrl = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_ctrl
        .set_read_timeout(Some(Duration::from_millis(1_000)))
        .unwrap();
    let peer_ctrl_port = peer_ctrl.local_addr().unwrap().port();

    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let secret = [0x99u8; 32];
    let conn_id = 2121u64;
    let mut cfg = base_stream_cfg(102, conn_id, 1 << 22, "media", 1024, secret);
    cfg.peer_control_port = Some(peer_ctrl_port);
    let (ports, handle) =
        spawn_rtp_audio_stream(cfg, mixer, |_| {}).expect("spawn MainHighAudio 102");
    let ctrl_port = ports.control_port.expect("MainHighAudio 102 controlPort");

    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;

    // Send seq=1, skip seq=2, send seq=3 -> cprxd must transmit exact 8-byte 0xD5 to peer_ctrl!
    send_aac_seq(&tx, ports.data_port, &rx_key, 102, 1, 0x5566_7788, false);
    send_aac_seq(&tx, ports.data_port, &rx_key, 102, 3, 0x5566_7788, false);

    let mut req_buf = [0u8; 32];
    let (n, _from) = peer_ctrl
        .recv_from(&mut req_buf)
        .expect("peer_ctrl must receive RTCP 0xD5 Retransmit Request");
    assert_eq!(n, 8);
    assert_eq!(
        &req_buf[..8],
        &[0x80, 0xD5, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01]
    );

    // Reply on cprxd's controlPort with 0xD6 carrying encrypted seq=2
    send_aac_seq(&peer_ctrl, ctrl_port, &rx_key, 102, 2, 0x5566_7788, true);

    for _ in 0..40 {
        if handle.stats_snapshot().rx_packets >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Send seq=5 before seq=4 on dataPort -> recovered OOO without loss
    send_aac_seq(&tx, ports.data_port, &rx_key, 102, 5, 0x5566_7788, false);
    thread::sleep(Duration::from_millis(5));
    send_aac_seq(&tx, ports.data_port, &rx_key, 102, 4, 0x5566_7788, false);

    for _ in 0..50 {
        if handle.stats_snapshot().rx_packets >= 5 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap = handle.stats_snapshot();
    assert_eq!(snap.rx_packets, 5);
    assert_eq!(snap.rx_frames, 5 * 1024);
    assert!(snap.rtp_rtx_tx >= 1);
    assert_eq!(snap.rtp_rtx_ok, 1);
    assert_eq!(snap.rtp_ooo, 1);
    assert_eq!(snap.rtp_lost, 0);
    assert_eq!(snap.decrypt_errs, 0);
    assert_eq!(snap.decode_errs, 0);
}

#[test]
fn main_high_102_learns_peer_ctrl_addr_from_0xd4_sync_when_setup_omits_control_port() {
    let peer_ctrl = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_ctrl
        .set_read_timeout(Some(Duration::from_millis(1_000)))
        .unwrap();

    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let secret = [0xA5u8; 32];
    let conn_id = 2122u64;
    let cfg = base_stream_cfg(102, conn_id, 1 << 22, "media", 1024, secret);
    let (ports, handle) =
        spawn_rtp_audio_stream(cfg, mixer, |_| {}).expect("spawn MainHighAudio 102");
    let ctrl_port = ports.control_port.expect("MainHighAudio 102 controlPort");

    // 1) Peer sends RTCP 0xD4 AudioSync (20 B) -> cprxd latches peer_ctrl_addr
    let mut sync_pkt = [0u8; 20];
    sync_pkt[0] = 0x80;
    sync_pkt[1] = RTCP_PT_AUDIO_SYNC;
    sync_pkt[3] = 0x04;
    peer_ctrl
        .send_to(&sync_pkt, ("127.0.0.1", ctrl_port))
        .unwrap();
    for _ in 0..40 {
        if handle.stats_snapshot().ctrl_rx_packets >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(handle.stats_snapshot().ctrl_rx_packets, 1);

    // 2) Send seq=1 and seq=3 on dataPort -> learned peer_ctrl receives 0xD5 for seq=2!
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
    send_aac_seq(&tx, ports.data_port, &rx_key, 0x60, 1, 0, false);
    send_aac_seq(&tx, ports.data_port, &rx_key, 0x60, 3, 0, false);

    let mut req_buf = [0u8; 32];
    let (n, _from) = peer_ctrl
        .recv_from(&mut req_buf)
        .expect("learned peer_ctrl must receive RTCP 0xD5 Retransmit Request");
    assert_eq!(n, 8);
    assert_eq!(
        &req_buf[..8],
        &[0x80, 0xD5, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01]
    );

    // 3) Reply with iOS zeroed-prefix 0xD6 for seq=2 -> 0 decrypt_errs, 0 losses!
    send_aac_seq(&peer_ctrl, ctrl_port, &rx_key, 0x60, 2, 0, true);
    for _ in 0..40 {
        if handle.stats_snapshot().rx_packets >= 3 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let snap = handle.stats_snapshot();
    assert_eq!(snap.rx_packets, 3);
    assert_eq!(snap.rx_frames, 3 * 1024);
    assert!(snap.rtp_rtx_tx >= 1);
    assert_eq!(snap.rtp_rtx_ok, 1);
    assert_eq!(snap.rtp_lost, 0);
    assert_eq!(snap.decrypt_errs, 0);
    assert_eq!(snap.decode_errs, 0);
}

#[test]
fn wire_packet_type_for_log_preserves_8bit_rtcp_and_masks_rtp_marker() {
    assert_eq!(wire_packet_type_for_log(0xE0, false), 0x60);
    assert_eq!(wire_packet_type_for_log(0x66, false), 0x66);
    assert_eq!(
        wire_packet_type_for_log(RTCP_PT_RETRANSMIT_RESP, true),
        0xD6
    );
    assert_eq!(wire_packet_type_for_log(RTCP_PT_AUDIO_SYNC, true), 0xD4);

    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let logs: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_c = Arc::clone(&logs);
    let cfg = base_stream_cfg(102, 2201, 1 << 22, "media", 1024, [0x11u8; 32]);
    let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |ev| {
        logs_c.lock().unwrap().push(ev);
    })
    .expect("spawn MainHighAudio 102");
    let ctrl_port = ports.control_port.expect("MainHighAudio 102 controlPort");

    let mut bad_d6 = vec![0u8; 4 + RTP_MIN_ENC_PACKET_LEN];
    bad_d6[0] = 0x80;
    bad_d6[1] = RTCP_PT_RETRANSMIT_RESP;
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx.send_to(&bad_d6, ("127.0.0.1", ctrl_port)).unwrap();

    for _ in 0..40 {
        if handle.stats_snapshot().decrypt_errs >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    handle.stop();
    mixer_stop.store(true, Ordering::SeqCst);

    let got = logs.lock().unwrap();
    assert!(got.iter().any(|ev| {
        matches!(ev, RtpAudioEvent::Error(l)
            if l.contains("AUDIO_RX_ERR: stream_type=102 kind=decrypt from_rtx=true")
                && l.contains("pt=0xd6")
                && !l.contains("pt=0x56"))
    }));
}

#[test]
fn telephony_aec_gating_engages_strictly_for_telephony_streams() {
    assert!(should_enable_telephony_aec(true, "telephony"));
    assert!(should_enable_telephony_aec(true, "Telephony"));
    assert!(!should_enable_telephony_aec(false, "telephony"));
    assert!(!should_enable_telephony_aec(true, "speechRecognition"));
    assert!(!should_enable_telephony_aec(true, "default"));
    assert!(!should_enable_telephony_aec(true, "media"));
    assert!(!should_enable_telephony_aec(true, "alert"));
    assert!(!should_enable_telephony_aec(true, ""));
}

#[test]
fn try_activate_aec_with_retry_handles_uncontended_abort_and_async_release() {
    let ring_u = Arc::new(AecRefRing::new());
    let stop_u = AtomicBool::new(false);
    let t0 = Instant::now();
    let g0 = try_activate_aec_with_retry(&ring_u, &stop_u, Duration::from_millis(60))
        .expect("uncontended ring must activate immediately");
    assert!(t0.elapsed() < Duration::from_millis(15));

    let stop_abort = Arc::new(AtomicBool::new(false));
    let stop_abort_t = Arc::clone(&stop_abort);
    let abort_setter = thread::spawn(move || {
        thread::sleep(Duration::from_millis(8));
        stop_abort_t.store(true, Ordering::Release);
    });
    let t1 = Instant::now();
    assert!(
        try_activate_aec_with_retry(&ring_u, &stop_abort, Duration::from_millis(250)).is_none()
    );
    assert!(t1.elapsed() < Duration::from_millis(100));
    abort_setter.join().unwrap();

    let dropper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(12));
        drop(g0);
    });
    let g1 = try_activate_aec_with_retry(&ring_u, &stop_u, Duration::from_millis(100))
        .expect("must claim ring after async guard drop");
    dropper.join().unwrap();
    assert!(ring_u.is_active());
    drop(g1);
    assert!(!ring_u.is_active());
}

fn wait_aec_inactive(ring: &AecRefRing) {
    for _ in 0..50 {
        if !ring.is_active() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !ring.is_active(),
        "stopping telephony stream must release AEC ring"
    );
}

#[test]
fn telephony_aec_handover_reclaims_ring_across_async_prior_guard_drop() {
    let (mixer_stop, mixer) = spawn_dummy_mixer();
    let aec_ring = mixer.aec_ref_ring();
    let peer_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_port = peer_rx.local_addr().unwrap().port();

    let make_tel_cfg = |conn_id: u64| {
        let mut cfg = base_stream_cfg(100, conn_id, 1 << 28, "telephony", 320, [0x22u8; 32]);
        cfg.input = true;
        cfg.peer_data_port = Some(peer_port);
        cfg
    };

    // Case (a): Prior telephony guard dropped asynchronously at +18 ms (inside 60 ms window)
    let prior_a = aec_ring.try_activate().expect("acquire prior guard A");
    let logs_a: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_a_c = Arc::clone(&logs_a);
    let (_ports_a, handle_a) =
        spawn_rtp_audio_stream(make_tel_cfg(5001), mixer.clone(), move |ev| {
            logs_a_c.lock().unwrap().push(ev);
        })
        .expect("spawn telephony A");
    let drop_a = thread::spawn(move || {
        thread::sleep(Duration::from_millis(18));
        drop(prior_a);
    });
    let mut saw_aec_on = false;
    for _ in 0..80 {
        if logs_a.lock().unwrap().iter().any(|ev| {
            matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_MIC_TX_ACTIVE", detail } if detail.contains("aec=on"))
        }) {
            saw_aec_on = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    drop_a.join().unwrap();
    assert!(saw_aec_on, "handover within retry window must log aec=on");
    assert!(aec_ring.is_active());
    handle_a.stop();
    wait_aec_inactive(&aec_ring);

    // Case (b): Prior telephony guard held past 60 ms window (+95 ms) -> lazy loop claims AEC!
    let prior_b = aec_ring.try_activate().expect("acquire prior guard B");
    let logs_b: Arc<Mutex<Vec<RtpAudioEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_b_c = Arc::clone(&logs_b);
    let (_ports_b, handle_b) = spawn_rtp_audio_stream(make_tel_cfg(5002), mixer, move |ev| {
        logs_b_c.lock().unwrap().push(ev);
    })
    .expect("spawn telephony B");
    let drop_b = thread::spawn(move || {
        thread::sleep(Duration::from_millis(95));
        drop(prior_b);
    });
    let mut saw_late_or_on = false;
    for _ in 0..100 {
        let g = logs_b.lock().unwrap();
        if g.iter().any(|ev| {
            matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_MIC_AEC_ACTIVE", detail } if detail.contains("late=true"))
                || matches!(ev, RtpAudioEvent::Life { tag: "CARPLAY_MIC_TX_ACTIVE", detail } if detail.contains("aec=on"))
        }) {
            saw_late_or_on = true;
            break;
        }
        drop(g);
        thread::sleep(Duration::from_millis(10));
    }
    drop_b.join().unwrap();
    assert!(saw_late_or_on && aec_ring.is_active());
    handle_b.stop();
    wait_aec_inactive(&aec_ring);
    mixer_stop.store(true, Ordering::SeqCst);
}
