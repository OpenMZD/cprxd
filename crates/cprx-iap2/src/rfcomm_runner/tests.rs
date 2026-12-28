// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::control::{
    CsmMessage, Iap2Event, Iap2SessionConfig, Iap2TransportMode, MSG_CALL_STATE_UPDATE,
    MSG_IDENTIFICATION_ACCEPTED, MSG_REQUEST_WIFI_CONFIG, MSG_START_CALL_STATE,
    MSG_STOP_CALL_STATE, MSG_WIFI_CONFIG_INFO,
};
use crate::link::{
    CTRL_ACK, CTRL_SYN, DEFAULT_CONTROL_SESSION_ID, IAP2_DETECT, LinkPacket, LinkStreamParser,
    LinkSyncPayload, ParsedLinkItem,
};
use cprx_mfi::{MfiProvider, MockMfiProvider};
use std::io::{Read, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

fn make_test_cfg(enable_call_state: bool) -> Iap2SessionConfig {
    Iap2SessionConfig {
        mode: Iap2TransportMode::BluetoothBootstrap,
        name: "cprxd-test".into(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial: "CP11223344".into(),
        firmware_version: "0.1.0".into(),
        hardware_version: "1.0".into(),
        bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_ssid: "TestAP".into(),
        wifi_passphrase: "test-passphrase".into(),
        wifi_channel: 11,
        enable_location: false,
        enable_route_guidance: false,
        enable_call_state,
    }
}

fn read_next_link_item(sock: &mut UnixStream, parser: &mut LinkStreamParser) -> ParsedLinkItem {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(item) = parser.next_item() {
            return item;
        }
        let n = sock.read(&mut tmp).expect("peer read");
        assert!(n > 0, "unexpected peer EOF");
        parser.push(&tmp[..n]);
    }
}

fn peer_handshake_open(sock: &mut UnixStream, parser: &mut LinkStreamParser) -> (u8, u8) {
    assert_eq!(read_next_link_item(sock, parser), ParsedLinkItem::Detect);
    sock.write_all(&IAP2_DETECT).unwrap();
    let syn = match read_next_link_item(sock, parser) {
        ParsedLinkItem::Packet(p) => p,
        other => panic!("expected SYN, got {other:?}"),
    };
    assert_eq!(syn.control, CTRL_SYN);
    let peer_seq = 0x40u8;
    let syn_ack = LinkPacket {
        control: CTRL_SYN | CTRL_ACK,
        seq: peer_seq,
        ack: syn.seq,
        session_id: 0,
        payload: LinkSyncPayload::default().encode(),
    };
    sock.write_all(&syn_ack.encode()).unwrap();
    let _ = read_next_link_item(sock, parser);
    (peer_seq, syn.seq)
}

fn peer_send_csm(sock: &mut UnixStream, peer_seq: &mut u8, last_acc_seq: u8, payload: Vec<u8>) {
    *peer_seq = peer_seq.wrapping_add(1);
    let pkt = LinkPacket {
        control: CTRL_ACK,
        seq: *peer_seq,
        ack: last_acc_seq,
        session_id: DEFAULT_CONTROL_SESSION_ID,
        payload,
    };
    sock.write_all(&pkt.encode()).unwrap();
}

fn drive_wifi_handoff_case(send_final_ack: bool) -> RfcommSessionOutcome {
    let (worker_sock, mut peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let peer_handle = thread::spawn(move || {
        let mut parser = LinkStreamParser::default();
        let mut buf = [0u8; 1024];
        let (mut peer_seq, last_acc_seq) = peer_handshake_open(&mut peer_sock, &mut parser);
        peer_send_csm(
            &mut peer_sock,
            &mut peer_seq,
            last_acc_seq,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        let mut wifi_pkt_seq = None;
        for _ in 0..4 {
            if let ParsedLinkItem::Packet(p) = read_next_link_item(&mut peer_sock, &mut parser)
                && !p.payload.is_empty()
            {
                wifi_pkt_seq = Some(p.seq);
                break;
            }
        }
        let wifi_seq = wifi_pkt_seq.expect("expected 0x5703 packet");
        if send_final_ack {
            let final_ack = LinkPacket {
                control: CTRL_ACK,
                seq: peer_seq,
                ack: wifi_seq,
                session_id: 0,
                payload: Vec::new(),
            };
            peer_sock.write_all(&final_ack.encode()).unwrap();
        }
        let _ = peer_sock.read(&mut buf);
    });

    let mfi: Arc<dyn MfiProvider> = Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
    let stop = Arc::new(AtomicBool::new(false));
    let mut saw_wifi = false;
    let outcome = run_rfcomm_session(
        worker_sock.into_raw_fd(),
        make_test_cfg(false),
        mfi,
        stop,
        |ev| {
            if ev == Iap2Event::WifiCredentialsSent {
                saw_wifi = true;
            }
        },
    )
    .expect("clean rfcomm handoff");
    peer_handle.join().unwrap();
    assert!(saw_wifi);
    outcome
}

fn assert_no_csm_for_80ms(sock: &mut UnixStream, parser: &mut LinkStreamParser) {
    let mut buf = [0u8; 1024];
    sock.set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let mut saw_premature_csm = false;
    loop {
        match sock.read(&mut buf) {
            Ok(0) => panic!("unexpected EOF while deferred"),
            Ok(n) => {
                parser.push(&buf[..n]);
                while let Some(item) = parser.next_item() {
                    if let ParsedLinkItem::Packet(p) = item
                        && !p.payload.is_empty()
                    {
                        saw_premature_csm = true;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) => panic!("unexpected peer read err: {e}"),
        }
    }
    assert!(
        !saw_premature_csm,
        "0x5703 must stay deferred while call active and audio_output_ready=false"
    );
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
}

fn run_deferred_call_case(release_via_ready: bool) {
    let (worker_sock, mut peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let audio_ready = Arc::new(AtomicBool::new(false));
    let audio_ready_peer = Arc::clone(&audio_ready);

    let peer_handle = thread::spawn(move || {
        let mut parser = LinkStreamParser::default();
        let mut buf = [0u8; 1024];
        let (mut peer_seq, mut last_acc_seq) = peer_handshake_open(&mut peer_sock, &mut parser);

        peer_send_csm(
            &mut peer_sock,
            &mut peer_seq,
            last_acc_seq,
            CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
        );
        let mut saw_start_call = false;
        for _ in 0..4 {
            if let ParsedLinkItem::Packet(p) = read_next_link_item(&mut peer_sock, &mut parser)
                && !p.payload.is_empty()
            {
                last_acc_seq = p.seq;
                assert_eq!(
                    CsmMessage::decode(&p.payload).unwrap().msg_id,
                    MSG_START_CALL_STATE
                );
                saw_start_call = true;
                break;
            }
        }
        assert!(saw_start_call, "expected 0x4154 StartCallStateUpdates");

        let mut active_call = CsmMessage::new(MSG_CALL_STATE_UPDATE);
        active_call.push_u8(0x0002, 4);
        peer_send_csm(
            &mut peer_sock,
            &mut peer_seq,
            last_acc_seq,
            active_call.encode(),
        );
        peer_send_csm(
            &mut peer_sock,
            &mut peer_seq,
            last_acc_seq,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        assert_no_csm_for_80ms(&mut peer_sock, &mut parser);

        let release_t0 = Instant::now();
        if release_via_ready {
            audio_ready_peer.store(true, Ordering::Release);
        } else {
            let mut hangup = CsmMessage::new(MSG_CALL_STATE_UPDATE);
            hangup.push_u8(0x0002, 0);
            peer_send_csm(&mut peer_sock, &mut peer_seq, last_acc_seq, hangup.encode());
        }

        let mut rx_msgs = Vec::new();
        while rx_msgs.len() < 2 {
            if let ParsedLinkItem::Packet(p) = read_next_link_item(&mut peer_sock, &mut parser)
                && !p.payload.is_empty()
            {
                last_acc_seq = p.seq;
                rx_msgs.push(CsmMessage::decode(&p.payload).unwrap().msg_id);
            }
        }
        assert!(
            release_t0.elapsed() < Duration::from_millis(250),
            "deferred 0x5703 must release promptly, took {:?}",
            release_t0.elapsed()
        );
        assert_eq!(rx_msgs, vec![MSG_WIFI_CONFIG_INFO, MSG_STOP_CALL_STATE]);
        let final_ack = LinkPacket {
            control: CTRL_ACK,
            seq: peer_seq,
            ack: last_acc_seq,
            session_id: 0,
            payload: Vec::new(),
        };
        peer_sock.write_all(&final_ack.encode()).unwrap();
        let _ = peer_sock.read(&mut buf);
    });

    let mfi: Arc<dyn MfiProvider> = Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
    let mut events = Vec::new();
    let outcome = run_rfcomm_session_with_readiness(
        worker_sock.into_raw_fd(),
        make_test_cfg(true),
        mfi,
        Arc::new(AtomicBool::new(false)),
        audio_ready,
        |ev| events.push(ev),
    )
    .expect("clean deferred handoff");
    peer_handle.join().unwrap();
    assert_eq!(outcome.close_reason, RfcommCloseReason::Acked);
    assert!(events.contains(&Iap2Event::WifiCredentialsDeferred { call_active: true }));
    assert!(events.contains(&Iap2Event::WifiCredentialsSent));
}

#[test]
fn post_wifi_creds_rfcomm_close_waits_for_ack_and_bounds_timeout() {
    assert_eq!(POST_WIFI_CREDS_ACKED_CLOSE_DELAY, Duration::from_millis(15));
    assert_eq!(POST_WIFI_CREDS_MAX_CLOSE_DELAY, Duration::from_millis(450));
    assert_eq!(IAP2_DETECT_FAST_RETRY_INTERVAL, Duration::from_millis(180));
    assert_eq!(IAP2_DETECT_RETRY_INTERVAL, Duration::from_millis(200));
    assert_eq!(
        detect_retry_interval(Duration::from_millis(100)),
        Duration::from_millis(180)
    );
    assert_eq!(
        detect_retry_interval(Duration::from_millis(499)),
        Duration::from_millis(180)
    );
    assert_eq!(
        detect_retry_interval(Duration::from_millis(500)),
        Duration::from_millis(200)
    );

    let mut sent = 1usize; // t = 0
    let mut last_ms = 0u64;
    for now_ms in (20..=750).step_by(20) {
        let iv_ms = detect_retry_interval(Duration::from_millis(now_ms)).as_millis() as u64;
        if now_ms - last_ms >= iv_ms {
            sent += 1;
            last_ms = now_ms;
        }
    }
    assert!(
        (4..=5).contains(&sent),
        "expected 4..=5 non-flooding IAP2_DETECT probes over 750 ms, got {sent}"
    );
    assert_eq!(
        post_wifi_creds_close_reason(Duration::from_millis(10), 0),
        None
    );
    assert!(!should_close_after_wifi_creds(Duration::from_millis(10), 0));
    assert_eq!(
        post_wifi_creds_close_reason(Duration::from_millis(15), 0),
        Some(RfcommCloseReason::Acked)
    );
    assert!(should_close_after_wifi_creds(Duration::from_millis(15), 0));
    assert_eq!(
        post_wifi_creds_close_reason(Duration::from_millis(250), 1),
        None
    );
    assert!(!should_close_after_wifi_creds(
        Duration::from_millis(250),
        1
    ));
    assert_eq!(
        post_wifi_creds_close_reason(Duration::from_millis(450), 1),
        Some(RfcommCloseReason::Timeout)
    );
    assert_eq!(
        post_wifi_creds_close_reason(Duration::from_millis(450), 0),
        Some(RfcommCloseReason::Acked)
    );
    assert!(should_close_after_wifi_creds(Duration::from_millis(450), 1));
}

#[test]
fn rfcomm_session_reports_acked_timeout_and_peer_eof_outcomes_end_to_end() {
    let acked = drive_wifi_handoff_case(true);
    assert_eq!(acked.close_reason, RfcommCloseReason::Acked);
    assert_eq!(acked.close_reason.as_str(), "acked");
    assert_eq!(acked.unacked, 0);
    assert!(
        acked.elapsed_ms < 250,
        "expected prompt acked close, got {} ms",
        acked.elapsed_ms
    );

    let timed_out = drive_wifi_handoff_case(false);
    assert_eq!(timed_out.close_reason, RfcommCloseReason::Timeout);
    assert_eq!(timed_out.close_reason.as_str(), "timeout");
    assert_eq!(timed_out.unacked, 1);
    assert!(
        timed_out.elapsed_ms >= 440,
        "expected >=440 ms timeout close, got {} ms",
        timed_out.elapsed_ms
    );

    let (worker_eof, mut peer_eof) = UnixStream::pair().unwrap();
    let peer_eof_h = thread::spawn(move || {
        let mut b = [0u8; 6];
        let _ = peer_eof.read_exact(&mut b);
        drop(peer_eof);
    });
    let mfi: Arc<dyn MfiProvider> = Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
    let eof_out = run_rfcomm_session(
        worker_eof.into_raw_fd(),
        make_test_cfg(false),
        Arc::clone(&mfi),
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect("peer EOF after detect should return Ok(PeerEof)");
    peer_eof_h.join().unwrap();
    assert_eq!(eof_out.close_reason, RfcommCloseReason::PeerEof);
    assert_eq!(eof_out.close_reason.as_str(), "peer_eof");
    assert_eq!(eof_out.elapsed_ms, 0);

    let (worker_err, peer_err) = UnixStream::pair().unwrap();
    drop(peer_err);
    let (err_out, _msg) = run_rfcomm_session(
        worker_err.into_raw_fd(),
        make_test_cfg(false),
        Arc::clone(&mfi),
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .expect_err("write to closed socket should return Err");
    assert_eq!(err_out.close_reason, RfcommCloseReason::Error);
    assert_eq!(err_out.close_reason.as_str(), "error");

    let (worker_stop, _peer_stop) = UnixStream::pair().unwrap();
    let stop_out = run_rfcomm_session(
        worker_stop.into_raw_fd(),
        make_test_cfg(false),
        mfi,
        Arc::new(AtomicBool::new(true)),
        |_| {},
    )
    .expect("pre-stopped session should return Ok(Stop)");
    assert_eq!(stop_out.close_reason, RfcommCloseReason::Stop);
    assert_eq!(stop_out.close_reason.as_str(), "stop");
}

#[test]
fn rfcomm_session_defers_wifi_creds_on_active_call_until_ready_or_hangup() {
    run_deferred_call_case(true);
    run_deferred_call_case(false);
}
