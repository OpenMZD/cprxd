// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end RFCOMM tests verifying causal iAP2 link-ACK gating for `0x5702 -> 0x5703`
//! (suppressing pre-ACK duplicate bursts while answering post-ACK consent requests immediately).

use super::*;
use crate::control::{
    CsmMessage, Iap2Event, Iap2SessionConfig, Iap2TransportMode, MSG_REQUEST_WIFI_CONFIG,
    MSG_WIFI_CONFIG_INFO,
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

fn make_cfg() -> Iap2SessionConfig {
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
        enable_call_state: false,
    }
}

fn read_next(sock: &mut UnixStream, parser: &mut LinkStreamParser) -> ParsedLinkItem {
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

fn peer_open_link(sock: &mut UnixStream, parser: &mut LinkStreamParser) -> (u8, u8) {
    assert_eq!(read_next(sock, parser), ParsedLinkItem::Detect);
    sock.write_all(&IAP2_DETECT).unwrap();
    let syn = match read_next(sock, parser) {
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
    let _ = read_next(sock, parser);
    (peer_seq, syn.seq)
}

fn send_csm(sock: &mut UnixStream, peer_seq: &mut u8, ack: u8, payload: Vec<u8>) {
    *peer_seq = peer_seq.wrapping_add(1);
    let pkt = LinkPacket {
        control: CTRL_ACK,
        seq: *peer_seq,
        ack,
        session_id: DEFAULT_CONTROL_SESSION_ID,
        payload,
    };
    sock.write_all(&pkt.encode()).unwrap();
}

fn read_csm_reply(sock: &mut UnixStream, parser: &mut LinkStreamParser) -> (u8, u16) {
    for _ in 0..8 {
        if let ParsedLinkItem::Packet(p) = read_next(sock, parser)
            && !p.payload.is_empty()
        {
            return (p.seq, CsmMessage::decode(&p.payload).unwrap().msg_id);
        }
    }
    panic!("expected CSM reply packet");
}

fn assert_no_csm_payload_for_60ms(sock: &mut UnixStream, parser: &mut LinkStreamParser) {
    sock.set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let mut tmp = [0u8; 512];
    loop {
        match sock.read(&mut tmp) {
            Ok(0) => panic!("unexpected EOF during pre-ACK duplicate check"),
            Ok(n) => {
                parser.push(&tmp[..n]);
                while let Some(item) = parser.next_item() {
                    if let ParsedLinkItem::Packet(p) = item {
                        assert!(
                            p.payload.is_empty(),
                            "pre-ACK duplicate 0x5702 must not emit duplicate 0x5703"
                        );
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
            Err(e) => panic!("peer read error: {e}"),
        }
    }
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
}

#[test]
fn wifi_config_req_suppresses_pre_ack_duplicate_and_answers_post_ack_immediately() {
    let (worker_sock, mut peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_peer = Arc::clone(&cancel);
    let cancel_runner = Arc::clone(&cancel);

    let peer_handle = thread::spawn(move || {
        let mut parser = LinkStreamParser::default();
        let (mut peer_seq, syn_seq) = peer_open_link(&mut peer_sock, &mut parser);

        // 1) Initial 0x5702 -> accessory sends 0x5703 #1 (`wifi_seq_1`).
        send_csm(
            &mut peer_sock,
            &mut peer_seq,
            syn_seq,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        let (wifi_seq_1, msg_id_1) = read_csm_reply(&mut peer_sock, &mut parser);
        assert_eq!(msg_id_1, MSG_WIFI_CONFIG_INFO);

        // 2) Duplicate burst 0x5702 BEFORE ACKing `wifi_seq_1` (ack still == syn_seq):
        //    accessory MUST ACK the link frame but send ZERO duplicate 0x5703!
        send_csm(
            &mut peer_sock,
            &mut peer_seq,
            syn_seq,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        assert_no_csm_payload_for_60ms(&mut peer_sock, &mut parser);

        // 3) Peer explicitly ACKs `wifi_seq_1` and IMMEDIATELY sends a post-consent 0x5702
        //    (zero 500 ms or 5,000 ms delay!): accessory MUST immediately send 0x5703 #2!
        let ack_1 = LinkPacket {
            control: CTRL_ACK,
            seq: peer_seq,
            ack: wifi_seq_1,
            session_id: 0,
            payload: Vec::new(),
        };
        peer_sock.write_all(&ack_1.encode()).unwrap();
        let t_consent = Instant::now();
        send_csm(
            &mut peer_sock,
            &mut peer_seq,
            wifi_seq_1,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        let (wifi_seq_2, msg_id_2) = read_csm_reply(&mut peer_sock, &mut parser);
        assert_eq!(msg_id_2, MSG_WIFI_CONFIG_INFO);
        assert_eq!(wifi_seq_2, wifi_seq_1.wrapping_add(1));
        assert!(
            t_consent.elapsed() < Duration::from_millis(250),
            "post-ACK 0x5702 must be answered immediately without debounce"
        );

        let ack_2 = LinkPacket {
            control: CTRL_ACK,
            seq: peer_seq,
            ack: wifi_seq_2,
            session_id: 0,
            payload: Vec::new(),
        };
        peer_sock.write_all(&ack_2.encode()).unwrap();
        cancel_peer.store(true, Ordering::Release);
        let mut tmp = [0u8; 128];
        while matches!(peer_sock.read(&mut tmp), Ok(n) if n > 0) {}
    });

    let mfi: Arc<dyn MfiProvider> = Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
    let mut events = Vec::new();
    let outcome = run_rfcomm_session_with_options(
        worker_sock.into_raw_fd(),
        make_cfg(),
        mfi,
        Arc::new(AtomicBool::new(false)),
        RfcommSessionOptions {
            audio_output_ready: Arc::new(AtomicBool::new(true)),
            resolve_post_wifi_policy: || PostWifiClosePolicy::HoldUntilPeerOrCancel {
                max_hold: UNPAIRED_RFCOMM_MAX_HOLD,
            },
            should_cancel_hold: move || cancel_runner.load(Ordering::Acquire),
        },
        |ev| events.push(ev),
    )
    .expect("clean causal ack session");
    peer_handle.join().unwrap();

    assert_eq!(outcome.close_reason, RfcommCloseReason::Cancelled);
    let wifi_sent_count = events
        .iter()
        .filter(|e| **e == Iap2Event::WifiCredentialsSent)
        .count();
    assert_eq!(wifi_sent_count, 2);
    assert!(events.iter().any(|e| matches!(
        e,
        Iap2Event::WifiConfigRequestSuppressedInFlight {
            unacked_count: 1,
            ..
        }
    )));
}

#[test]
fn wifi_config_req_with_piggybacked_ack_on_same_packet_answers_immediately() {
    let (worker_sock, mut peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_peer = Arc::clone(&cancel);
    let cancel_runner = Arc::clone(&cancel);

    let peer_handle = thread::spawn(move || {
        let mut parser = LinkStreamParser::default();
        let (mut peer_seq, syn_seq) = peer_open_link(&mut peer_sock, &mut parser);

        send_csm(
            &mut peer_sock,
            &mut peer_seq,
            syn_seq,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        let (wifi_seq_1, msg_id_1) = read_csm_reply(&mut peer_sock, &mut parser);
        assert_eq!(msg_id_1, MSG_WIFI_CONFIG_INFO);

        // No separate pure ACK: piggyback `ack = wifi_seq_1` directly on the 2nd 0x5702!
        send_csm(
            &mut peer_sock,
            &mut peer_seq,
            wifi_seq_1,
            CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
        );
        let (wifi_seq_2, msg_id_2) = read_csm_reply(&mut peer_sock, &mut parser);
        assert_eq!(msg_id_2, MSG_WIFI_CONFIG_INFO);
        assert_eq!(wifi_seq_2, wifi_seq_1.wrapping_add(1));

        cancel_peer.store(true, Ordering::Release);
        let mut tmp = [0u8; 128];
        while matches!(peer_sock.read(&mut tmp), Ok(n) if n > 0) {}
    });

    let mfi: Arc<dyn MfiProvider> = Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
    let mut events = Vec::new();
    let outcome = run_rfcomm_session_with_options(
        worker_sock.into_raw_fd(),
        make_cfg(),
        mfi,
        Arc::new(AtomicBool::new(false)),
        RfcommSessionOptions {
            audio_output_ready: Arc::new(AtomicBool::new(true)),
            resolve_post_wifi_policy: || PostWifiClosePolicy::HoldUntilPeerOrCancel {
                max_hold: UNPAIRED_RFCOMM_MAX_HOLD,
            },
            should_cancel_hold: move || cancel_runner.load(Ordering::Acquire),
        },
        |ev| events.push(ev),
    )
    .expect("clean piggybacked ack session");
    peer_handle.join().unwrap();

    assert_eq!(outcome.close_reason, RfcommCloseReason::Cancelled);
    assert_eq!(
        events
            .iter()
            .filter(|e| **e == Iap2Event::WifiCredentialsSent)
            .count(),
        2
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Iap2Event::WifiConfigRequestSuppressedInFlight { .. }))
    );
}
