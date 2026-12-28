// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn vector_2_link_header_and_twos_complement_checksum() {
    let hdr = [0xFF, 0x5A, 0x00, 0x1A, 0x80, 0x2B, 0x00, 0x00];
    let ck = twos_complement_checksum(&hdr);
    assert_eq!(ck, 0xE2);
    let mut full = hdr.to_vec();
    full.push(ck);
    assert!(verify_checksum(&full));
}

#[test]
fn link_handshake_and_data_framing_roundtrip() {
    let mut acc = Iap2Link::new(0x10);
    let det = acc.start_detect();
    assert_eq!(det, IAP2_DETECT);

    // Peer echoes detect -> accessory sends SYN
    let (syn_out, _) = acc.on_item(ParsedLinkItem::Detect);
    assert_eq!(acc.phase(), LinkPhase::SynSent);
    assert_eq!(syn_out.len(), 1);
    let syn_pkt = LinkPacket::decode(&syn_out[0]).unwrap();
    assert_eq!(syn_pkt.control, CTRL_SYN);
    assert_eq!(syn_pkt.seq, 0x10);

    // Peer sends SYN|ACK -> accessory sends ACK and enters Open
    let mut peer_lsp = LinkSyncPayload::default();
    peer_lsp.sessions[0].id = 0x0B;
    let peer_syn_ack = LinkPacket {
        control: CTRL_SYN | CTRL_ACK,
        seq: 0x50,
        ack: 0x10,
        session_id: 0,
        payload: peer_lsp.encode(),
    };
    let (ack_out, _) = acc.on_item(ParsedLinkItem::Packet(peer_syn_ack));
    assert_eq!(acc.phase(), LinkPhase::Open);
    assert_eq!(acc.control_session_id(), 0x0B);
    assert_eq!(ack_out.len(), 1);
    let ack_pkt = LinkPacket::decode(&ack_out[0]).unwrap();
    assert_eq!(ack_pkt.control, CTRL_ACK);
    assert_eq!(ack_pkt.ack, 0x50);

    // Stream parser recovers detect + packet from fragmented chunks
    let mut parser = LinkStreamParser::default();
    let data_wire = acc.send_control_payload(&[0x40, 0x40, 0x00, 0x06, 0xAA, 0x00]);
    parser.push(&[0x00, 0x11]); // junk before resync
    parser.push(&IAP2_DETECT[..3]);
    assert!(parser.next_item().is_none());
    parser.push(&IAP2_DETECT[3..]);
    parser.push(&data_wire);
    assert_eq!(parser.next_item(), Some(ParsedLinkItem::Detect));
    let pkt = match parser.next_item().unwrap() {
        ParsedLinkItem::Packet(p) => p,
        _ => panic!("expected packet"),
    };
    assert_eq!(pkt.session_id, 0x0B);
    assert_eq!(pkt.payload, vec![0x40, 0x40, 0x00, 0x06, 0xAA, 0x00]);
}

#[test]
fn unacked_count_clears_on_pure_9b_ctrl_ack_and_wraps_u8_seq() {
    let mut acc = Iap2Link::new(0xFE);
    let _ = acc.start_detect();
    let _ = acc.on_item(ParsedLinkItem::Detect);
    assert_eq!(acc.unacked_count(), 1); // SYN seq=0xFE

    let peer_syn_ack = LinkPacket {
        control: CTRL_SYN | CTRL_ACK,
        seq: 0x20,
        ack: 0xFE,
        session_id: 0,
        payload: LinkSyncPayload::default().encode(),
    };
    let _ = acc.on_item(ParsedLinkItem::Packet(peer_syn_ack));
    assert_eq!(acc.phase(), LinkPhase::Open);
    assert_eq!(acc.unacked_count(), 0);

    // Send 0x5703-like control payload at seq=0xFF, then a second at wrapped seq=0x00
    let _ = acc.send_control_payload(&[0x40, 0x40, 0x00, 0x06, 0x57, 0x03]);
    assert_eq!(acc.unacked_count(), 1);
    // Stale duplicate ACK for previous seq=0xFE must NOT clear seq=0xFF
    let stale_ack = LinkPacket {
        control: CTRL_ACK,
        seq: 0x20,
        ack: 0xFE,
        session_id: 0,
        payload: Vec::new(),
    };
    let stale_raw = stale_ack.encode();
    assert_eq!(stale_raw.len(), 9);
    let _ = acc.on_item(ParsedLinkItem::Packet(
        LinkPacket::decode(&stale_raw).unwrap(),
    ));
    assert_eq!(acc.unacked_count(), 1);

    // Pure 9-byte CTRL_ACK for seq=0xFF clears unacked_count to 0
    let ack_ff = LinkPacket {
        control: CTRL_ACK,
        seq: 0x20,
        ack: 0xFF,
        session_id: 0,
        payload: Vec::new(),
    };
    let _ = acc.on_item(ParsedLinkItem::Packet(
        LinkPacket::decode(&ack_ff.encode()).unwrap(),
    ));
    assert_eq!(acc.unacked_count(), 0);

    // Wraparound seq=0x00 -> pure ACK(0x00) clears cleanly
    let _ = acc.send_control_payload(&[0x40, 0x40, 0x00, 0x06, 0x57, 0x03]);
    assert_eq!(acc.unacked_count(), 1);
    let ack_00 = LinkPacket {
        control: CTRL_ACK,
        seq: 0x20,
        ack: 0x00,
        session_id: 0,
        payload: Vec::new(),
    };
    let _ = acc.on_item(ParsedLinkItem::Packet(
        LinkPacket::decode(&ack_00.encode()).unwrap(),
    ));
    assert_eq!(acc.unacked_count(), 0);
}
