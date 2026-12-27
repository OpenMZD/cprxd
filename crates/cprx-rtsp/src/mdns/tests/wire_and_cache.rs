// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for mDNS DNS wire encoding/decoding, `MdnsPeerCache`, and `NETLINK_ROUTE` parsing.

use super::super::netlink::{NLMSG_HDRLEN, RTM_DELADDR, RTM_NEWADDR, RTM_NEWNEIGH};
use super::super::wire::{push_dns_name, push_rr};
use super::super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn sample_cfg() -> MdnsServiceConfig {
    MdnsServiceConfig {
        iface: "wlan0".into(),
        instance_name: "CarPlay".into(),
        host_label: "cprxd".into(),
        port: 7000,
        device_id_mac: "02:11:22:33:44:56".into(),
        features: 0x0000_C061_6817_8280,
        flags: 0x04,
        model: "CarPlay".into(),
        srcvers: "366.0".into(),
        protovers: "1.1".into(),
        pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
        pk_hex: "aa".repeat(32),
    }
}

#[test]
fn encodes_airplay_mdns_response_and_matches_queries() {
    let cfg = sample_cfg();
    assert_eq!(cfg.features_txt_value(), "0x68178280,0xC061");

    let v4 = Some(Ipv4Addr::new(192, 168, 50, 1));
    let v6 = Some(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4456,
    ));
    let pkt = build_airplay_response(&cfg, v4, v6, false);
    assert!(pkt.len() > 120);
    assert_eq!(&pkt[2..4], &[0x84, 0x00]);
    assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 6);

    let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    push_dns_name(&mut q, AIRPLAY_SERVICE);
    q.extend_from_slice(&TYPE_PTR.to_be_bytes());
    q.extend_from_slice(&CLASS_IN_FLUSH.to_be_bytes());
    assert_eq!(parse_relevant_query(&q, &cfg), Some(true));
}

#[test]
fn parses_carplay_ctrl_announcement_with_ipv6_and_bt_id() {
    let mut answers = Vec::new();
    let inst = "iPhone._carplay-ctrl._tcp.local";
    let host = "iPhone.local";

    let mut ptr_rd = Vec::new();
    push_dns_name(&mut ptr_rd, inst);
    push_rr(
        &mut answers,
        CARPLAY_CTRL_SERVICE,
        TYPE_PTR,
        CLASS_IN,
        120,
        &ptr_rd,
    );

    let mut srv_rd = Vec::new();
    srv_rd.extend_from_slice(&[0, 0, 0, 0]);
    srv_rd.extend_from_slice(&50000u16.to_be_bytes());
    push_dns_name(&mut srv_rd, host);
    push_rr(&mut answers, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv_rd);

    let txt_entry = b"id=AA:BB:CC:DD:EE:FF";
    let mut txt_rd = vec![txt_entry.len() as u8];
    txt_rd.extend_from_slice(txt_entry);
    push_rr(&mut answers, inst, TYPE_TXT, CLASS_IN_FLUSH, 120, &txt_rd);

    let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4);
    push_rr(
        &mut answers,
        host,
        TYPE_AAAA,
        CLASS_IN_FLUSH,
        120,
        &ip6.octets(),
    );

    let mut pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 4, 0, 0, 0, 0];
    pkt.extend_from_slice(&answers);

    let peer = parse_carplay_ctrl_response(&pkt).expect("parse carplay-ctrl peer");
    assert_eq!(peer.bt_id.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    assert_eq!(peer.port, 50000);
    assert_eq!(peer.addrs, vec![IpAddr::V6(ip6)]);
}

#[test]
fn mdns_peer_cache_resolves_split_srv_with_sender_ip_fallback() {
    let mut cache = MdnsPeerCache::default();
    let inst = "iPhone._carplay-ctrl._tcp.local";
    let host = "iPhone.local";

    let mut srv_rd = Vec::new();
    srv_rd.extend_from_slice(&[0, 0, 0, 0]);
    srv_rd.extend_from_slice(&50867u16.to_be_bytes());
    push_dns_name(&mut srv_rd, host);
    let mut ans1 = Vec::new();
    push_rr(&mut ans1, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv_rd);
    let mut pkt1 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    pkt1.extend_from_slice(&ans1);

    let sender = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0x11, 0x22, 0x33, 0x44));
    let peer1 = cache
        .ingest(&pkt1, Some(sender))
        .expect("resolve via sender_ip");
    assert_eq!(peer1.port, 50867);
    assert_eq!(peer1.addrs, vec![sender]);

    let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd);
    let mut ans2 = Vec::new();
    push_rr(
        &mut ans2,
        host,
        TYPE_AAAA,
        CLASS_IN_FLUSH,
        120,
        &ip6.octets(),
    );
    let mut pkt2 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    pkt2.extend_from_slice(&ans2);

    let peer2 = cache
        .ingest(&pkt2, Some(sender))
        .expect("resolve via cached SRV + AAAA");
    assert_eq!(peer2.port, 50867);
    assert_eq!(peer2.addrs, vec![sender, IpAddr::V6(ip6)]);
}

#[test]
fn mdns_peer_cache_rejects_stale_home_lan_addrs_honors_cache_flush_and_srv_port_update() {
    let mut cache = MdnsPeerCache::default();
    cache.set_local_ipv4(Some((
        Ipv4Addr::new(192, 168, 100, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    )));

    let inst = "iPhone._carplay-ctrl._tcp.local";
    let host = "iPhone.local";
    let stale_fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0044);
    let stale_ula = Ipv6Addr::new(0xfd00, 0x1234, 0x0200, 0, 0x0001, 0x0002, 0x0003, 0x0004);
    let stale_globals = [
        Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 2),
        Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 3),
        Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 4),
        Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 5),
    ];
    let stale_v4 = Ipv4Addr::new(10, 20, 30, 40);
    let live_fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd);
    let live_v4 = Ipv4Addr::new(192, 168, 100, 103);

    let mut ans1 = Vec::new();
    let mut srv1 = vec![0, 0, 0, 0];
    srv1.extend_from_slice(&51284u16.to_be_bytes());
    push_dns_name(&mut srv1, host);
    push_rr(&mut ans1, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv1);
    push_rr(
        &mut ans1,
        host,
        TYPE_AAAA,
        CLASS_IN,
        120,
        &stale_fe80.octets(),
    );
    push_rr(
        &mut ans1,
        host,
        TYPE_AAAA,
        CLASS_IN,
        120,
        &stale_ula.octets(),
    );
    for g in &stale_globals {
        push_rr(&mut ans1, host, TYPE_AAAA, CLASS_IN, 120, &g.octets());
    }
    push_rr(&mut ans1, host, TYPE_A, CLASS_IN, 120, &stale_v4.octets());

    let mut pkt1 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 9, 0, 0, 0, 0];
    pkt1.extend_from_slice(&ans1);
    let peer1 = cache
        .ingest(&pkt1, Some(IpAddr::V6(live_fe80)))
        .expect("peer1 must resolve");
    assert_eq!(peer1.port, 51284);
    assert_eq!(
        peer1.addrs,
        vec![IpAddr::V6(live_fe80), IpAddr::V6(stale_fe80)]
    );

    let mut ans2 = Vec::new();
    let mut srv2 = vec![0, 0, 0, 0];
    srv2.extend_from_slice(&51286u16.to_be_bytes());
    push_dns_name(&mut srv2, host);
    push_rr(&mut ans2, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv2);
    push_rr(
        &mut ans2,
        host,
        TYPE_AAAA,
        CLASS_IN_FLUSH,
        120,
        &live_fe80.octets(),
    );
    push_rr(
        &mut ans2,
        host,
        TYPE_A,
        CLASS_IN_FLUSH,
        120,
        &live_v4.octets(),
    );
    let mut pkt2 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 3, 0, 0, 0, 0];
    pkt2.extend_from_slice(&ans2);
    let peer2 = cache
        .ingest(&pkt2, Some(IpAddr::V6(live_fe80)))
        .expect("peer2 must resolve");
    assert_eq!(peer2.port, 51286);
    assert_eq!(
        peer2.addrs,
        vec![IpAddr::V6(live_fe80), IpAddr::V4(live_v4)]
    );

    let mut ans3 = Vec::new();
    push_rr(&mut ans3, inst, TYPE_SRV, CLASS_IN_FLUSH, 0, &srv2);
    let mut pkt3 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    pkt3.extend_from_slice(&ans3);
    assert!(cache.ingest(&pkt3, Some(IpAddr::V6(live_fe80))).is_none());
}

#[test]
fn mdns_peer_cache_evicts_oldest_at_cap_and_removes_ttl_zero_addrs() {
    let mut cache = MdnsPeerCache::default();
    let inst = "Phone._carplay-ctrl._tcp.local";
    let host = "Phone.local";

    let mut ans = Vec::new();
    let mut srv = vec![0, 0, 0, 0];
    srv.extend_from_slice(&50001u16.to_be_bytes());
    push_dns_name(&mut srv, host);
    push_rr(&mut ans, inst, TYPE_SRV, CLASS_IN, 120, &srv);
    for i in 1u16..=8 {
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i);
        push_rr(&mut ans, host, TYPE_AAAA, CLASS_IN, 120, &ip.octets());
    }
    let mut pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 9, 0, 0, 0, 0];
    pkt.extend_from_slice(&ans);
    let p1 = cache.ingest(&pkt, None).unwrap();
    assert_eq!(p1.addrs.len(), 8);

    let ip9 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
    let mut ans2 = Vec::new();
    push_rr(&mut ans2, host, TYPE_AAAA, CLASS_IN, 120, &ip9.octets());
    let mut pkt2 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    pkt2.extend_from_slice(&ans2);
    let p2 = cache.ingest(&pkt2, None).unwrap();
    assert_eq!(p2.addrs.len(), 8);
    assert_eq!(p2.addrs[0], IpAddr::V6(ip9));
    assert!(
        !p2.addrs
            .contains(&IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
    );

    let mut ans3 = Vec::new();
    push_rr(&mut ans3, host, TYPE_AAAA, CLASS_IN, 0, &ip9.octets());
    let mut pkt3 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    pkt3.extend_from_slice(&ans3);
    let _ = cache.ingest(&pkt3, None);
    assert!(
        !cache
            .get_host_addrs("phone.local")
            .unwrap()
            .contains(&IpAddr::V6(ip9))
    );
}

fn build_nlmsg(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
    let total = NLMSG_HDRLEN + payload.len();
    let aligned = (total + 3) & !3;
    let mut out = vec![0u8; aligned];
    out[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
    out[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
    out[NLMSG_HDRLEN..total].copy_from_slice(payload);
    out
}

#[test]
fn netlink_route_parser_handles_ifaddr_active_neigh_and_malformed_frames() {
    let mut ifa = [0u8; 8];
    ifa[4..8].copy_from_slice(&2u32.to_ne_bytes());
    let w1 = parse_netlink_route_events(&build_nlmsg(RTM_NEWADDR, &ifa), 2);
    assert!(w1.iface_addr_changed);
    assert!(!w1.neighbor_active);

    let mut ifa_other = [0u8; 8];
    ifa_other[4..8].copy_from_slice(&3u32.to_ne_bytes());
    assert_eq!(
        parse_netlink_route_events(&build_nlmsg(RTM_NEWADDR, &ifa_other), 2),
        NetlinkRouteWake::default()
    );

    let mut ndm_ok = [0u8; 12];
    ndm_ok[4..8].copy_from_slice(&2i32.to_ne_bytes());
    ndm_ok[8..10].copy_from_slice(&0x02u16.to_ne_bytes());
    let w2 = parse_netlink_route_events(&build_nlmsg(RTM_NEWNEIGH, &ndm_ok), 2);
    assert!(!w2.iface_addr_changed);
    assert!(w2.neighbor_active);

    for non_reachable in [
        0x01u16,
        0x04,
        0x08,
        0x10,
        0x20,
        0x80,
        0x04 | 0x08 | 0x10 | 0x80,
    ] {
        let mut ndm_non_reach = [0u8; 12];
        ndm_non_reach[4..8].copy_from_slice(&2i32.to_ne_bytes());
        ndm_non_reach[8..10].copy_from_slice(&non_reachable.to_ne_bytes());
        assert_eq!(
            parse_netlink_route_events(&build_nlmsg(RTM_NEWNEIGH, &ndm_non_reach), 2),
            NetlinkRouteWake::default(),
            "ndm_state=0x{non_reachable:02x} must not set neighbor_active"
        );
    }

    let mut multi = build_nlmsg(RTM_DELADDR, &ifa);
    multi.extend_from_slice(&build_nlmsg(RTM_NEWNEIGH, &ndm_ok));
    let wm = parse_netlink_route_events(&multi, 2);
    assert!(wm.iface_addr_changed);
    assert!(wm.neighbor_active);

    assert_eq!(
        parse_netlink_route_events(&[0u8; 32], 2),
        NetlinkRouteWake::default()
    );
    assert_eq!(
        parse_netlink_route_events(&[0xFF; 16], 2),
        NetlinkRouteWake::default()
    );
    assert_eq!(
        parse_netlink_route_events(&multi, 0),
        NetlinkRouteWake::default()
    );
}
