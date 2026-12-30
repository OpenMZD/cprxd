// SPDX-License-Identifier: GPL-3.0-or-later
//! Multi-phone target affinity, zero-controller Pair-Setup gate, and pairing-displacement tests.

use super::make_test_state_with;
use crate::ipc::ContinuityCommand;
use crate::session::{DaemonRtspCallbacks, PostCredsHandoffOutcome};
use cprx_hap::store::PairingStore;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::server::RtspCallbacks;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn mk_ctrl_peer(instance: &str, bt_id: Option<&str>, port: u16, addr: IpAddr) -> CarPlayCtrlPeer {
    CarPlayCtrlPeer {
        instance: instance.into(),
        bt_id: bt_id.map(str::to_string),
        port,
        addrs: vec![addr],
    }
}

fn send_pair_setup_m1(rtsp_port: u16) -> String {
    let m1_body = [0x00u8, 0x01, 0x00, 0x06, 0x01, 0x01];
    let mut s = TcpStream::connect(("127.0.0.1", rtsp_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let req = format!(
        "POST /pair-setup RTSP/1.0\r\nCSeq: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        m1_body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(&m1_body).unwrap();
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[test]
fn forget_device_zero_controllers_blocks_mdns_invite_and_rtsp_pair_setup_until_bt_handoff() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 114));
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 103));

    let (dir, st, stop) = make_test_state_with("forget-pair-gate", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
    });
    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(&st),
    });

    rtsp_cb.on_verified_session_peer(1, cid_a, ip_a);
    rtsp_cb.on_pair_verify_ok(1, cid_a, ip_a);
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_pair_setup_allowed());
    assert!(!st.can_advertise_mdns());

    let peer_a = mk_ctrl_peer("PhoneA._carplay-ctrl._tcp.local", Some(mac_a), 50507, ip_a);
    let peer_unknown = mk_ctrl_peer("Unknown._carplay-ctrl._tcp.local", None, 50508, ip_b);
    assert!(!st.should_invite_mdns_peer(&peer_a));
    assert!(!st.should_invite_mdns_peer(&peer_unknown));

    let rtsp_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cprx_rtsp::server::spawn_rtsp_server(
        rtsp_port,
        0,
        Arc::clone(&st.store),
        None,
        Arc::clone(&rtsp_cb) as Arc<dyn RtspCallbacks>,
        st.session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    assert!(
        send_pair_setup_m1(rtsp_port).starts_with("RTSP/1.0 503 Service Unavailable"),
        "POST /pair-setup MUST be refused without fresh BT handoff"
    );

    // Bare BT AclConnected must NOT arm Pair-Setup; only WifiCredentialsSent arms it!
    st.on_bt_acl_connected(mac_b);
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(
        st.begin_post_creds_handoff(Some(mac_b.into())),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(st.is_pair_setup_allowed());
    assert!(st.can_advertise_mdns());
    assert!(!st.should_invite_mdns_peer(&peer_a));
    let peer_b = mk_ctrl_peer("PhoneB._carplay-ctrl._tcp.local", Some(mac_b), 51286, ip_b);
    assert!(st.should_invite_mdns_peer(&peer_b));
    assert!(
        send_pair_setup_m1(rtsp_port).starts_with("RTSP/1.0 200 OK"),
        "POST /pair-setup MUST succeed once BT handoff is active"
    );

    // ClearPairings immediately closes the BT Pair-Setup window again!
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert!(!st.is_pair_setup_allowed());
    assert!(send_pair_setup_m1(rtsp_port).starts_with("RTSP/1.0 503 Service Unavailable"));

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_phone_a_suppressed_for_mdns(
    st: &crate::session::SharedRuntimeState,
    peer_id: &CarPlayCtrlPeer,
    peer_noid_v6: &CarPlayCtrlPeer,
    peer_noid_v4: &CarPlayCtrlPeer,
) {
    assert!(!st.should_invite_mdns_peer(peer_id));
    assert!(!st.should_invite_mdns_peer(peer_noid_v6));
    assert!(!st.should_invite_mdns_peer(peer_noid_v4));
}

#[test]
fn disconnect_phone_a_then_connect_phone_b_blocks_phone_a_mdns_and_pair_verify_hijack() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let ip_a_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0x11, 0x22, 0x33, 0x44));
    let ip_a_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 114));
    let ip_b_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd));

    let (dir, st, _stop) = make_test_state_with("multiphone-hijack", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.upsert_controller(cid_b.into(), pk_b).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
        store.bind_unmapped_controller_mac(mac_b, cid_b).unwrap();
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    rtsp_cb.on_verified_session_peer(1, cid_a, ip_a_v6);
    rtsp_cb.on_pair_verify_ok(1, cid_a, ip_a_v6);

    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_b.into()),
    });

    let peer_a_id = mk_ctrl_peer(
        "PhoneA._carplay-ctrl._tcp.local",
        Some(mac_a),
        50507,
        ip_a_v6,
    );
    let peer_a_noid_v6 = mk_ctrl_peer("PhoneA._carplay-ctrl._tcp.local", None, 50507, ip_a_v6);
    let peer_a_noid_v4 = mk_ctrl_peer("PhoneA._carplay-ctrl._tcp.local", None, 50507, ip_a_v4);
    assert_phone_a_suppressed_for_mdns(&st, &peer_a_id, &peer_a_noid_v6, &peer_a_noid_v4);
    assert!(rtsp_cb.should_suppress_incoming_peer(ip_a_v6));

    // Pre-auth RTSP from displaced Phone A's alternate IPv4 defers coex & fails Pair-Verify M4.
    assert!(!st.policy.is_wifi_priority());
    assert!(st.should_defer_preauth_rtsp_radio_switch());
    rtsp_cb.on_rtsp_accepted("198.51.100.114:50533");
    assert!(!st.policy.is_wifi_priority());
    assert!(!rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v4));
    assert!(rtsp_cb.should_suppress_incoming_peer(ip_a_v4));
    assert!(!st.policy.is_wifi_priority());

    // Stray BT AclConnected / WifiCredentialsSent from Phone A cannot hijack Phone B's target.
    st.on_bt_acl_connected(mac_a);
    assert_eq!(
        st.begin_post_creds_handoff(Some(mac_a.into())),
        PostCredsHandoffOutcome::TargetMismatch
    );
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(mac_b));
    assert!(!st.should_invite_mdns_peer(&peer_a_id));
    assert!(!rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v6));

    // Phone B is welcomed and passes Pair-Verify M4 cleanly.
    let peer_b_id = mk_ctrl_peer(
        "iPhone._carplay-ctrl._tcp.local",
        Some(mac_b),
        51286,
        ip_b_v6,
    );
    let peer_b_noid = mk_ctrl_peer("iPhone._carplay-ctrl._tcp.local", None, 51286, ip_b_v6);
    assert!(st.should_invite_mdns_peer(&peer_b_id));
    st.on_bt_acl_connected(mac_b);
    assert!(st.begin_post_creds_handoff(Some(mac_b.into())).is_paired());
    assert!(st.should_invite_mdns_peer(&peer_b_noid));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v6));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v4));
    assert!(rtsp_cb.should_allow_verified_controller(cid_b, ip_b_v6));
    rtsp_cb.on_verified_session_peer(2, cid_b, ip_b_v6);
    rtsp_cb.on_pair_verify_ok(2, cid_b, ip_b_v6);
    st.on_bt_bootstrap_complete(true);
    assert!(st.policy.is_wifi_priority());

    // Explicit ConnectSession(Phone A) releases Phone A cleanly.
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_a.into()),
    });
    assert!(!rtsp_cb.should_suppress_incoming_peer(ip_a_v6));
    assert!(st.should_invite_mdns_peer(&peer_a_id));
    assert!(rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v6));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_pairing_mode_displaces_live_phone_and_keeps_it_suppressed_after_early_exit() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let ip_a_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0x11, 0x22, 0x33, 0x44));
    let ip_a_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 114));
    let ip_b_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd));

    let (dir, st, _stop) = make_test_state_with("pair-displace", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    rtsp_cb.on_verified_session_peer(1, cid_a, ip_a_v6);
    rtsp_cb.on_pair_verify_ok(1, cid_a, ip_a_v6);

    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    assert!(st.finish_active_session(1));

    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    assert!(!st.is_user_disconnected());
    let peer_a_id = mk_ctrl_peer(
        "PhoneA._carplay-ctrl._tcp.local",
        Some(mac_a),
        50507,
        ip_a_v6,
    );
    let peer_a_noid = mk_ctrl_peer("PhoneA._carplay-ctrl._tcp.local", None, 50507, ip_a_v6);
    let peer_a_noid_v4 = mk_ctrl_peer("PhoneA._carplay-ctrl._tcp.local", None, 50507, ip_a_v4);
    assert!(!st.can_advertise_mdns());
    assert!(!st.should_invite_mdns_peer(&peer_a_id));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v4));
    assert!(rtsp_cb.should_suppress_incoming_peer(ip_a_v6));
    assert!(!rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v4));

    st.on_bt_acl_connected(mac_b);
    assert_eq!(
        st.begin_post_creds_handoff(Some(mac_b.into())),
        PostCredsHandoffOutcome::UnpairedHold
    );
    let peer_b = mk_ctrl_peer("iPhone._carplay-ctrl._tcp.local", None, 51286, ip_b_v6);
    assert!(st.is_pair_setup_allowed());
    assert!(st.should_invite_mdns_peer(&peer_b));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid));

    let _ = std::fs::remove_dir_all(&dir);
}
