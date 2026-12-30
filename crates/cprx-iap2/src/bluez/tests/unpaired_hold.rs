// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux BlueZ RFCOMM unpaired post-credentials hold and cancel-epoch tests.

use super::super::*;
use crate::control::{CsmMessage, Iap2Event, MSG_REQUEST_WIFI_CONFIG};
use crate::link::{
    CTRL_ACK, CTRL_SYN, DEFAULT_CONTROL_SESSION_ID, IAP2_DETECT, LinkPacket, LinkStreamParser,
    LinkSyncPayload, ParsedLinkItem,
};
use crate::rfcomm_runner::RfcommCloseReason;
use std::io::{Read, Write};
use std::os::fd::IntoRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

struct DynamicPairedPeerCache {
    paired: Arc<AtomicBool>,
    last_bt_mac: Mutex<Option<String>>,
}

impl BtPeerCache for DynamicPairedPeerCache {
    fn last_bt_mac(&self) -> Option<String> {
        self.last_bt_mac.lock().unwrap().clone()
    }

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String> {
        *self.last_bt_mac.lock().unwrap() = Some(peer_mac.to_ascii_uppercase());
        Ok(())
    }

    fn clear_last_bt_mac(&self) {
        *self.last_bt_mac.lock().unwrap() = None;
    }

    fn rfcomm_channel(&self, _peer_mac: &str) -> Option<u8> {
        None
    }

    fn set_rfcomm_channel(&self, _peer_mac: &str, _channel: u8) -> Result<(), String> {
        Ok(())
    }

    fn remove_rfcomm_channel(&self, _peer_mac: &str) -> Result<(), String> {
        Ok(())
    }

    fn clear_rfcomm_channels(&self) {}

    fn is_peer_hap_paired(&self, _peer_mac: &str) -> bool {
        self.paired.load(Ordering::Acquire)
    }
}

struct FlagBootstrapPolicy {
    bootstrap_in_flight: Arc<AtomicBool>,
}

impl BtTransportPolicy for FlagBootstrapPolicy {
    fn is_explicit_pairing_active(&self, _now: Instant) -> bool {
        false
    }

    fn is_paging_suppressed(&self, _now: Instant) -> bool {
        false
    }

    fn filter_paging_candidates(&self, candidates: Vec<String>, _now: Instant) -> Vec<String> {
        candidates
    }

    fn on_device_connected(
        &self,
        _peer_mac: Option<&str>,
        _now: Instant,
        _external_pairing_active: bool,
    ) -> bool {
        true
    }

    fn on_inbound_profile_connection(
        &self,
        _peer_mac: Option<&str>,
        _now: Instant,
        _external_pairing_active: bool,
    ) -> bool {
        true
    }

    fn is_bootstrap_handoff_in_flight(&self) -> bool {
        self.bootstrap_in_flight.load(Ordering::Acquire)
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

fn make_test_shared_dynamic(
    paired: Arc<AtomicBool>,
    bootstrap_in_flight: Arc<AtomicBool>,
    on_status: Arc<dyn Fn(dbus_impl::BtStatusEvent) + Send + Sync>,
) -> Arc<dbus_impl::BluezShared> {
    let cfg = dbus_impl::BluezConfig {
        hci: "hci0".into(),
        alias: "cprxd-test".into(),
        bt_lib_dir: PathBuf::from("/nonexistent"),
        explicit_bt_mac: Some("02:11:22:33:44:56".into()),
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_ssid: "TestAP".into(),
        wifi_passphrase: "test-passphrase".into(),
        wifi_channel: 11,
        firmware_version: "0.1.0".into(),
        disconnect_acl_on_bootstrap: true,
        audio_output_ready: Arc::new(AtomicBool::new(true)),
        policy: Arc::new(FlagBootstrapPolicy {
            bootstrap_in_flight,
        }),
        peer_cache: Arc::new(DynamicPairedPeerCache {
            paired,
            last_bt_mac: Mutex::new(None),
        }),
    };
    let mfi: Arc<dyn cprx_mfi::MfiProvider> = Arc::new(cprx_mfi::MockMfiProvider::new(
        vec![0x30; 128],
        vec![0xAA; 128],
    ));
    dbus_impl::BluezShared::new(cfg, mfi, Arc::new(AtomicBool::new(false)), on_status)
}

fn make_test_shared(
    paired: bool,
    on_status: Arc<dyn Fn(dbus_impl::BtStatusEvent) + Send + Sync>,
) -> Arc<dbus_impl::BluezShared> {
    make_test_shared_dynamic(
        Arc::new(AtomicBool::new(paired)),
        Arc::new(AtomicBool::new(false)),
        on_status,
    )
}

fn wait_for_flag_clear(flag: &AtomicBool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !flag.load(Ordering::SeqCst) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn run_unpaired_peer_handshake(mut peer_sock: UnixStream) {
    let mut parser = LinkStreamParser::default();
    let mut buf = [0u8; 512];
    assert_eq!(
        read_next_link_item(&mut peer_sock, &mut parser),
        ParsedLinkItem::Detect
    );
    peer_sock.write_all(&IAP2_DETECT).unwrap();
    let syn = match read_next_link_item(&mut peer_sock, &mut parser) {
        ParsedLinkItem::Packet(p) => p,
        other => panic!("expected SYN, got {other:?}"),
    };
    assert_eq!(syn.control, CTRL_SYN);
    let mut peer_seq = 0x40u8;
    let syn_ack = LinkPacket {
        control: CTRL_SYN | CTRL_ACK,
        seq: peer_seq,
        ack: syn.seq,
        session_id: 0,
        payload: LinkSyncPayload::default().encode(),
    };
    peer_sock.write_all(&syn_ack.encode()).unwrap();
    let _ = read_next_link_item(&mut peer_sock, &mut parser);

    peer_seq = peer_seq.wrapping_add(1);
    let req_wifi = LinkPacket {
        control: CTRL_ACK,
        seq: peer_seq,
        ack: syn.seq,
        session_id: DEFAULT_CONTROL_SESSION_ID,
        payload: CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
    };
    peer_sock.write_all(&req_wifi.encode()).unwrap();

    let mut wifi_seq = None;
    for _ in 0..4 {
        if let ParsedLinkItem::Packet(p) = read_next_link_item(&mut peer_sock, &mut parser)
            && !p.payload.is_empty()
        {
            wifi_seq = Some(p.seq);
            break;
        }
    }
    let wifi_seq = wifi_seq.expect("expected 0x5703 packet");
    let final_ack = LinkPacket {
        control: CTRL_ACK,
        seq: peer_seq,
        ack: wifi_seq,
        session_id: 0,
        payload: Vec::new(),
    };
    // Tolerate BrokenPipe if the worker already closed immediately (e.g. TargetMismatch cancel).
    let _ = peer_sock.write_all(&final_ack.encode());

    // Keep reading until the worker closes RFCOMM on cancel.
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    while matches!(peer_sock.read(&mut buf), Ok(n) if n > 0) {}
}

#[test]
fn unpaired_rfcomm_worker_holds_open_skips_sync_disconnect_and_exits_on_cancel() {
    let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let (wifi_tx, wifi_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<(bool, bool, RfcommCloseReason, u64)>();
    let peer_mac = "58:E2:8F:45:90:A9";
    let unrelated_mac = "AA:BB:CC:DD:EE:02";

    let shared = make_test_shared(
        false,
        Arc::new(move |ev| match ev {
            dbus_impl::BtStatusEvent::Iap2Event {
                event: Iap2Event::WifiCredentialsSent,
                ..
            } => {
                let _ = wifi_tx.send(());
            }
            dbus_impl::BtStatusEvent::BtBootstrapComplete {
                wifi_creds_sent,
                disconnect,
                close_reason,
                elapsed_ms,
                ..
            } => {
                let _ = done_tx.send((
                    wifi_creds_sent,
                    disconnect.is_some(),
                    close_reason,
                    elapsed_ms,
                ));
            }
            _ => {}
        }),
    );
    shared.bluez_online.store(true, Ordering::SeqCst);
    let ctl = super::super::control::BluezControl::new(Arc::clone(&shared));
    let active_guard = shared
        .try_claim_active_rfcomm(peer_mac)
        .expect("fresh active_rfcomm claim");
    dbus_impl::spawn_rfcomm_worker(
        worker_sock.into_raw_fd(),
        peer_mac.to_string(),
        dbus_impl::RfcommConnectionSource::Server,
        false,
        &shared,
        active_guard,
    );

    // Pre-WifiCredentialsSent trigger_connect must not prematurely abort the post-creds hold.
    ctl.trigger_connect(Some(peer_mac.to_string()));

    let peer_handle = thread::spawn(move || run_unpaired_peer_handshake(peer_sock));

    wifi_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("expected WifiCredentialsSent");

    // Disconnecting an unrelated peer must not disturb this peer's active unpaired hold.
    ctl.request_disconnect(Some(unrelated_mac.to_string()), false);
    assert!(
        done_rx.recv_timeout(Duration::from_millis(70)).is_err(),
        "unpaired RFCOMM hold must remain open past 15 ms FastClose and ignore unrelated disconnect"
    );

    // Wi-Fi arrival cancel exits within <= 50 ms polling window with no sync ACL disconnect.
    let cancel_t0 = Instant::now();
    ctl.cancel_post_creds_rfcomm_hold();
    let (wifi_sent, had_disconnect, close_reason, elapsed_ms) = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("expected BtBootstrapComplete after cancel");
    peer_handle.join().unwrap();
    assert!(wifi_sent);
    assert!(!had_disconnect);
    assert_eq!(close_reason, RfcommCloseReason::Cancelled);
    assert!(elapsed_ms >= 60);
    assert!(cancel_t0.elapsed() < Duration::from_millis(300));
    assert!(wait_for_flag_clear(
        &shared.active_rfcomm,
        Duration::from_millis(500)
    ));
}

#[test]
fn bluez_control_methods_bump_rfcomm_cancel_epoch_and_scope_request_disconnect() {
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let shared = make_test_shared(false, Arc::new(|_| {}));
    shared.bluez_online.store(true, Ordering::SeqCst);
    shared
        .state
        .lock()
        .unwrap()
        .set_last_connected_mac(Some(mac_a.to_string()));
    let ctl = super::super::control::BluezControl::new(Arc::clone(&shared));

    let epoch = || shared.rfcomm_cancel_epoch.load(Ordering::Acquire);
    assert_eq!(epoch(), 0);

    ctl.cancel_post_creds_rfcomm_hold();
    assert_eq!(epoch(), 1);

    ctl.set_wifi_carplay_active(false);
    assert_eq!(epoch(), 1);
    ctl.set_wifi_carplay_active(true);
    assert_eq!(epoch(), 2);

    ctl.on_pairing_started();
    assert_eq!(epoch(), 3);

    ctl.trigger_connect(Some(mac_a.to_string()));
    assert_eq!(epoch(), 4);

    // Malformed or unrelated target MAC in request_disconnect leaves active RFCOMM epoch untouched.
    ctl.request_disconnect(Some("not-a-mac".to_string()), false);
    assert_eq!(epoch(), 4);
    ctl.request_disconnect(Some(mac_b.to_string()), false);
    assert_eq!(epoch(), 4);

    // Matching MAC or unscoped disconnect cancels the active RFCOMM hold.
    ctl.request_disconnect(Some(mac_a.to_string()), false);
    assert_eq!(epoch(), 5);
    ctl.request_disconnect(None, false);
    assert_eq!(epoch(), 6);

    ctl.disable_bluetooth_for_session(Some(mac_a.to_string()), false);
    assert_eq!(epoch(), 7);

    ctl.reset_for_cleared_pairings(None);
    assert!(epoch() >= 8);
}

#[test]
fn pre_creds_target_mismatch_cancels_unpaired_hold_immediately_and_releases_active_rfcomm() {
    let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let (done_tx, done_rx) = mpsc::channel::<(bool, bool, RfcommCloseReason, u64)>();
    let ctl_slot: Arc<Mutex<Option<super::super::control::BluezControl>>> =
        Arc::new(Mutex::new(None));
    let ctl_slot_cb = Arc::clone(&ctl_slot);
    let phone_a = "58:E2:8F:45:90:A9";
    let phone_b = "AA:BB:CC:DD:EE:02";

    let shared = make_test_shared(
        false,
        Arc::new(move |ev| match ev {
            dbus_impl::BtStatusEvent::Iap2Event {
                event: Iap2Event::WifiCredentialsSent,
                ..
            } => {
                // Model `bootstrap/bluez.rs` receiving `PostCredsHandoffOutcome::TargetMismatch`
                // and cancelling the unpaired hold synchronously during `WifiCredentialsSent`.
                if let Some(ref ctl) = *ctl_slot_cb.lock().unwrap() {
                    ctl.cancel_post_creds_rfcomm_hold();
                }
            }
            dbus_impl::BtStatusEvent::BtBootstrapComplete {
                wifi_creds_sent,
                disconnect,
                close_reason,
                elapsed_ms,
                ..
            } => {
                let _ = done_tx.send((
                    wifi_creds_sent,
                    disconnect.is_some(),
                    close_reason,
                    elapsed_ms,
                ));
            }
            _ => {}
        }),
    );
    let ctl = super::super::control::BluezControl::new(Arc::clone(&shared));
    *ctl_slot.lock().unwrap() = Some(ctl.clone());
    let active_guard = shared
        .try_claim_active_rfcomm(phone_a)
        .expect("fresh active_rfcomm claim");
    dbus_impl::spawn_rfcomm_worker(
        worker_sock.into_raw_fd(),
        phone_a.to_string(),
        dbus_impl::RfcommConnectionSource::Server,
        false,
        &shared,
        active_guard,
    );

    // Pre-credentials `ConnectSession(Phone B)` fires while Phone A is still in iAP2 auth.
    ctl.trigger_connect(Some(phone_b.to_string()));
    let peer_handle = thread::spawn(move || run_unpaired_peer_handshake(peer_sock));

    let (wifi_sent, had_disconnect, close_reason, elapsed_ms) = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("TargetMismatch must cancel unpaired hold immediately");
    peer_handle.join().unwrap();
    assert!(wifi_sent);
    assert!(!had_disconnect);
    assert_eq!(close_reason, RfcommCloseReason::Cancelled);
    assert!(
        elapsed_ms < 200,
        "TargetMismatch must release immediately instead of 30 s hold, got {elapsed_ms} ms"
    );
    assert!(wait_for_flag_clear(
        &shared.active_rfcomm,
        Duration::from_millis(500)
    ));
    assert!(
        shared.try_claim_active_rfcomm(phone_b).is_some(),
        "Phone B must be able to claim active_rfcomm immediately after mismatch exit"
    );
}

#[test]
fn peer_becoming_hap_paired_between_spawn_and_wifi_creds_uses_fast_close_and_sync_disconnect() {
    let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let paired = Arc::new(AtomicBool::new(false));
    let bootstrap_in_flight = Arc::new(AtomicBool::new(false));
    let paired_cb = Arc::clone(&paired);
    let bootstrap_cb = Arc::clone(&bootstrap_in_flight);
    let (done_tx, done_rx) = mpsc::channel::<(bool, bool, RfcommCloseReason, u64)>();
    let peer_mac = "58:E2:8F:45:90:A9";

    let shared = make_test_shared_dynamic(
        Arc::clone(&paired),
        Arc::clone(&bootstrap_in_flight),
        Arc::new(move |ev| match ev {
            dbus_impl::BtStatusEvent::AclConnected { .. } => {
                // Peer completes Wi-Fi Pair-Verify between worker spawn and `WifiCredentialsSent`.
                paired_cb.store(true, Ordering::Release);
            }
            dbus_impl::BtStatusEvent::Iap2Event {
                event: Iap2Event::WifiCredentialsSent,
                ..
            } => {
                // Model `begin_post_creds_handoff` arming `pending_bootstrap_gen` for the now-paired peer.
                bootstrap_cb.store(true, Ordering::Release);
            }
            dbus_impl::BtStatusEvent::BtBootstrapComplete {
                wifi_creds_sent,
                disconnect,
                close_reason,
                elapsed_ms,
                ..
            } => {
                let _ = done_tx.send((
                    wifi_creds_sent,
                    disconnect.is_some(),
                    close_reason,
                    elapsed_ms,
                ));
            }
            _ => {}
        }),
    );
    let active_guard = shared
        .try_claim_active_rfcomm(peer_mac)
        .expect("fresh active_rfcomm claim");
    dbus_impl::spawn_rfcomm_worker(
        worker_sock.into_raw_fd(),
        peer_mac.to_string(),
        dbus_impl::RfcommConnectionSource::Server,
        false,
        &shared,
        active_guard,
    );

    let peer_handle = thread::spawn(move || run_unpaired_peer_handshake(peer_sock));

    let (wifi_sent, had_disconnect, close_reason, elapsed_ms) = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("peer becoming paired mid-handshake must fast-close instead of 30 s deadlock");
    peer_handle.join().unwrap();
    assert!(wifi_sent);
    assert!(
        had_disconnect,
        "paired handoff resolved at WifiCredentialsSent must execute sync ACL disconnect"
    );
    assert_eq!(close_reason, RfcommCloseReason::Acked);
    assert!(
        elapsed_ms < 250,
        "expected FastClose (~15 ms acked), got {elapsed_ms} ms"
    );
    assert!(wait_for_flag_clear(
        &shared.active_rfcomm,
        Duration::from_millis(500)
    ));
}
