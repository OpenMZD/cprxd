// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux `bluez-dbus` integration tests for Bug A (unpaired hold timeout stale-ACL teardown and
//! `PeerEof` taint tracking) and Bug B (pairing-start in-flight page cancellation and 1,500 ms
//! pairing-exit settle).

use super::super::*;
use crate::control::{CsmMessage, MSG_REQUEST_WIFI_CONFIG};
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

struct UnpairedCache {
    last_bt_mac: Mutex<Option<String>>,
}

impl BtPeerCache for UnpairedCache {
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
        false
    }
}

struct TogglePairingPolicy {
    explicit_pairing: Arc<AtomicBool>,
}

impl BtTransportPolicy for TogglePairingPolicy {
    fn is_explicit_pairing_active(&self, _now: Instant) -> bool {
        self.explicit_pairing.load(Ordering::Acquire)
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
}

fn make_shared(
    explicit_pairing: Arc<AtomicBool>,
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
        policy: Arc::new(TogglePairingPolicy { explicit_pairing }),
        peer_cache: Arc::new(UnpairedCache {
            last_bt_mac: Mutex::new(None),
        }),
    };
    let mfi: Arc<dyn cprx_mfi::MfiProvider> = Arc::new(cprx_mfi::MockMfiProvider::new(
        vec![0x30; 128],
        vec![0xAA; 128],
    ));
    dbus_impl::BluezShared::new(cfg, mfi, Arc::new(AtomicBool::new(false)), on_status)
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

fn run_peer_handshake(mut peer_sock: UnixStream, close_early_after: Option<Duration>) {
    let mut parser = LinkStreamParser::default();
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
    let _ = peer_sock.write_all(&final_ack.encode());

    if let Some(delay) = close_early_after {
        thread::sleep(delay);
        drop(peer_sock);
        return;
    }
    let mut buf = [0u8; 256];
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    while matches!(peer_sock.read(&mut buf), Ok(n) if n > 0) {}
}

#[test]
fn unpaired_rfcomm_hold_timeout_executes_sync_acl_disconnect_and_defers_retry() {
    let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let (done_tx, done_rx) = mpsc::channel::<(bool, bool, RfcommCloseReason)>();
    let shared = make_shared(
        Arc::new(AtomicBool::new(false)),
        Arc::new(move |ev| {
            if let dbus_impl::BtStatusEvent::BtBootstrapComplete {
                wifi_creds_sent,
                disconnect,
                close_reason,
                ..
            } = ev
            {
                let _ = done_tx.send((wifi_creds_sent, disconnect.is_some(), close_reason));
            }
        }),
    );
    let peer_mac = "58:E2:8F:45:90:A9";
    let active_guard = shared.try_claim_active_rfcomm(peer_mac).expect("claim");
    dbus_impl::spawn_rfcomm_worker_with_hold(
        worker_sock.into_raw_fd(),
        peer_mac.to_string(),
        dbus_impl::RfcommConnectionSource::Client,
        false,
        &shared,
        active_guard,
        Duration::from_millis(80),
    );

    let peer_handle = thread::spawn(move || run_peer_handshake(peer_sock, None));
    let (wifi_sent, had_disconnect, close_reason) = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("expected unpaired timeout completion");
    peer_handle.join().unwrap();

    assert!(wifi_sent);
    assert_eq!(close_reason, RfcommCloseReason::Timeout);
    assert!(
        had_disconnect,
        "unpaired post-creds hold timeout must tear down stale ACL so Retry #2 avoids ECONNREFUSED"
    );
    let next_due = shared.state.lock().unwrap().pager().next_page_at();
    assert!(
        next_due > Instant::now() + Duration::from_millis(100),
        "unpaired timeout ACL teardown should briefly defer retry so bluetoothd settles"
    );
}

#[test]
fn unpaired_rfcomm_peer_eof_skips_sync_acl_disconnect() {
    let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer_sock
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let (done_tx, done_rx) = mpsc::channel::<(bool, bool, RfcommCloseReason)>();
    let shared = make_shared(
        Arc::new(AtomicBool::new(false)),
        Arc::new(move |ev| {
            if let dbus_impl::BtStatusEvent::BtBootstrapComplete {
                wifi_creds_sent,
                disconnect,
                close_reason,
                ..
            } = ev
            {
                let _ = done_tx.send((wifi_creds_sent, disconnect.is_some(), close_reason));
            }
        }),
    );
    let peer_mac = "58:E2:8F:45:90:A9";
    let active_guard = shared.try_claim_active_rfcomm(peer_mac).expect("claim");
    dbus_impl::spawn_rfcomm_worker_with_hold(
        worker_sock.into_raw_fd(),
        peer_mac.to_string(),
        dbus_impl::RfcommConnectionSource::Server,
        false,
        &shared,
        active_guard,
        Duration::from_secs(5),
    );

    let peer_handle = thread::spawn(move || {
        run_peer_handshake(peer_sock, Some(Duration::from_millis(30)));
    });
    let (wifi_sent, had_disconnect, close_reason) = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("expected PeerEof completion");
    peer_handle.join().unwrap();

    assert!(wifi_sent);
    assert_eq!(close_reason, RfcommCloseReason::PeerEof);
    assert!(
        !had_disconnect,
        "early peer EOF must not force synchronous ACL disconnect"
    );
    assert!(
        shared
            .state
            .lock()
            .unwrap()
            .peers()
            .is_creds_tainted(peer_mac),
        "early PeerEof after 0x5703 must keep creds_tainted_acl armed until ACL disconnects"
    );
}

#[test]
fn pairing_started_cancels_inflight_page_bypassing_cache_and_pairing_exit_settles_1500ms() {
    let explicit_pairing = Arc::new(AtomicBool::new(false));
    let shared = make_shared(Arc::clone(&explicit_pairing), Arc::new(|_| {}));
    shared.bluez_online.store(true, Ordering::SeqCst);
    let ctl = super::super::control::BluezControl::new(Arc::clone(&shared));
    let phone_a = "AA:BB:CC:DD:EE:01";

    // Pretend phone_a was previously confirmed disconnected in PeerLinkMap.
    shared
        .state
        .lock()
        .unwrap()
        .on_disconnect_finished(phone_a, Some(0), true, false);
    assert!(
        shared
            .state
            .lock()
            .unwrap()
            .peers()
            .is_confirmed_disconnected(phone_a)
    );

    // An outbound 5.12 s page to phone_a is actively in flight at abort epoch 0.
    let abort_epoch_before = shared.page_abort_epoch.load(Ordering::Acquire);
    let (_active_a, page_guard_a) = shared
        .try_begin_page_from_candidates(
            &[phone_a.to_string()],
            Instant::now(),
            abort_epoch_before,
            PageLaunchKind::Background,
        )
        .expect("page starts");
    assert!(!shared.is_page_worker_aborted(abort_epoch_before, PageLaunchKind::Background));

    // Explicit pairing mode opens: on_pairing_started() + request_disconnect(phone_a, false).
    explicit_pairing.store(true, Ordering::Release);
    ctl.on_pairing_started();
    ctl.request_disconnect(Some(phone_a.to_string()), false);

    // 1) In-flight direct RFCOMM / page worker aborts immediately for both launch kinds.
    assert!(shared.is_page_worker_aborted(abort_epoch_before, PageLaunchKind::Background));
    assert!(shared.is_page_worker_aborted(abort_epoch_before, PageLaunchKind::EventTriggered));

    // 2) A newly launched background page while explicit_pairing==true ALSO aborts, while an
    //    event-triggered page launched AFTER pairing started (new epoch) is allowed.
    let abort_epoch_after = shared.page_abort_epoch.load(Ordering::Acquire);
    assert_ne!(abort_epoch_after, abort_epoch_before);
    assert!(shared.is_page_worker_aborted(abort_epoch_after, PageLaunchKind::Background));
    assert!(!shared.is_page_worker_aborted(abort_epoch_after, PageLaunchKind::EventTriggered));

    // 3) Stale Disconnected latch cleared AND deduplicated into ONE CancelPendingPage.
    assert!(
        !shared
            .state
            .lock()
            .unwrap()
            .peers()
            .is_confirmed_disconnected(phone_a)
    );
    let drained = super::super::event_loop::take_pending_disconnect_requests(&shared);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].peer_mac, phone_a);
    assert_eq!(drained[0].mode, DisconnectMode::CancelPendingPage);
    assert!(!drained[0].skip_already_disconnected);
    drop(page_guard_a);

    // 4) Exiting pairing mode settles for PAIRING_EXIT_SETTLE_DELAY (1,500 ms, not 300 ms).
    explicit_pairing.store(false, Ordering::Release);
    let exit_t0 = Instant::now();
    ctl.resume_after_pairing_exit();
    {
        let st = shared.state.lock().unwrap();
        assert!(!st.pager().is_due(exit_t0 + Duration::from_millis(1_400)));
        assert!(
            st.pager()
                .is_due(exit_t0 + PAIRING_EXIT_SETTLE_DELAY + Duration::from_millis(50))
        );
    }

    // 5) Direct request_disconnect targeting an actively paged peer also upgrades to
    //    CancelPendingPage and bumps page_abort_epoch.
    let phone_b = "AA:BB:CC:DD:EE:02";
    let ep_b = shared.page_abort_epoch.load(Ordering::Acquire);
    let (_active_b, page_guard_b) = shared
        .try_begin_page_from_candidates(
            &[phone_b.to_string()],
            Instant::now(),
            ep_b,
            PageLaunchKind::Background,
        )
        .expect("page B starts");
    ctl.request_disconnect(Some(phone_b.to_string()), false);
    assert!(shared.is_page_worker_aborted(ep_b, PageLaunchKind::Background));
    let drained_b = super::super::event_loop::take_pending_disconnect_requests(&shared);
    assert_eq!(drained_b.len(), 1);
    assert_eq!(drained_b[0].peer_mac, phone_b);
    assert_eq!(drained_b[0].mode, DisconnectMode::CancelPendingPage);
    assert!(!drained_b[0].skip_already_disconnected);
    drop(page_guard_b);
}

#[test]
fn unqualified_disconnect_and_clear_pairings_abort_active_bluez_page_without_last_mac() {
    let shared = make_shared(Arc::new(AtomicBool::new(false)), Arc::new(|_| {}));
    shared.bluez_online.store(true, Ordering::SeqCst);
    let ctl = super::super::control::BluezControl::new(Arc::clone(&shared));
    let phone_b = "AA:BB:CC:DD:EE:02";

    // Neither last_connected_mac nor peer_cache holds a MAC, while phone_b is actively paged.
    assert_eq!(shared.state.lock().unwrap().last_connected_mac(), None);
    let ep1 = shared.page_abort_epoch.load(Ordering::Acquire);
    let (_active1, page_guard1) = shared
        .try_begin_page_from_candidates(
            &[phone_b.to_string()],
            Instant::now(),
            ep1,
            PageLaunchKind::Background,
        )
        .expect("page starts");

    ctl.request_disconnect(None, false);
    assert!(shared.is_page_worker_aborted(ep1, PageLaunchKind::Background));
    let drained1 = super::super::event_loop::take_pending_disconnect_requests(&shared);
    assert_eq!(drained1.len(), 1);
    assert_eq!(drained1[0].peer_mac, phone_b);
    assert_eq!(drained1[0].mode, DisconnectMode::CancelPendingPage);
    assert!(!drained1[0].skip_already_disconnected);

    let ep2 = shared.page_abort_epoch.load(Ordering::Acquire);
    ctl.reset_for_cleared_pairings(None);
    assert!(shared.is_page_worker_aborted(ep2, PageLaunchKind::Background));
    let drained2 = super::super::event_loop::take_pending_disconnect_requests(&shared);
    assert_eq!(drained2.len(), 1);
    assert_eq!(drained2[0].peer_mac, phone_b);
    assert_eq!(drained2[0].mode, DisconnectMode::CancelPendingPage);
    assert!(!drained2[0].skip_already_disconnected);
    drop(page_guard1);
}
