// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end HAP-encrypted RTSP + Reverse Event TCP test for `MainAudio` withholding
//! when `audio_output_ready == false`: `/info` `Borrow(Never, perm=1)` without double-borrowing
//! at `RECORD`, host `ChangeModes` borrow suppression, inbound `SETUP 102` preservation, reactive
//! `modesChanged` re-borrow depth draining, and mid-session bare `Unborrow` / `Borrow(Never)` toggles.

use crate::harness::{
    MockCallbacks, complete_pair_verify, decode_bplist, encode_bplist, free_tcp_port,
    init_paired_store, invert_keys, send_rtsp_and_read, wait_for_flag,
};
use cprx_hap::hkdf::derive_event_keys;
use cprx_hap::stream::HapStreamCipher;
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use cprx_rtsp::bplist::Plist;
use cprx_rtsp::info::{AccessoryInfoConfig, InitialMainAudioPolicy};
use cprx_rtsp::rtsp_wire::{RtspConn, RtspResponse};
use cprx_rtsp::server::{
    ActiveSessionControl, AudioReadyWireAction, AudioStreamPorts, AudioStreamSetup,
    DisableBluetoothAction, HostChangeModesStatus, RtspCallbacks, ScreenStreamSetup,
    WireModesState, spawn_rtsp_server,
};
use std::io;
use std::net::{IpAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct AudioReadyAwareCallbacks {
    inner: Arc<MockCallbacks>,
    session_ctl: ActiveSessionControl,
}

impl RtspCallbacks for AudioReadyAwareCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        let mut cfg = self.inner.info_config();
        cfg.initial_main_audio = InitialMainAudioPolicy::from_audio_output_ready(
            self.session_ctl.is_audio_output_ready(),
        );
        cfg
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        self.inner.wifi_iap2_config()
    }
    fn ev_ac_vo(&self) -> bool {
        self.inner.ev_ac_vo()
    }
    fn oem_return_take_screen(&self) -> bool {
        self.inner.oem_return_take_screen()
    }
    fn on_pair_verify_failed(&self, reason: &str) {
        self.inner.on_pair_verify_failed(reason);
    }
    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        self.inner.on_rtsp_setup_start(device_name);
    }
    fn on_session_live(
        &self,
        session_id: u64,
        device_name: Option<String>,
        tx: cprx_rtsp::events::ReverseEventSender,
    ) {
        self.inner.on_session_live(session_id, device_name, tx);
    }
    fn on_session_ended(&self, session_id: u64, reason: &str) {
        self.inner.on_session_ended(session_id, reason);
    }
    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        self.inner.on_setup_screen(setup)
    }
    fn on_teardown_screen(&self) {
        self.inner.on_teardown_screen();
    }
    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        self.inner.on_setup_audio(setup)
    }
    fn on_teardown_audio(&self, stream_type: u8) {
        self.inner.on_teardown_audio(stream_type);
    }
    fn on_flush_audio(&self) {
        self.inner.on_flush_audio();
    }
    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_duck_audio(volume_db, duration_ms);
    }
    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_unduck_audio(volume_db, duration_ms);
    }
    fn on_modes_changed(&self, modes: &WireModesState) {
        self.inner.on_modes_changed(modes);
    }
    fn on_oem_return_icon(&self, modes: &WireModesState) {
        self.inner.on_oem_return_icon(modes);
    }
    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        self.inner.on_hid_set_input_mode(uuid, mode);
    }
    fn on_disable_bluetooth(
        &self,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        device_id: &str,
    ) -> DisableBluetoothAction {
        self.inner
            .on_disable_bluetooth(session_id, controller_id, peer_ip, device_id)
    }
    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        self.inner.on_wifi_iap2_event(event);
    }
    fn on_log_info(&self, msg: &str) {
        self.inner.on_log_info(msg);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ObservedMainAudioTransfer {
    transfer_type: u64,
    priority: Option<u64>,
    take_c: Option<u64>,
    borrow_c: Option<u64>,
    unborrow_c: Option<u64>,
}

const BORROW_NEVER: ObservedMainAudioTransfer = ObservedMainAudioTransfer {
    transfer_type: 3,
    priority: Some(500),
    take_c: None,
    borrow_c: None,
    unborrow_c: Some(1000),
};

const BARE_UNBORROW: ObservedMainAudioTransfer = ObservedMainAudioTransfer {
    transfer_type: 4,
    priority: None,
    take_c: None,
    borrow_c: None,
    unborrow_c: None,
};

const BARE_UNTAKE: ObservedMainAudioTransfer = ObservedMainAudioTransfer {
    transfer_type: 2,
    priority: None,
    take_c: None,
    borrow_c: None,
    unborrow_c: None,
};

const TAKE_NEVER: ObservedMainAudioTransfer = ObservedMainAudioTransfer {
    transfer_type: 1,
    priority: Some(500),
    take_c: Some(1000),
    borrow_c: Some(1000),
    unborrow_c: None,
};

const TAKE_USER_INITIATED_ANYTIME: ObservedMainAudioTransfer = ObservedMainAudioTransfer {
    transfer_type: 1,
    priority: Some(500),
    take_c: Some(500),
    borrow_c: Some(100),
    unborrow_c: None,
};

fn read_and_ack_reverse_change_modes_raw(ev_conn: &mut RtspConn) -> io::Result<Plist> {
    let req = ev_conn
        .read_request()
        .map_err(|e| io::Error::other(e.to_string()))?
        .ok_or_else(|| io::Error::other("unexpected EOF on reverse event channel"))?;
    assert_eq!(req.method, "POST");
    assert_eq!(req.uri, "/command");
    let pl = decode_bplist(&req.body)?;
    assert_eq!(pl.get("type").and_then(Plist::as_str), Some("changeModes"));
    let ok_body = encode_bplist(&Plist::dict(vec![("status", Plist::Int(0))]))?;
    let resp = RtspResponse::ok(
        req.cseq(),
        Some("application/x-apple-binary-plist"),
        ok_body,
    );
    ev_conn
        .write_all_rtsp(&resp.encode())
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(pl)
}

fn read_and_ack_reverse_change_modes(
    ev_conn: &mut RtspConn,
) -> io::Result<ObservedMainAudioTransfer> {
    let pl = read_and_ack_reverse_change_modes_raw(ev_conn)?;
    let res = pl
        .get("params")
        .and_then(|p| p.get("resources"))
        .and_then(Plist::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        })
        .ok_or_else(|| io::Error::other("missing MainAudio resourceID=2 in reverse changeModes"))?;
    Ok(ObservedMainAudioTransfer {
        transfer_type: res.get("transferType").and_then(Plist::as_u64).unwrap_or(0),
        priority: res.get("transferPriority").and_then(Plist::as_u64),
        take_c: res.get("takeConstraint").and_then(Plist::as_u64),
        borrow_c: res.get("borrowConstraint").and_then(Plist::as_u64),
        unborrow_c: res.get("unborrowConstraint").and_then(Plist::as_u64),
    })
}

fn assert_info_main_audio_mode(
    conn: &mut RtspConn,
    cseq: u32,
    audio_ready: bool,
) -> io::Result<()> {
    let r = send_rtsp_and_read(conn, "GET", "/info", cseq, None, &[])?;
    assert_eq!(r.status_code, 200);
    let info = decode_bplist(&r.body)?;
    let modes = info
        .get("modes")
        .ok_or_else(|| io::Error::other("missing modes"))?;
    let audio = modes
        .get("resources")
        .and_then(Plist::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        })
        .ok_or_else(|| io::Error::other("missing MainAudio resource"))?;
    if audio_ready {
        assert_eq!(audio.get("transferType").and_then(Plist::as_u64), Some(1));
        assert_eq!(
            audio.get("transferPriority").and_then(Plist::as_u64),
            Some(100)
        );
        assert_eq!(
            audio.get("takeConstraint").and_then(Plist::as_u64),
            Some(100)
        );
        assert_eq!(
            audio.get("borrowConstraint").and_then(Plist::as_u64),
            Some(100)
        );
        assert_eq!(audio.get("unborrowConstraint"), None);
    } else {
        assert_eq!(audio.get("transferType").and_then(Plist::as_u64), Some(3));
        assert_eq!(
            audio.get("transferPriority").and_then(Plist::as_u64),
            Some(500)
        );
        assert_eq!(
            audio.get("unborrowConstraint").and_then(Plist::as_u64),
            Some(1000)
        );
        assert_eq!(audio.get("takeConstraint"), None);
        assert_eq!(audio.get("borrowConstraint"), None);
    }
    let perm = modes
        .get("initialPermanentEntity")
        .and_then(Plist::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        })
        .and_then(|r| r.get("permanentEntity"))
        .and_then(Plist::as_u64);
    assert_eq!(perm, Some(1));
    Ok(())
}

fn connect_reverse_events_and_record(
    conn: &mut RtspConn,
    shared: &[u8; 32],
    cb: &MockCallbacks,
) -> io::Result<RtspConn> {
    let ts_sock = UdpSocket::bind("127.0.0.1:0")?;
    let setup_body = encode_bplist(&Plist::dict(vec![
        ("name", Plist::String("Test Phone".into())),
        (
            "timingPort",
            Plist::UInt(u64::from(ts_sock.local_addr()?.port())),
        ),
    ]))?;
    let r_setup = send_rtsp_and_read(
        conn,
        "SETUP",
        "rtsp://127.0.0.1/1",
        4,
        Some("application/x-apple-binary-plist"),
        &setup_body,
    )?;
    assert_eq!(r_setup.status_code, 200);
    let event_port = decode_bplist(&r_setup.body)?
        .get("eventPort")
        .and_then(Plist::as_u64)
        .ok_or_else(|| io::Error::other("missing eventPort"))? as u16;

    let ev_stream = TcpStream::connect(("127.0.0.1", event_port))?;
    ev_stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut ev_conn = RtspConn::new(ev_stream);
    ev_conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_event_keys(shared))));

    let r_rec = send_rtsp_and_read(conn, "RECORD", "rtsp://127.0.0.1/1", 5, None, &[])?;
    assert_eq!(r_rec.status_code, 200);
    assert!(wait_for_flag(
        &cb.session_live,
        200,
        Duration::from_millis(10),
    ));
    Ok(ev_conn)
}

fn verify_setup_media_allowed_and_inbound_retake(
    conn: &mut RtspConn,
    ev_conn: &mut RtspConn,
) -> io::Result<()> {
    // 3) SETUP stream_type=102 media MUST still be accepted (never wedged by rejecting SETUP).
    let setup_media = encode_bplist(&Plist::dict(vec![(
        "streams",
        Plist::Array(vec![Plist::dict(vec![
            ("type", Plist::UInt(102)),
            ("streamConnectionID", Plist::UInt(1020)),
            ("audioType", Plist::String("media".into())),
            ("audioFormat", Plist::UInt(0x0040_0000)),
        ])]),
    )]))?;
    let r_media = send_rtsp_and_read(
        conn,
        "SETUP",
        "rtsp://127.0.0.1/1",
        6,
        Some("application/x-apple-binary-plist"),
        &setup_media,
    )?;
    assert_eq!(r_media.status_code, 200);
    let media_pl = decode_bplist(&r_media.body)?;
    let media_streams = media_pl
        .get("streams")
        .and_then(Plist::as_array)
        .ok_or_else(|| io::Error::other("missing streams array"))?;
    assert_eq!(media_streams.len(), 1);
    assert_eq!(
        media_streams[0].get("dataPort").and_then(Plist::as_u64),
        Some(51002)
    );

    // 4) Inbound modesChanged asserting Controller MainAudio triggers reactive Borrow(Never).
    let mc_body = encode_bplist(&Plist::dict(vec![
        ("type", Plist::String("modesChanged".into())),
        (
            "params",
            Plist::dict(vec![(
                "resources",
                Plist::Array(vec![Plist::dict(vec![
                    ("resourceID", Plist::UInt(2)),
                    ("entity", Plist::UInt(1)),
                    ("permanentEntity", Plist::UInt(1)),
                ])]),
            )]),
        ),
    ]))?;
    assert_eq!(
        send_rtsp_and_read(
            conn,
            "POST",
            "/command",
            7,
            Some("application/x-apple-binary-plist"),
            &mc_body,
        )?
        .status_code,
        200
    );
    assert_eq!(read_and_ack_reverse_change_modes(ev_conn)?, BORROW_NEVER);
    Ok(())
}

#[test]
fn audio_unready_e2e_info_record_borrow_setup_allowed_reborrow_host_clamp_and_ready_toggle() {
    let ctrl_id = "aaaaaaaa-bbbb-4ccc-8ddd-111111111111";
    let (tmp, store, ctrl_sk) = init_paired_store("audio-hold", ctrl_id, 0x44).unwrap();
    let inner = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let session_ctl = ActiveSessionControl::new();
    let _ = session_ctl.sync_audio_output_ready(false);
    let cb = Arc::new(AudioReadyAwareCallbacks {
        inner: Arc::clone(&inner),
        session_ctl: session_ctl.clone(),
    });

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb,
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    let (mut conn, shared) = complete_pair_verify(port, ctrl_id, &ctrl_sk, 0x88).unwrap();
    // 1) Initial GET /info while unready advertises MainAudio Borrow(unborrowConstraint=Never, perm=1).
    assert_info_main_audio_mode(&mut conn, 3, false).unwrap();

    // 2) RECORD MUST NOT emit a duplicate Borrow(Never) because GET /info already armed depth=1.
    let mut ev_conn = connect_reverse_events_and_record(&mut conn, &shared, &inner).unwrap();

    // 3) Host ChangeModes with Screen + MainAudio Untake while already borrowed MUST forward ONLY
    //    Screen on the wire (proving both RECORD and clamped host ChangeModes emitted zero extra
    //    MainAudio Borrow frames that would bump iOS's borrow refcount past 1).
    let paired_host = session_ctl.send_host_change_modes(
        Some((1, 500, 100)),
        Some((2, 100, 100)),
        None,
        None,
        None,
    );
    assert_eq!(paired_host.status, HostChangeModesStatus::WireSent);
    assert!(paired_host.main_audio_clamped);
    let first_wire = read_and_ack_reverse_change_modes_raw(&mut ev_conn).unwrap();
    let first_res = first_wire
        .get("params")
        .and_then(|p| p.get("resources"))
        .and_then(Plist::as_array)
        .unwrap();
    assert_eq!(first_res.len(), 1);
    assert_eq!(
        first_res[0].get("resourceID").and_then(Plist::as_u64),
        Some(1)
    );

    // 4) Audio-only clamped host Untake while already borrowed emits zero wire frames.
    let audio_only =
        session_ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(audio_only.status, HostChangeModesStatus::SuppressedLocal);
    assert!(audio_only.main_audio_clamped);

    // 5) Mid-session ready=true emits EXACTLY ONE bare Unborrow (transferType=4) and flips GET /info
    //    to Anytime/Controller (confirming zero queued duplicate Borrows preceded it).
    let to_ready = session_ctl.sync_audio_output_ready(true);
    assert_eq!(to_ready.wire_action, AudioReadyWireAction::UnborrowSent);
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );
    assert_info_main_audio_mode(&mut conn, 8, true).unwrap();

    // 6) Mid-session ready=false arms Borrow(Never) (depth=1) and flips GET /info back to Borrow(Never).
    let to_unready = session_ctl.sync_audio_output_ready(false);
    assert_eq!(
        to_unready.wire_action,
        AudioReadyWireAction::BorrowNeverSent
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BORROW_NEVER
    );
    assert_info_main_audio_mode(&mut conn, 9, false).unwrap();

    // 7) SETUP 102 allowed + inbound modesChanged reactive Borrow(Never) (depth=2).
    verify_setup_media_allowed_and_inbound_retake(&mut conn, &mut ev_conn).unwrap();

    // 8) Flipping ready=true drains ALL active borrows (depth=2 -> two bare Unborrows).
    let to_ready_drain = session_ctl.sync_audio_output_ready(true);
    assert_eq!(
        to_ready_drain.wire_action,
        AudioReadyWireAction::UnborrowSent
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );

    let _ = send_rtsp_and_read(&mut conn, "TEARDOWN", "rtsp://127.0.0.1/1", 10, None, &[]);
    assert!(wait_for_flag(
        &inner.session_ended,
        200,
        Duration::from_millis(10),
    ));
    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn audio_ready_info_then_unready_before_record_emits_single_borrow_and_single_unborrow_e2e() {
    let ctrl_id = "aaaaaaaa-bbbb-4ccc-8ddd-333333333333";
    let (tmp, store, ctrl_sk) =
        init_paired_store("audio-hold-pre-rec-false", ctrl_id, 0x66).unwrap();
    let inner = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let session_ctl = ActiveSessionControl::new();
    assert!(session_ctl.is_audio_output_ready());
    let cb = Arc::new(AudioReadyAwareCallbacks {
        inner: Arc::clone(&inner),
        session_ctl: session_ctl.clone(),
    });

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb,
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    let (mut conn, shared) = complete_pair_verify(port, ctrl_id, &ctrl_sk, 0xAA).unwrap();
    // 1) Peer fetches GET /info while ready -> ControllerAnytime (refcount = 0).
    assert_info_main_audio_mode(&mut conn, 3, true).unwrap();

    // 2) Host flips audio_output_ready=false BEFORE RECORD.
    let pre_rec = session_ctl.sync_audio_output_ready(false);
    assert_eq!(pre_rec.wire_action, AudioReadyWireAction::None);

    // 3) RECORD MUST emit exactly ONE Borrow(Never) because /info did not hold MainAudio.
    let mut ev_conn = connect_reverse_events_and_record(&mut conn, &shared, &inner).unwrap();
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BORROW_NEVER
    );

    // 4) Flipping ready=true emits exactly ONE bare Unborrow.
    let to_ready = session_ctl.sync_audio_output_ready(true);
    assert_eq!(to_ready.wire_action, AudioReadyWireAction::UnborrowSent);
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );

    let _ = send_rtsp_and_read(&mut conn, "TEARDOWN", "rtsp://127.0.0.1/1", 6, None, &[]);
    assert!(wait_for_flag(
        &inner.session_ended,
        200,
        Duration::from_millis(10),
    ));
    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn audio_unready_info_then_ready_before_record_emits_proactive_unborrow_e2e() {
    let ctrl_id = "aaaaaaaa-bbbb-4ccc-8ddd-222222222222";
    let (tmp, store, ctrl_sk) = init_paired_store("audio-hold-pre-rec", ctrl_id, 0x55).unwrap();
    let inner = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let session_ctl = ActiveSessionControl::new();
    let _ = session_ctl.sync_audio_output_ready(false);
    let cb = Arc::new(AudioReadyAwareCallbacks {
        inner: Arc::clone(&inner),
        session_ctl: session_ctl.clone(),
    });

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb,
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    let (mut conn, shared) = complete_pair_verify(port, ctrl_id, &ctrl_sk, 0x99).unwrap();
    // 1) Peer fetches GET /info while unready -> receives AccessoryBorrowNever (3/500/unborrow=1000/perm=1).
    assert_info_main_audio_mode(&mut conn, 3, false).unwrap();

    // 2) Host wakes audio output BEFORE RECORD while session is not yet live.
    let pre_rec = session_ctl.sync_audio_output_ready(true);
    assert_eq!(pre_rec.wire_action, AudioReadyWireAction::None);

    // 3) SETUP + RECORD MUST immediately emit reverse bare Unborrow so the peer
    //    is never stranded in /info's Borrow(Never) hold for the session.
    let mut ev_conn = connect_reverse_events_and_record(&mut conn, &shared, &inner).unwrap();
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );

    let _ = send_rtsp_and_read(&mut conn, "TEARDOWN", "rtsp://127.0.0.1/1", 6, None, &[]);
    assert!(wait_for_flag(
        &inner.session_ended,
        200,
        Duration::from_millis(10),
    ));
    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn clamped_host_take_accessory_restores_wire_constraints_after_unborrow_on_ready_e2e() {
    let ctrl_id = "aaaaaaaa-bbbb-4ccc-8ddd-444444444444";
    let (tmp, store, ctrl_sk) =
        init_paired_store("audio-hold-take-restore", ctrl_id, 0x77).unwrap();
    let inner = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));
    let session_ctl = ActiveSessionControl::new();
    let _ = session_ctl.sync_audio_output_ready(false);
    let cb = Arc::new(AudioReadyAwareCallbacks {
        inner: Arc::clone(&inner),
        session_ctl: session_ctl.clone(),
    });

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb,
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    let (mut conn, shared) = complete_pair_verify(port, ctrl_id, &ctrl_sk, 0xBB).unwrap();
    assert_info_main_audio_mode(&mut conn, 3, false).unwrap();
    let mut ev_conn = connect_reverse_events_and_record(&mut conn, &shared, &inner).unwrap();

    // 1) Host selects native FM Radio while unready via Take(Accessory, UserInitiated, Anytime)
    //    -> wire clamps to Take(Never, Never) while recording (500, 100) for restore.
    let fm_take = session_ctl.send_host_change_modes(None, Some((1, 500, 100)), None, None, None);
    assert_eq!(fm_take.status, HostChangeModesStatus::WireSent);
    assert!(fm_take.main_audio_clamped);
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        TAKE_NEVER
    );

    // 2) audio_output_ready: false -> true MUST drain /info's Borrow via bare Unborrow AND then
    //    restore Take(Accessory, UserInitiated=500, Anytime=100) so Never/Never is not stranded.
    let to_ready = session_ctl.sync_audio_output_ready(true);
    assert_eq!(
        to_ready.wire_action,
        AudioReadyWireAction::UnborrowAndRestoreTakeSent
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        TAKE_USER_INITIATED_ANYTIME
    );

    // 3) Next unready episode: host sends Take(500, 100) then Untake while still unready ->
    //    ready=true MUST emit bare Unborrow followed by bare Untake.
    assert_eq!(
        session_ctl.sync_audio_output_ready(false).wire_action,
        AudioReadyWireAction::BorrowNeverSent
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BORROW_NEVER
    );
    let _ = session_ctl.send_host_change_modes(None, Some((1, 500, 100)), None, None, None);
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        TAKE_NEVER
    );
    let untake_suppressed =
        session_ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(
        untake_suppressed.status,
        HostChangeModesStatus::SuppressedLocal
    );
    assert!(untake_suppressed.main_audio_clamped);
    assert_eq!(
        session_ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::UnborrowAndRestoreTakeSent
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNBORROW
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        BARE_UNTAKE
    );

    let _ = send_rtsp_and_read(&mut conn, "TEARDOWN", "rtsp://127.0.0.1/1", 6, None, &[]);
    assert!(wait_for_flag(
        &inner.session_ended,
        200,
        Duration::from_millis(10),
    ));
    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}
