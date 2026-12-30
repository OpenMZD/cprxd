// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end HAP-encrypted RTSP + Reverse Event TCP test for `MainAudio` withholding
//! when `audio_output_ready == false`, proactive `RECORD` `Take(Never)`, inbound `SETUP 102`
//! preservation, reactive `modesChanged` re-take, host `ChangeModes` clamp, and mid-session
//! `Untake(Anytime)` / `Take(Never)` toggles.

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
    DisableBluetoothAction, RtspCallbacks, ScreenStreamSetup, WireModesState, spawn_rtsp_server,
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

fn read_and_ack_reverse_change_modes(ev_conn: &mut RtspConn) -> io::Result<(u64, u64, u64, u64)> {
    let req = ev_conn
        .read_request()
        .map_err(|e| io::Error::other(e.to_string()))?
        .ok_or_else(|| io::Error::other("unexpected EOF on reverse event channel"))?;
    assert_eq!(req.method, "POST");
    assert_eq!(req.uri, "/command");
    let pl = decode_bplist(&req.body)?;
    assert_eq!(pl.get("type").and_then(Plist::as_str), Some("changeModes"));
    let res = pl
        .get("params")
        .and_then(|p| p.get("resources"))
        .and_then(Plist::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        })
        .ok_or_else(|| io::Error::other("missing MainAudio resourceID=2 in reverse changeModes"))?;
    let tuple = (
        res.get("transferType").and_then(Plist::as_u64).unwrap_or(0),
        res.get("transferPriority")
            .and_then(Plist::as_u64)
            .unwrap_or(0),
        res.get("takeConstraint")
            .and_then(Plist::as_u64)
            .unwrap_or(0),
        res.get("borrowConstraint")
            .and_then(Plist::as_u64)
            .unwrap_or(0),
    );
    let ok_body = encode_bplist(&Plist::dict(vec![("status", Plist::Int(0))]))?;
    let resp = RtspResponse::ok(
        req.cseq(),
        Some("application/x-apple-binary-plist"),
        ok_body,
    );
    ev_conn
        .write_all_rtsp(&resp.encode())
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(tuple)
}

fn assert_info_main_audio_mode(
    conn: &mut RtspConn,
    cseq: u32,
    expected_prio: u64,
    expected_constraint: u64,
    expected_perm: u64,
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
    assert_eq!(audio.get("transferType").and_then(Plist::as_u64), Some(1));
    assert_eq!(
        audio.get("transferPriority").and_then(Plist::as_u64),
        Some(expected_prio)
    );
    assert_eq!(
        audio.get("takeConstraint").and_then(Plist::as_u64),
        Some(expected_constraint)
    );
    assert_eq!(
        audio.get("borrowConstraint").and_then(Plist::as_u64),
        Some(expected_constraint)
    );
    let perm = modes
        .get("initialPermanentEntity")
        .and_then(Plist::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        })
        .and_then(|r| r.get("permanentEntity"))
        .and_then(Plist::as_u64);
    assert_eq!(perm, Some(expected_perm));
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

    // 4) Inbound modesChanged asserting Controller MainAudio triggers reactive Take(Never).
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
    assert_eq!(
        read_and_ack_reverse_change_modes(ev_conn)?,
        (1, 500, 1000, 1000)
    );
    Ok(())
}

#[test]
fn audio_unready_e2e_info_record_take_setup_allowed_retake_host_clamp_and_ready_toggle() {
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
    // 1) Initial GET /info while unready advertises MainAudio Accessory Never (500/1000/1000/2).
    assert_info_main_audio_mode(&mut conn, 3, 500, 1000, 2).unwrap();

    // 2) RECORD triggers immediate proactive reverse Take(Never/Never) on Reverse Event TCP.
    let mut ev_conn = connect_reverse_events_and_record(&mut conn, &shared, &inner).unwrap();
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        (1, 500, 1000, 1000)
    );

    // 3-4) SETUP 102 allowed + inbound modesChanged reactive Take(Never).
    verify_setup_media_allowed_and_inbound_retake(&mut conn, &mut ev_conn).unwrap();

    // 5) Host ChangeModes attempting Untake(Anytime) while unready is clamped to Take(Never).
    let host_out = session_ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert!(host_out.sent && host_out.main_audio_clamped);
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        (1, 500, 1000, 1000)
    );

    // 6) Mid-session ready=true emits Untake(Anytime) and flips GET /info to Anytime/Controller.
    let to_ready = session_ctl.sync_audio_output_ready(true);
    assert_eq!(
        to_ready.wire_action,
        AudioReadyWireAction::UntakeAnytimeSent
    );
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        (2, 500, 100, 100)
    );
    assert_info_main_audio_mode(&mut conn, 8, 100, 100, 1).unwrap();

    // 7) Mid-session ready=false re-arms Take(Never) and flips GET /info back to Accessory Never.
    let to_unready = session_ctl.sync_audio_output_ready(false);
    assert_eq!(to_unready.wire_action, AudioReadyWireAction::TakeNeverSent);
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        (1, 500, 1000, 1000)
    );
    assert_info_main_audio_mode(&mut conn, 9, 500, 1000, 2).unwrap();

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
fn audio_unready_info_then_ready_before_record_emits_proactive_untake_e2e() {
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
    // 1) Peer fetches GET /info while unready -> receives AccessoryNever (500/1000/1000/2).
    assert_info_main_audio_mode(&mut conn, 3, 500, 1000, 2).unwrap();

    // 2) Host wakes audio output BEFORE RECORD while session is not yet live.
    let pre_rec = session_ctl.sync_audio_output_ready(true);
    assert_eq!(pre_rec.wire_action, AudioReadyWireAction::None);

    // 3) SETUP + RECORD MUST immediately emit reverse Untake(Anytime/Anytime) so the peer
    //    is never stranded in /info's AccessoryNever lock for the session.
    let mut ev_conn = connect_reverse_events_and_record(&mut conn, &shared, &inner).unwrap();
    assert_eq!(
        read_and_ack_reverse_change_modes(&mut ev_conn).unwrap(),
        (2, 500, 100, 100)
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
