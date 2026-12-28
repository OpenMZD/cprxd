// SPDX-License-Identifier: GPL-3.0-or-later
//! iOS 18 / 26 wire fixture regression test (`txtAirPlay`, `duckAudio` dB steps, `PAUSE`,
//! `FLUSHBUFFERED`, `GET_PARAMETER volume`, and unauthenticated `470` gating).

use crate::harness::{
    MockCallbacks, complete_pair_verify, decode_bplist, encode_bplist, free_tcp_port,
    init_paired_store, send_rtsp_and_read,
};
use cprx_rtsp::bplist::Plist;
use cprx_rtsp::rtsp_wire::RtspConn;
use cprx_rtsp::server::{ActiveSessionControl, spawn_rtsp_server};
use std::io;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn verify_unauthenticated_ios26_gating(port: u16) -> io::Result<()> {
    let raw = TcpStream::connect(("127.0.0.1", port))?;
    raw.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut raw_conn = RtspConn::new(raw);
    let txt_req = encode_bplist(&Plist::dict(vec![(
        "qualifier",
        Plist::Array(vec![Plist::String("txtAirPlay".into())]),
    )]))?;
    assert_eq!(
        send_rtsp_and_read(
            &mut raw_conn,
            "GET",
            "/info",
            1,
            Some("application/x-apple-binary-plist"),
            &txt_req,
        )?
        .status_code,
        200
    );
    for (idx, method) in [
        "SETUP",
        "RECORD",
        "PAUSE",
        "FLUSH",
        "FLUSHBUFFERED",
        "GET_PARAMETER",
        "TEARDOWN",
    ]
    .iter()
    .enumerate()
    {
        let r = send_rtsp_and_read(
            &mut raw_conn,
            method,
            "rtsp://127.0.0.1/1",
            (idx + 2) as u32,
            None,
            &[],
        )?;
        assert_eq!(
            r.status_code, 470,
            "unauthenticated {method} MUST return 470"
        );
    }
    Ok(())
}

fn verify_authenticated_ios26_commands(conn: &mut RtspConn, cb: &MockCallbacks) -> io::Result<()> {
    // Verify all required DNS-SD TXT prefixes on POST /info qualifier=["txtAirPlay"]
    let txt_req = encode_bplist(&Plist::dict(vec![(
        "qualifier",
        Plist::Array(vec![Plist::String("txtAirPlay".into())]),
    )]))?;
    let r_txt = send_rtsp_and_read(
        conn,
        "POST",
        "/info",
        3,
        Some("application/x-apple-binary-plist"),
        &txt_req,
    )?;
    assert_eq!(r_txt.status_code, 200);
    let txt_pl = decode_bplist(&r_txt.body)?;
    let txt_bytes = txt_pl
        .get("txtAirPlay")
        .and_then(Plist::as_data)
        .ok_or_else(|| io::Error::other("missing txtAirPlay"))?;
    let txt_str = String::from_utf8_lossy(txt_bytes);
    for key in [
        "deviceid=",
        "features=0x",
        "flags=0x",
        "model=",
        "pi=",
        "pk=",
        "protovers=",
        "srcvers=",
    ] {
        assert!(txt_str.contains(key), "txtAirPlay missing {key}");
    }

    // Verify all 4 duckAudio dB levels from fixture (-14, -6, -144, 0)
    for (idx, db) in [-14.0f64, -6.0, -144.0, 0.0].iter().enumerate() {
        let duck_body = encode_bplist(&Plist::dict(vec![
            ("type", Plist::String("duckAudio".into())),
            (
                "params",
                Plist::dict(vec![
                    ("volume", Plist::Real(*db)),
                    ("durationMs", Plist::Real(200.0)),
                ]),
            ),
        ]))?;
        assert_eq!(
            send_rtsp_and_read(
                conn,
                "POST",
                "/command",
                (10 + idx) as u32,
                Some("application/x-apple-binary-plist"),
                &duck_body,
            )?
            .status_code,
            200
        );
        assert_eq!(
            *cb.last_duck_db.lock().unwrap_or_else(|p| p.into_inner()),
            Some(*db)
        );
    }

    assert_eq!(
        send_rtsp_and_read(conn, "PAUSE", "rtsp://127.0.0.1/1", 20, None, &[])?.status_code,
        200
    );
    assert_eq!(
        send_rtsp_and_read(conn, "FLUSHBUFFERED", "rtsp://127.0.0.1/1", 21, None, &[])?.status_code,
        200
    );
    assert_eq!(cb.flush_events.load(Ordering::SeqCst), 1);

    let vol_resp = send_rtsp_and_read(
        conn,
        "GET_PARAMETER",
        "rtsp://127.0.0.1/1",
        22,
        Some("text/parameters"),
        b"volume\r\n",
    )?;
    assert_eq!(vol_resp.status_code, 200);
    assert_eq!(vol_resp.body, b"volume: 0.000000\r\n");
    Ok(())
}

#[test]
fn ios_18_26_wire_fixture_txt_airplay_pause_flushbuffered_volume_and_duck_db_e2e() {
    let fixture = include_str!("../../../../fixtures/ios_wire_15_18_26.json");
    assert!(fixture.contains("\"txtAirPlay\""));
    assert!(fixture.contains("\"FLUSHBUFFERED\""));
    assert!(fixture.contains("\"PAUSE\""));
    assert!(fixture.contains("\"GET_PARAMETER\""));

    let ctrl_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let (tmp, store, ctrl_sk) = init_paired_store("ios26", ctrl_id, 0x55).unwrap();
    let cb = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb.clone(),
        ActiveSessionControl::new(),
        Arc::clone(&stop),
    )
    .unwrap();

    // Unauthenticated iOS 18/26 pre-pair GET /info qualifier=["txtAirPlay"] succeeds (200),
    // while every session-mutating / media method MUST return 470.
    verify_unauthenticated_ios26_gating(port).unwrap();

    // Complete HAP Pair-Verify M1..M4 and verify all iOS 18/26 commands succeed with exact payloads
    let (mut conn, _) = complete_pair_verify(port, ctrl_id, &ctrl_sk, 0x77).unwrap();
    verify_authenticated_ios26_commands(&mut conn, &cb).unwrap();

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}
