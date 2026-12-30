// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator regression tests and real-socket IPC + `gps.sock` location parity tests.

use super::{
    connect_control_with_retry, make_pipe, mk_nmea, read_event, send_cmd, sim_cfg, temp_sim_dir,
    wait_for_path,
};
use crate::sim::driver::{MAX_STDIN_LINE_BYTES, SimDriver};
use crate::sim::run_sim_loop;
use cprx_iap2::control::LocationMask;
use std::fs;
use std::io::BufReader;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;

fn sync_night_mode_barrier(
    writer: &mut UnixStream,
    reader: &mut BufReader<UnixStream>,
    enabled: bool,
) {
    send_cmd(
        writer,
        &format!(r#"{{"type":"set_night_mode","enabled":{enabled}}}"#),
    );
    loop {
        let ev = read_event(reader);
        if ev["event"]["type"] == "night_mode_ack" && ev["event"]["enabled"] == enabled {
            break;
        }
    }
}

fn assert_reattach_clears_phone_a_substates(reader: &mut BufReader<UnixStream>) {
    let mut saw_outgoing_active = false;
    let mut saw_phone_b_modes = false;
    let mut saw_reattach_clears = (false, false, false);
    for _ in 0..32 {
        let ev = read_event(reader);
        let et = ev["event"]["type"].as_str().unwrap_or("");
        if et == "call_state" && ev["event"]["call"]["status"] == "active" {
            assert_eq!(
                ev["event"]["call"]["direction"], "outgoing",
                "outgoing call must preserve direction=outgoing across dialing -> active"
            );
            saw_outgoing_active = true;
        }
        if !saw_outgoing_active {
            continue;
        }
        if et == "alt_audio_state" && ev["event"]["active"] == false {
            saw_reattach_clears.0 = true;
        }
        if et == "call_state" && ev["event"]["call"]["status"] == "idle" {
            saw_reattach_clears.1 = true;
        }
        if et == "route_guidance" && ev["event"]["guidance"]["route_state"] == "not_set" {
            saw_reattach_clears.2 = true;
        }
        if et == "session_state"
            && ev["event"]["connected"] == true
            && ev["event"]["device_name"] == "Phone B"
        {
            assert_eq!(ev["event"]["session_id"], 2);
            let modes_ev = read_event(reader);
            assert_eq!(modes_ev["event"]["type"], "modes_changed");
            assert_eq!(modes_ev["event"]["snapshot"]["carplay_connected"], true);
            assert!(modes_ev["event"]["snapshot"]["phone_call"].is_null());
            assert!(modes_ev["event"]["snapshot"]["turn_by_turn"].is_null());
            saw_phone_b_modes = true;
            break;
        }
    }
    assert!(saw_outgoing_active);
    assert_eq!(saw_reattach_clears, (true, true, true));
    assert!(saw_phone_b_modes);
}

fn assert_second_client_clean_phone_b_snapshot(control_sock: &Path) {
    let client2 = UnixStream::connect(control_sock).unwrap();
    client2
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer2 = client2.try_clone().unwrap();
    let mut reader2 = BufReader::new(client2);
    assert_eq!(read_event(&mut reader2)["event"]["type"], "hello");
    assert_eq!(read_event(&mut reader2)["event"]["type"], "radio_priority");
    let c2_sess = read_event(&mut reader2);
    assert_eq!(c2_sess["event"]["type"], "session_state");
    assert_eq!(c2_sess["event"]["device_name"], "Phone B");
    assert_eq!(c2_sess["event"]["session_id"], 2);
    assert_eq!(read_event(&mut reader2)["event"]["type"], "modes_changed");
    send_cmd(&mut writer2, r#"{"type":"set_night_mode","enabled":false}"#);
    assert_eq!(
        read_event(&mut reader2)["event"]["type"],
        "night_mode_ack",
        "newly connected client must not receive stale Phone A substates"
    );
}

#[test]
fn sim_audit_regressions_disconnected_change_modes_reattach_outgoing_call_and_oversized_line() {
    let dir = temp_sim_dir("regressions");
    let cfg = sim_cfg(&dir);
    let (read_end, write_end) = make_pipe();

    let stop = Arc::new(AtomicBool::new(false));
    let dump = Arc::new(AtomicBool::new(false));
    let cfg_bg = cfg.clone();
    let stop_bg = Arc::clone(&stop);
    let dump_bg = Arc::clone(&dump);

    let sim_handle = thread::spawn(move || {
        let _keep = &read_end;
        run_sim_loop(
            &cfg_bg,
            SimDriver::interactive_fd(read_end.raw_fd()),
            &stop_bg,
            &dump_bg,
        )
        .unwrap()
    });

    let client = connect_control_with_retry(&cfg.control_sock);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let mut reader = BufReader::new(client);
    for _ in 0..4 {
        let _ = read_event(&mut reader);
    }

    // Disconnected ChangeModes MUST be a silent no-op.
    send_cmd(
        &mut writer,
        r#"{"type":"change_modes","request":{"screen":{"transfer":"take","entity":"controller"}}}"#,
    );
    send_cmd(&mut writer, r#"{"type":"set_night_mode","enabled":true}"#);
    let ev_after_disc_cm = read_event(&mut reader);
    assert_eq!(
        ev_after_disc_cm["event"]["type"], "night_mode_ack",
        "disconnected change_modes must not emit modes_changed"
    );

    // Oversized interactive line (> 4096 B) must be rejected fail-closed.
    let mut huge_line = String::from("attach ");
    huge_line.push_str(&"A".repeat(MAX_STDIN_LINE_BYTES + 64));
    huge_line.push('\n');
    write_end.write_all(huge_line.as_bytes());
    write_end.write_all(b"radio-priority wifi\n");
    let ev_after_huge = read_event(&mut reader);
    assert_eq!(
        ev_after_huge["event"]["type"], "radio_priority",
        "oversized attach line must be dropped fail-closed without attaching"
    );

    // Outgoing call direction preservation + Phone A -> Phone B reattach substate clear.
    write_end.write_all(
        b"attach \"Phone A\" 02:00:00:00:00:0A\n\
          call dialing \"Mom\"\n\
          call active\n\
          alt-audio on\n\
          route-guidance active left 100 \"Main St\"\n\
          attach \"Phone B\" 02:00:00:00:00:0B\n",
    );
    assert_reattach_clears_phone_a_substates(&mut reader);
    assert_second_client_clean_phone_b_snapshot(&cfg.control_sock);

    write_end.write_all(b"quit\n");
    drop(write_end);
    let _ = sim_handle.join().unwrap();
    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    assert!(!dir.join("carplay-incoming").exists());
    let _ = fs::remove_dir_all(&dir);
}

fn assert_location_control_event(ev: &serde_json::Value, active: bool, mask: LocationMask) {
    assert_eq!(ev["event"]["type"], "location_control");
    assert_eq!(ev["event"]["active"], active);
    assert_eq!(ev["event"]["mask"]["gpgga"], mask.gpgga);
    assert_eq!(ev["event"]["mask"]["gprmc"], mask.gprmc);
    assert_eq!(ev["event"]["mask"]["gpvtg"], false);
    assert_eq!(ev["event"]["mask"]["gphdt"], mask.gphdt);
}

fn assert_reconnecting_client_replays_location_mask(control_sock: &Path) {
    let client2 = UnixStream::connect(control_sock).unwrap();
    client2
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader2 = BufReader::new(client2);
    let mut replayed_loc = None;
    for _ in 0..5 {
        let ev = read_event(&mut reader2);
        if ev["event"]["type"] == "location_control" {
            replayed_loc = Some(ev);
        }
    }
    let replayed = replayed_loc.expect("reconnecting client must receive active location_control");
    assert_location_control_event(
        &replayed,
        true,
        LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: false,
        },
    );
}

fn assert_location_diag_lines(writer: &mut UnixStream, reader: &mut BufReader<UnixStream>) {
    send_cmd(writer, r#"{"type":"dump_diag"}"#);
    let diag_ev = loop {
        let ev = read_event(reader);
        if ev["event"]["type"] == "diag_dump" {
            break ev;
        }
    };
    let diag_lines: Vec<&str> = diag_ev["event"]["lines"]
        .as_array()
        .expect("diag lines array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for expected in [
        "LOCATION_TX_ACTIVE: sim=true source=ipc sentences=2 kinds=GPGGA,GPRMC",
        "SIM_LOCATION_TX: source=ipc sentences=2 kinds=GPGGA,GPRMC total_batches=1 total_sentences=2",
        "LOCATION_TX_ERR: sim=true source=ipc reason=invalid_nmea rejected=1 suppressed=0",
        "LOCATION_TX_ACTIVE: sim=true source=gps_sock sentences=2 kinds=GPGGA,GPHDT",
        "SIM_LOCATION_TX: source=gps_sock sentences=2 kinds=GPGGA,GPHDT total_batches=2 total_sentences=4",
        "LOCATION_TX_ERR: sim=true source=gps_sock reason=invalid_nmea rejected=1 suppressed=0",
    ] {
        assert!(
            diag_lines.iter().any(|l| l.contains(expected)),
            "expected `{expected}` in diag lines: {diag_lines:?}"
        );
    }
}

fn assert_disconnect_emits_location_and_session_reset(reader: &mut BufReader<UnixStream>) {
    let mut saw_loc_disc = false;
    let mut saw_sess_disc = false;
    for _ in 0..4 {
        let ev = read_event(reader);
        if ev["event"]["type"] == "location_control" && ev["event"]["active"] == false {
            assert_location_control_event(&ev, false, LocationMask::default());
            saw_loc_disc = true;
        }
        if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == false {
            saw_sess_disc = true;
        }
    }
    assert!(saw_loc_disc, "disconnect must emit location_control(false)");
    assert!(saw_sess_disc, "disconnect must emit session_state(false)");
}

#[test]
fn sim_location_real_sockets_ipc_gps_sock_replay_and_disconnect_reset() {
    let dir = temp_sim_dir("loc-sockets");
    let cfg = sim_cfg(&dir);
    let (read_end, write_end) = make_pipe();

    let stop = Arc::new(AtomicBool::new(false));
    let dump = Arc::new(AtomicBool::new(false));
    let cfg_bg = cfg.clone();
    let stop_bg = Arc::clone(&stop);
    let dump_bg = Arc::clone(&dump);

    let sim_handle = thread::spawn(move || {
        let _keep = &read_end;
        run_sim_loop(
            &cfg_bg,
            SimDriver::interactive_fd(read_end.raw_fd()),
            &stop_bg,
            &dump_bg,
        )
        .unwrap()
    });

    wait_for_path(&cfg.gps_sock);
    let client = connect_control_with_retry(&cfg.control_sock);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let mut reader = BufReader::new(client);
    for _ in 0..4 {
        let _ = read_event(&mut reader);
    }

    let gngga = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
    let gnrmc = mk_nmea("GNRMC,083527.00,A,3723.2475,N,12158.3416,W,0.0,0.0,161226,,,A");
    let gphdt = mk_nmea("GPHDT,180.5,T");
    let gps_tx = UnixDatagram::unbound().unwrap();

    // 1. Inactive session drops SendLocation & gps.sock silently.
    write_end.write_all(b"attach \"Nav Phone\" 02:AA:BB:CC:DD:22\n");
    for _ in 0..3 {
        let _ = read_event(&mut reader);
    }
    gps_tx
        .send_to(format!("{gngga}\r\nBAD_LINE\r\n").as_bytes(), &cfg.gps_sock)
        .unwrap();
    send_cmd(
        &mut writer,
        &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}","$GPGGA,BAD*00"]}}"#),
    );
    sync_night_mode_barrier(&mut writer, &mut reader, true);

    // 2. Selective `location on gga rmc`: mask emit, client #2 replay, IPC forward + rate limit.
    write_end.write_all(b"location on gga rmc\n");
    let loc_ev = read_event(&mut reader);
    assert_location_control_event(
        &loc_ev,
        true,
        LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: false,
        },
    );
    assert_reconnecting_client_replays_location_mask(&cfg.control_sock);

    send_cmd(
        &mut writer,
        &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}","{gnrmc}","{gphdt}"]}}"#),
    );
    send_cmd(
        &mut writer,
        &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}"]}}"#),
    );
    send_cmd(
        &mut writer,
        r#"{"type":"send_location","nmea_sentences":["$GPGGA,BAD*00"]}"#,
    );
    sync_night_mode_barrier(&mut writer, &mut reader, false);

    // 3. `location off` resets forwarder and drops NMEA silently.
    write_end.write_all(b"location off\n");
    let loc_off = read_event(&mut reader);
    assert_location_control_event(&loc_off, false, LocationMask::default());
    gps_tx
        .send_to(format!("{gphdt}\r\n").as_bytes(), &cfg.gps_sock)
        .unwrap();
    sync_night_mode_barrier(&mut writer, &mut reader, true);

    // 4. Re-arm `location on` -> real gps.sock forwards immediately + rejects bad checksum.
    write_end.write_all(b"location on\n");
    let loc_on = read_event(&mut reader);
    assert_location_control_event(
        &loc_on,
        true,
        LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: true,
        },
    );
    gps_tx
        .send_to(
            format!("{gngga}\r\n{gphdt}\r\n$GPRMC,CORRUPT*FF\r\n").as_bytes(),
            &cfg.gps_sock,
        )
        .unwrap();
    sync_night_mode_barrier(&mut writer, &mut reader, false);

    // 5. Inspect flight recorder observability lines.
    assert_location_diag_lines(&mut writer, &mut reader);

    // 6. Disconnect resets location_active + mask + forwarder.
    write_end.write_all(b"disconnect\n");
    assert_disconnect_emits_location_and_session_reset(&mut reader);
    gps_tx
        .send_to(format!("{gngga}\r\n$BAD*00\r\n").as_bytes(), &cfg.gps_sock)
        .unwrap();
    send_cmd(
        &mut writer,
        &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}","$BAD*00"]}}"#),
    );
    sync_night_mode_barrier(&mut writer, &mut reader, true);

    write_end.write_all(b"quit\n");
    drop(write_end);
    let stats = sim_handle.join().unwrap();
    assert_eq!(stats.location_tx_batches, 2);
    assert_eq!(stats.location_tx_sentences, 4);
    assert_eq!(stats.location_rejected, 2);
    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    assert!(!cfg.gps_sock.exists());
    let _ = fs::remove_dir_all(&dir);
}
