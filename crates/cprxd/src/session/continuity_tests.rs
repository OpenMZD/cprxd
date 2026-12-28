// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for `cprx-control`'s event-driven `poll(2)` loop, session timers, and
//! clean shutdown `RadioPriority` flushing.

use super::*;
use crate::ipc::ContinuityEvent;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;

fn spawn_test_control_loop(
    tag: &str,
) -> (
    PathBuf,
    Arc<SharedRuntimeState>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
    BufReader<UnixStream>,
) {
    let dir = std::env::temp_dir().join(format!(
        "cprx-{tag}-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.control_sock = dir.join("control.sock");
    cfg.gps_sock = dir.join("gps.sock");
    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        "02:11:22:33:44:60".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x60],
        "02:11:22:33:44:60".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x60],
        store,
        ActiveSessionControl::new(),
    );
    let ctl_handle = spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop))
        .expect("cprx-control thread must spawn");
    let deadline = Instant::now() + Duration::from_secs(1);
    let client = loop {
        match UnixStream::connect(&cfg.control_sock) {
            Ok(s) => break s,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("failed to connect to control.sock: {e}"),
        }
    };
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap(); // Hello
    line.clear();
    reader.read_line(&mut line).unwrap(); // Initial RadioPriority(false)
    (dir, st, stop, ctl_handle, reader)
}

#[test]
fn continuity_loop_wakes_immediately_on_eventfd_for_commands_and_events() {
    let dir = std::env::temp_dir().join(format!(
        "cprxd-ctl-poll-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.control_sock = dir.join("control.sock");
    cfg.gps_sock = dir.join("gps.sock");

    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        "02:11:22:33:44:59".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x59],
        "02:11:22:33:44:59".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x59],
        store,
        ActiveSessionControl::new(),
    );

    let ctl_handle = spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop))
        .expect("cprx-control thread must spawn");
    for _ in 0..40 {
        if cfg.control_sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(cfg.control_sock.exists(), "control.sock must be bound");

    // 1) Connect -> listener fd wakes poll(2) immediately and sends Hello + RadioPriority (< 200 ms)
    let t_conn = Instant::now();
    let mut client = {
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match UnixStream::connect(&cfg.control_sock) {
                Ok(s) => break s,
                Err(e)
                    if e.kind() == std::io::ErrorKind::ConnectionRefused
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("failed to connect to control.sock: {e}"),
            }
        }
    };
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());

    let mut line1 = String::new();
    let mut line2 = String::new();
    reader.read_line(&mut line1).unwrap();
    reader.read_line(&mut line2).unwrap();
    let conn_ms = t_conn.elapsed().as_millis();
    assert!(line1.contains(r#""type":"hello""#), "line1={line1}");
    assert!(
        line2.contains(r#""type":"radio_priority""#),
        "line2={line2}"
    );
    assert!(
        conn_ms < 200,
        "expected immediate poll accept < 200 ms (safety timeout=500 ms), got {conn_ms} ms"
    );

    // 2) Send SetNightMode -> client fd wakes poll(2) immediately and returns NightModeAck (< 200 ms)
    let t_cmd = Instant::now();
    client
        .write_all(
            b"{\"v\":1,\"ts_ms\":1,\"cmd\":{\"type\":\"set_night_mode\",\"enabled\":true}}\n",
        )
        .unwrap();
    let mut ack_line = String::new();
    reader.read_line(&mut ack_line).unwrap();
    let cmd_ms = t_cmd.elapsed().as_millis();
    assert!(
        ack_line.contains(r#""type":"night_mode_ack""#) && ack_line.contains(r#""enabled":true"#),
        "ack_line={ack_line}"
    );
    assert!(
        cmd_ms < 200,
        "expected immediate poll command dispatch < 200 ms, got {cmd_ms} ms"
    );

    // 3) Push outbound event from another thread -> WakeNotifier wakes poll(2) immediately (< 200 ms)
    let t_ev = Instant::now();
    st.continuity_out
        .push(ContinuityEvent::AltAudioState { active: true });
    let mut ev_line = String::new();
    reader.read_line(&mut ev_line).unwrap();
    let ev_ms = t_ev.elapsed().as_millis();
    assert!(
        ev_line.contains(r#""type":"alt_audio_state""#) && ev_line.contains(r#""active":true"#),
        "ev_line={ev_line}"
    );
    assert!(
        ev_ms < 200,
        "expected immediate eventfd/pipe outbox wake < 200 ms, got {ev_ms} ms"
    );

    // 4) Shutdown wake exits cprx-control cleanly and removes control.sock well below 500 ms.
    let t_stop = Instant::now();
    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control thread join");
    assert!(
        !cfg.control_sock.exists() && t_stop.elapsed().as_millis() < 250,
        "cprx-control did not exit promptly on wake-signaled shutdown"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn continuity_loop_services_coex_watchdog_deadline_and_emits_radio_priority_without_threads() {
    let (dir, st, stop, ctl_handle, mut reader) = spawn_test_control_loop("timers");
    let mut line = String::new();

    // Arm wifi_priority=true with a short 35 ms coex watchdog deadline; cprx-control's poll(2)
    // loop must wake promptly on the deadline and restore wifi_priority=false in the same tick.
    let (wd_gen, transitioned) = st
        .bt_coex
        .enter_off_if_needed("timer_test", &stop, || false);
    assert!(transitioned);
    let my_gen = wd_gen.expect("watchdog generation");
    st.emit_radio_priority(true);
    let t0 = Instant::now();
    st.arm_coex_watchdog(my_gen, Duration::from_millis(35));

    let mut saw_true = false;
    let mut saw_false = false;
    while (!saw_true || !saw_false) && t0.elapsed() < Duration::from_millis(400) {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line.contains(r#""type":"radio_priority","wifi_priority":true"#) {
                saw_true = true;
            }
            if line.contains(r#""type":"radio_priority","wifi_priority":false"#) {
                saw_false = true;
            }
        }
    }
    assert!(saw_true, "expected RadioPriority(true)");
    assert!(
        saw_false && t0.elapsed() < Duration::from_millis(350),
        "expected coex watchdog deadline to fire inside cprx-control poll(2) loop"
    );
    assert!(!st.bt_coex.is_wifi_priority());

    // Arm + cancel iap2_defer verifies clean deadline cancellation and stale-gen rejection.
    let sess_gen = st.session_gen.load(Ordering::SeqCst);
    st.arm_iap2_defer(sess_gen, Duration::from_millis(50));
    assert!(st.next_timer_deadline().is_some());
    st.cancel_iap2_defer();
    assert!(st.next_timer_deadline().is_none());

    // Standard main.rs shutdown sequence while wifi_priority=true MUST flush exactly one final
    // RadioPriority(false) before control.sock closes (idempotent with post-loop flush).
    let (_, tr2) = st
        .bt_coex
        .enter_off_if_needed("pre_shutdown", &stop, || false);
    assert!(tr2);
    st.emit_radio_priority(true);
    stop.store(true, Ordering::SeqCst);
    st.restore_bt_coex("shutdown");
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control join");

    let mut tail_events = Vec::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => tail_events.push(line.clone()),
        }
    }
    let false_count = tail_events
        .iter()
        .filter(|l| l.contains(r#""type":"radio_priority","wifi_priority":false"#))
        .count();
    assert_eq!(
        false_count, 1,
        "shutdown must deliver exactly one final RadioPriority(false) before EOF: {tail_events:?}"
    );
    assert!(!st.bt_coex.is_wifi_priority());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_flushes_radio_priority_false_even_when_control_loop_wakes_before_caller_restore() {
    let (dir, st, stop, ctl_handle, mut reader) = spawn_test_control_loop("sdr");
    let mut line = String::new();

    // Raise wifi_priority=true, then signal stop+wake WITHOUT calling restore_bt_coex first:
    // cprx-control's post-loop shutdown flush must restore coex and deliver wifi_priority=false.
    assert!(st.bt_coex.enter_session_live(&stop));
    st.emit_radio_priority(true);
    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control join");

    let mut received = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => received.push_str(&line),
        }
    }
    assert!(
        received.contains(r#""type":"radio_priority","wifi_priority":false"#),
        "post-loop shutdown flush must emit RadioPriority(false) before EOF: {received:?}"
    );
    assert!(!st.bt_coex.is_wifi_priority());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_generation_timer_arms_cannot_clobber_newer_coex_watchdog_or_iap2_defer() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-tgen-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:62".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x62],
        "02:11:22:33:44:62".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x62],
        store,
        ActiveSessionControl::new(),
    );

    // 1) Coex watchdog: g1 enters wifi_priority=true, then g2 supersedes g1 and arms its own
    //    watchdog. A preempted stale `arm_coex_watchdog(g1, ...)` MUST NOT clobber g2!
    let (g1_opt, t1) = st
        .bt_coex
        .enter_off_if_needed("mdns_ctrl_found", &stop, || false);
    assert!(t1);
    let g1 = g1_opt.expect("g1 watchdog gen");
    let g2 = st.bt_coex.allocate_handoff_gen();
    assert_eq!(
        st.bt_coex
            .set_off_for_handoff(g2, "post_wifi_creds", &stop, || false),
        (true, false)
    );
    st.arm_coex_watchdog(g2, Duration::from_secs(10));
    let g2_deadline = st.next_timer_deadline().expect("g2 deadline armed");

    // Preempted g1 caller tries to arm shorter 1 ms deadline -> rejected, g2 intact!
    st.arm_coex_watchdog(g1, Duration::from_millis(1));
    assert_eq!(st.next_timer_deadline(), Some(g2_deadline));

    // When g2's deadline expires, wifi_priority cleanly restores to false (never stranded!).
    st.poll_session_timers(g2_deadline + Duration::from_millis(1));
    assert!(!st.bt_coex.is_wifi_priority());
    assert!(st.next_timer_deadline().is_none());

    // Stale g2 cannot re-arm after restore_if_gen bumped gen_id either.
    st.arm_coex_watchdog(g2, Duration::from_secs(1));
    assert!(st.next_timer_deadline().is_none());

    // 2) Wi-Fi iAP2 defer timer: stale sess_gen cannot clobber newer session's deadline.
    let s1 = st
        .session_gen
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    let s2 = st
        .session_gen
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    st.arm_iap2_defer(s2, Duration::from_millis(600));
    let s2_deadline = st.next_timer_deadline().expect("s2 deadline armed");
    st.arm_iap2_defer(s1, Duration::from_millis(1));
    assert_eq!(st.next_timer_deadline(), Some(s2_deadline));
    st.cancel_iap2_defer();
    st.arm_iap2_defer(s1, Duration::from_millis(1));
    assert!(st.next_timer_deadline().is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mark_hid_session_reset_cancels_prior_pulses_synchronously_and_keeps_post_reset_pulses() {
    use cprx_hid::descriptors::HID_MEDIA_UUID;
    use cprx_hid::pulse::HidPulseSpec;

    let dir = std::env::temp_dir().join(format!(
        "cprx-hrst-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:63".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x63],
        "02:11:22:33:44:63".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x63],
        store,
        ActiveSessionControl::new(),
    );

    // Session #1: one holding pulse + one pending pulse.
    assert!(st.hid_pulses.enqueue(HidPulseSpec::hid_report(
        "s1Hold",
        HID_MEDIA_UUID,
        vec![0x04],
        vec![0x00],
        Duration::from_millis(500),
    )));
    assert!(st.hid_pulses.enqueue(HidPulseSpec::hid_report(
        "s1Queued",
        HID_MEDIA_UUID,
        vec![0x05],
        vec![0x00],
        Duration::from_millis(50),
    )));
    let t0 = Instant::now();
    let mut fired = Vec::new();
    st.hid_pulses.tick(t0, |_step, label, edge| {
        fired.push((label, edge));
        true
    });
    assert_eq!(fired, vec![("s1Hold", "down")]);
    assert!(st.hid_pulses.next_deadline(t0).is_some());

    // Synchronous session reset must cancel both holding and pending Session #1 pulses BEFORE
    // any worker thread wakes to read `hid_session_reset`.
    st.mark_hid_session_reset();
    assert!(st.hid_session_reset.load(Ordering::Acquire));
    assert!(st.hid_pulses.next_deadline(t0).is_none());

    fired.clear();
    st.hid_pulses
        .tick(t0 + Duration::from_secs(1), |_step, label, edge| {
            fired.push((label, edge));
            true
        });
    assert!(
        fired.is_empty(),
        "stale Session #1 release/pending edges must never fire after mark_hid_session_reset()"
    );

    // Session #2 pulse enqueued before the worker consumes `hid_session_reset` must survive cleanly.
    assert!(st.hid_pulses.enqueue(HidPulseSpec::hid_report(
        "s2New",
        HID_MEDIA_UUID,
        vec![0x06],
        vec![0x00],
        Duration::from_millis(20),
    )));
    assert!(st.hid_pulses.next_deadline(t0).is_some());
    let t1 = t0 + Duration::from_secs(1);
    st.hid_pulses.tick(t1, |_step, label, edge| {
        fired.push((label, edge));
        true
    });
    st.hid_pulses
        .tick(t1 + Duration::from_millis(25), |_step, label, edge| {
            fired.push((label, edge));
            true
        });
    assert_eq!(fired, vec![("s2New", "down"), ("s2New", "up")]);

    let _ = std::fs::remove_dir_all(&dir);
}
