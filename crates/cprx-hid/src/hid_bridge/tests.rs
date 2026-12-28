// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::pll::VideoFramePll;
use crate::resampler::TouchResamplerConfig;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread;

#[test]
fn parses_valid_t_mt_k_and_rejects_malformed_and_legacy() {
    assert_eq!(
        parse_hid_datagram("T 1 400 240"),
        Some(HidDatagram::Touch(vec![TouchContact {
            slot: 0,
            down: true,
            x: 400,
            y: 240
        }]))
    );
    assert_eq!(
        parse_hid_datagram("MT 2 0 1 300 240 1 1 500 240"),
        Some(HidDatagram::Touch(vec![
            TouchContact {
                slot: 0,
                down: true,
                x: 300,
                y: 240
            },
            TouchContact {
                slot: 1,
                down: true,
                x: 500,
                y: 240
            },
        ]))
    );
    assert_eq!(
        parse_hid_datagram("K 1 0 0 127 0 -2"),
        Some(HidDatagram::Knob {
            buttons: KnobButtons {
                select: true,
                home: false,
                back: false,
                dpad_x: 127,
                dpad_y: 0,
            },
            wheel: -2,
        })
    );
    // Legacy control/gesture datagrams fail closed (control RPCs belong on control.sock).
    assert!(parse_hid_datagram("M keyframe").is_none());
    assert!(parse_hid_datagram("M take").is_none());
    assert!(parse_hid_datagram("M untake").is_none());
    assert!(parse_hid_datagram("G pinch").is_none());

    // Fail-closed bounds
    assert!(parse_hid_datagram("T 1 801 240").is_none());
    assert!(parse_hid_datagram("T 2 100 100").is_none());
    assert!(parse_hid_datagram("MT 5 0 1 1 1").is_none());
    assert!(parse_hid_datagram("T 1 100 100\x00").is_none());

    // Custom display bounds (e.g. 1280x720)
    assert_eq!(
        parse_hid_datagram_bounds("T 1 1280 720", 1280, 720),
        Some(HidDatagram::Touch(vec![TouchContact {
            slot: 0,
            down: true,
            x: 1280,
            y: 720,
        }]))
    );
    assert!(parse_hid_datagram_bounds("T 1 1281 720", 1280, 720).is_none());
}

#[test]
fn unix_dgram_bind_refuses_symlinks_and_regular_files() {
    let dir = std::env::temp_dir().join(format!("cprx-hid-safe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let reg = dir.join("regular.txt");
    fs::write(&reg, b"keep-me").unwrap();
    assert!(bind_unix_dgram_safe(&reg).is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

    let link = dir.join("symlink.sock");
    std::os::unix::fs::symlink(&reg, &link).unwrap();
    assert!(bind_unix_dgram_safe(&link).is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

    // Refuse to follow symlinked parent directory
    let real_target = dir.join("real_target");
    fs::create_dir_all(&real_target).unwrap();
    let sym_dir = dir.join("symlink_dir");
    std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
    let through_symlink = sym_dir.join("hid.sock");
    assert!(bind_unix_dgram_safe(&through_symlink).is_err());
    assert!(!real_target.join("hid.sock").exists());

    // Fresh socket path succeeds with mode 0660 and allows safe re-bind over stale socket
    let sock_path = dir.join("hid.sock");
    let s1 = bind_unix_dgram_safe(&sock_path).unwrap();
    let mode = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660);
    drop(s1);
    let _s2 = bind_unix_dgram_safe(&sock_path).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

struct MockHidState {
    accept_sends: AtomicBool,
    acks: std::sync::atomic::AtomicU32,
    reset: AtomicBool,
    touch_reports: std::sync::Mutex<Vec<Vec<u8>>>,
    knob_attempts: std::sync::Mutex<Vec<([u8; 4], bool)>>,
    parse_errors: std::sync::Mutex<Vec<Vec<u8>>>,
}

struct MockHidSink {
    state: Arc<MockHidState>,
    wake: Option<Arc<WakeNotifier>>,
    stop_and_wait: bool,
}

impl MockHidSink {
    fn new(accept: bool) -> (Self, Arc<MockHidState>) {
        Self::new_inner(accept, None, true)
    }

    fn new_with_wake(accept: bool, wake: Arc<WakeNotifier>) -> (Self, Arc<MockHidState>) {
        Self::new_inner(accept, Some(wake), true)
    }

    fn new_pipelined(accept: bool, wake: Arc<WakeNotifier>) -> (Self, Arc<MockHidState>) {
        Self::new_inner(accept, Some(wake), false)
    }

    fn new_inner(
        accept: bool,
        wake: Option<Arc<WakeNotifier>>,
        stop_and_wait: bool,
    ) -> (Self, Arc<MockHidState>) {
        let state = Arc::new(MockHidState {
            accept_sends: AtomicBool::new(accept),
            acks: std::sync::atomic::AtomicU32::new(0),
            reset: AtomicBool::new(false),
            touch_reports: std::sync::Mutex::new(Vec::new()),
            knob_attempts: std::sync::Mutex::new(Vec::new()),
            parse_errors: std::sync::Mutex::new(Vec::new()),
        });
        (
            Self {
                state: Arc::clone(&state),
                wake,
                stop_and_wait,
            },
            state,
        )
    }
}

impl HidOutputSink for MockHidSink {
    fn send_touch_report(&self, report: &[u8]) -> bool {
        let ok = self.state.accept_sends.load(Ordering::Acquire);
        self.state
            .touch_reports
            .lock()
            .unwrap()
            .push(report.to_vec());
        ok
    }

    fn send_knob_report(&self, report: &[u8; 4]) -> bool {
        let ok = self.state.accept_sends.load(Ordering::Acquire);
        self.state.knob_attempts.lock().unwrap().push((*report, ok));
        ok
    }

    fn hid_ack_counter(&self) -> u32 {
        self.state.acks.load(Ordering::Acquire)
    }

    fn knob_stop_and_wait(&self) -> bool {
        self.stop_and_wait
    }

    fn take_session_reset(&self) -> bool {
        self.state.reset.swap(false, Ordering::AcqRel)
    }

    fn on_parse_error(&self, raw: &[u8]) {
        self.state.parse_errors.lock().unwrap().push(raw.to_vec());
    }

    fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        self.wake.clone()
    }
}

fn wait_for_len<T>(m: &std::sync::Mutex<Vec<T>>, target: usize) {
    for _ in 0..200 {
        if m.lock().unwrap().len() >= target {
            return;
        }
        thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn failed_knob_send_never_wedges_coalescer_and_next_report_dispatches_immediately() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-unwedge-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let (sink, st) = MockHidSink::new(false);

    spawn_hid_bridge(
        &sock_path,
        TouchResamplerConfig::default(),
        0,
        Arc::new(VideoFramePll::new()),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();

    // 1) Send a K report while no session is active (`send_knob_report` returns `false`).
    client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 1);
    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![([0, 0, 0, 1], false)]
    );

    // 2) Session comes alive WITHOUT any reset or ACK increment -> next K report MUST
    //    dispatch immediately (proving KnobCoalescer was NOT wedged in inflight=true!).
    st.accept_sends.store(true, Ordering::Release);
    client.send_to(b"K 0 0 0 0 0 2", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 2);
    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![([0, 0, 0, 1], false), ([0, 0, 0, 2], true)]
    );

    stop.store(true, Ordering::SeqCst);
    thread::sleep(std::time::Duration::from_millis(30));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rapid_knob_spin_and_select_drains_cleanly_via_hid_ack_counter() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-spin-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let (sink, st) = MockHidSink::new(true);

    spawn_hid_bridge(
        &sock_path,
        TouchResamplerConfig::default(),
        0,
        Arc::new(VideoFramePll::new()),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();

    // First detent dispatches immediately; subsequent 3 detents + Select coalesce while inflight.
    client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 1);
    client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
    client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
    client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
    client.send_to(b"K 1 0 0 0 0 0", &sock_path).unwrap();
    // Give the bridge thread a brief slice to ingest all 4 queued datagrams before ACK #1.
    thread::sleep(std::time::Duration::from_millis(10));
    assert_eq!(st.knob_attempts.lock().unwrap().len(), 1);

    // ACK #1 -> MUST flush coalesced +3 wheel with neutral buttons BEFORE Select!
    st.acks.fetch_add(1, Ordering::AcqRel);
    wait_for_len(&st.knob_attempts, 2);

    // ACK #2 -> THEN emit Select press with wheel=0!
    st.acks.fetch_add(1, Ordering::AcqRel);
    wait_for_len(&st.knob_attempts, 3);

    // ACK #3 -> idle (no spurious extra reports)
    st.acks.fetch_add(1, Ordering::AcqRel);
    thread::sleep(std::time::Duration::from_millis(15));

    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![
            ([0, 0, 0, 1], true),
            ([0, 0, 0, 3], true),
            ([1, 0, 0, 0], true),
        ]
    );

    stop.store(true, Ordering::SeqCst);
    thread::sleep(std::time::Duration::from_millis(30));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn malformed_hid_datagrams_invoke_parse_error_hook() {
    let dir =
        std::env::temp_dir().join(format!("cprx-hid-bad-{}-{}", std::process::id(), mono_us()));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let (sink, st) = MockHidSink::new(true);

    spawn_hid_bridge(
        &sock_path,
        TouchResamplerConfig::default(),
        0,
        Arc::new(VideoFramePll::new()),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    let bad_payloads: &[&[u8]] = &[b"M keyframe", b"T 1 999 240", &[0xff, 0xfe, 0x00], b"K 1 0"];
    for payload in bad_payloads {
        client.send_to(payload, &sock_path).unwrap();
    }
    wait_for_len(&st.parse_errors, bad_payloads.len());

    // Subsequent valid K report still dispatches cleanly.
    client.send_to(b"K 0 0 0 0 0 -1", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 1);

    let recorded = st.parse_errors.lock().unwrap().clone();
    assert_eq!(recorded.len(), bad_payloads.len());
    for (got, want) in recorded.iter().zip(bad_payloads.iter()) {
        assert_eq!(got.as_slice(), *want);
    }
    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![([0, 0, 0, (-1i8) as u8], true)]
    );

    stop.store(true, Ordering::SeqCst);
    thread::sleep(std::time::Duration::from_millis(30));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn event_driven_wake_notifier_drains_knob_acks_and_reset_without_polling() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-wake-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
    let (sink, st) = MockHidSink::new_with_wake(true, Arc::clone(&wake));

    spawn_hid_bridge(
        &sock_path,
        TouchResamplerConfig::default(),
        0,
        Arc::new(VideoFramePll::new()),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();

    // Dispatch 1st detent (now inflight), queue 2nd detent while inflight.
    client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 1);
    client.send_to(b"K 0 0 0 0 0 2", &sock_path).unwrap();
    thread::sleep(std::time::Duration::from_millis(10));
    assert_eq!(st.knob_attempts.lock().unwrap().len(), 1);

    // With WakeNotifier attached, poll timeout is 500 ms inflight — signaling wake MUST flush
    // the queued +2 detent well under 150 ms (proving eventfd/pipe wakeup, not polling).
    let t0 = std::time::Instant::now();
    st.acks.fetch_add(1, Ordering::Release);
    wake.signal();
    wait_for_len(&st.knob_attempts, 2);
    let ack_wake_ms = t0.elapsed().as_millis();
    assert!(
        ack_wake_ms < 150,
        "expected event-driven ACK wake < 150 ms (timeout=500 ms), got {ack_wake_ms} ms"
    );
    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![([0, 0, 0, 1], true), ([0, 0, 0, 2], true)]
    );

    // Session reset signaled via wake clears inflight immediately even without another ACK.
    st.reset.store(true, Ordering::Release);
    wake.signal();
    thread::sleep(std::time::Duration::from_millis(15));
    client.send_to(b"K 0 0 0 0 0 -1", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 3);
    assert_eq!(st.knob_attempts.lock().unwrap()[2], ([0, 0, 0, 0xff], true));

    // Shutdown via wake removes the socket well under the 1000 ms idle safety-net timeout.
    let t_stop = std::time::Instant::now();
    stop.store(true, Ordering::SeqCst);
    wake.signal();
    for _ in 0..40 {
        if !sock_path.exists() {
            break;
        }
        thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        !sock_path.exists() && t_stop.elapsed().as_millis() < 250,
        "hid_bridge did not exit promptly on wake-signaled shutdown"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hid_bridge_flushes_pre_up_move_before_up_on_crisp_touch_flick() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-flick-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
    let (sink, st) = MockHidSink::new_with_wake(true, Arc::clone(&wake));

    spawn_hid_bridge(
        &sock_path,
        TouchResamplerConfig::default(),
        0,
        Arc::new(VideoFramePll::new()),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    // Send a crisp 40 ms flick at ~100 Hz with a final zero-delta Up.
    for (idx, msg) in [
        "T 1 100 240",
        "T 1 140 240",
        "T 1 190 240",
        "T 1 250 240",
        "T 0 250 240",
    ]
    .iter()
    .enumerate()
    {
        if idx > 0 {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        client.send_to(msg.as_bytes(), &sock_path).unwrap();
    }

    // Wait until the final Up report (slot 0 tip_switch == 0) is recorded.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if st
            .touch_reports
            .lock()
            .unwrap()
            .last()
            .is_some_and(|r| r.len() == 24 && r[1] == 0)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for Up touch report"
        );
        thread::sleep(std::time::Duration::from_millis(5));
    }

    let reports = st.touch_reports.lock().unwrap().clone();
    assert!(
        reports.len() >= 4,
        "expected Down + FirstMove + pre-Up Move + Up, got {} reports",
        reports.len()
    );
    let decode0 = |r: &[u8]| {
        (
            r[1] != 0,
            u16::from_le_bytes([r[2], r[3]]),
            u16::from_le_bytes([r[4], r[5]]),
        )
    };
    let up = decode0(&reports[reports.len() - 1]);
    let last_move = decode0(&reports[reports.len() - 2]);
    assert!(!up.0, "final report must be Up (touch=0)");
    assert!(last_move.0, "penultimate report must be Move (touch=1)");
    assert_eq!(
        last_move.1, up.1,
        "pre-Up Move and Up must share the same release X coordinate"
    );
    assert!(
        last_move.1 > 140,
        "final Move before Up must advance beyond FirstMove (140), got {}",
        last_move.1
    );

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    thread::sleep(std::time::Duration::from_millis(25));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pipelined_knob_mode_streams_discrete_detents_without_ack_wait_and_drops_noop() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-pipe-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
    let (sink, st) = MockHidSink::new_pipelined(true, Arc::clone(&wake));

    spawn_hid_bridge(
        &sock_path,
        TouchResamplerConfig::default(),
        0,
        Arc::new(VideoFramePll::new()),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    // Neutral no-op -> dropped; wheel=+3 -> 3 discrete +1 ticks; Select down -> [1,0,0,0];
    // Select release -> [0,0,0,0]; trailing neutral no-op -> dropped. ZERO ACKs bumped!
    for msg in [
        "K 0 0 0 0 0 0",
        "K 0 0 0 0 0 3",
        "K 1 0 0 0 0 0",
        "K 0 0 0 0 0 0",
        "K 0 0 0 0 0 0",
    ] {
        client.send_to(msg.as_bytes(), &sock_path).unwrap();
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if st.knob_attempts.lock().unwrap().len() >= 5 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for pipelined discrete knob reports"
        );
        thread::sleep(std::time::Duration::from_millis(5));
    }
    // Small settle window to confirm trailing no-op did NOT emit a 6th report.
    thread::sleep(std::time::Duration::from_millis(20));

    let sent: Vec<[u8; 4]> = st
        .knob_attempts
        .lock()
        .unwrap()
        .iter()
        .map(|(r, ok)| {
            assert!(*ok);
            *r
        })
        .collect();
    assert_eq!(
        sent,
        vec![
            [0, 0, 0, 1],
            [0, 0, 0, 1],
            [0, 0, 0, 1],
            [1, 0, 0, 0],
            [0, 0, 0, 0],
        ]
    );
    assert_eq!(st.acks.load(Ordering::Acquire), 0);

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    thread::sleep(std::time::Duration::from_millis(25));
    let _ = fs::remove_dir_all(&dir);
}
