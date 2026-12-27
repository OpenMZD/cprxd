// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-alloc Screen H.264 TCP receiver worker, lifecycle callbacks, and stream handle.

use super::avcc::{AvccConfig, encode_avcc_to_vpu_frame, parse_avcc_config};
use super::cadence::{ScreenCadenceTracker, format_screen_accepted, screen_hdr_pts_ntp};
use super::socket::{
    ReadExactOutcome, VpuSink, bind_screen_listener, mono_us, query_screen_tcp_metrics, quickack,
    read_exact_stoppable, tune_screen_socket,
};
use super::{
    MAX_VPU_FRAME_BYTES, OPCODE_KEEPALIVE, OPCODE_KEEPALIVE_BODY, OPCODE_VIDEO_CONFIG,
    OPCODE_VIDEO_FRAME, SCREEN_HDR_LEN,
};
use cprx_hap::aead::{self, TAG_LEN, hap_counter_nonce};
use cprx_hap::hkdf::derive_data_stream_keys;
use cprx_hid::pll::VideoFramePll;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ScreenStreamConfig {
    pub shared_secret: [u8; 32],
    pub stream_connection_id: u64,
    pub vpu_stream_sock: PathBuf,
    pub screen_rcvbuf: u32,
}

#[derive(Clone)]
pub struct ScreenStreamHandle {
    stop: Arc<AtomicBool>,
    expect_teardown: Arc<AtomicBool>,
    frames_decoded: Arc<AtomicU32>,
    force_sps_pps: Arc<AtomicBool>,
}

impl ScreenStreamHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Signals that an imminent frame-boundary TCP EOF is expected (e.g. host requested
    /// `changeModes` MainScreen Take or RTSP `TEARDOWN streams:[110]`).
    pub fn mark_expect_teardown(&self) {
        self.expect_teardown.store(true, Ordering::SeqCst);
    }

    pub fn request_sps_pps_prepend(&self) {
        self.force_sps_pps.store(true, Ordering::SeqCst);
    }

    pub fn frames_decoded(&self) -> u32 {
        self.frames_decoded.load(Ordering::Relaxed)
    }
}

/// Lifecycle, telemetry, and error callbacks emitted by the Screen H.264 TCP receiver worker.
pub trait ScreenCallbacks: Send + 'static {
    fn on_vpu_attached(&self, _mode: &str) {}
    fn on_accepted(&self, _accepted: String) {}
    fn on_first_idr(&self, _idr_bytes: usize) {}
    fn on_cadence(&self, _is_early: bool, _summary: String) {}
    fn on_need_keyframe(&self) {}
    fn on_activity(&self) {}
    fn on_closed(&self, _reason: &str) {}
    fn on_error(&self, _err: String) {}
}

enum LoopStep {
    Continue,
    CleanClose(&'static str),
    Error,
}

struct ScreenWorkerSetup<C: ScreenCallbacks> {
    cfg: ScreenStreamConfig,
    pll: Arc<VideoFramePll>,
    cb: C,
    stop: Arc<AtomicBool>,
    expect_teardown: Arc<AtomicBool>,
    frames_decoded: Arc<AtomicU32>,
    force_sps_pps: Arc<AtomicBool>,
}

struct ScreenWorker<C: ScreenCallbacks> {
    cfg: ScreenStreamConfig,
    pll: Arc<VideoFramePll>,
    cb: C,
    stop: Arc<AtomicBool>,
    expect_teardown: Arc<AtomicBool>,
    frames_decoded: Arc<AtomicU32>,
    force_sps_pps: Arc<AtomicBool>,
    decrypt_key: [u8; 32],
    vpu_sink: Option<VpuSink>,
    rx_buf: Vec<u8>,
    vpu_buf: Vec<u8>,
    cadence: ScreenCadenceTracker,
    avcc_cfg: Option<AvccConfig>,
    frame_counter: u64,
    first_idr_seen: bool,
    last_activity_us: u64,
}

impl<C: ScreenCallbacks> ScreenWorker<C> {
    fn from_accepted(setup: ScreenWorkerSetup<C>, vpu_sink: Option<VpuSink>) -> Self {
        let keys =
            derive_data_stream_keys(&setup.cfg.shared_secret, setup.cfg.stream_connection_id);
        Self {
            cfg: setup.cfg,
            pll: setup.pll,
            cb: setup.cb,
            stop: setup.stop,
            expect_teardown: setup.expect_teardown,
            frames_decoded: setup.frames_decoded,
            force_sps_pps: setup.force_sps_pps,
            decrypt_key: keys.server_read_key,
            vpu_sink,
            // Pre-allocated reusable buffers -> ZERO per-frame heap allocations!
            rx_buf: Vec::with_capacity(256 * 1024),
            vpu_buf: Vec::with_capacity(256 * 1024),
            cadence: ScreenCadenceTracker::new(mono_us()),
            avcc_cfg: None,
            frame_counter: 0,
            first_idr_seen: false,
            last_activity_us: 0,
        }
    }

    fn maybe_report_activity(&mut self, now_us: u64) {
        if now_us.saturating_sub(self.last_activity_us) >= 500_000 {
            self.last_activity_us = now_us;
            self.cb.on_activity();
        }
    }

    fn read_body(&mut self, stream: &mut TcpStream, body_size: usize, kind: &str) -> LoopStep {
        self.rx_buf.resize(body_size, 0);
        match read_exact_stoppable(stream, &mut self.rx_buf[..body_size], &self.stop) {
            Ok(ReadExactOutcome::Complete) => LoopStep::Continue,
            Ok(ReadExactOutcome::Stopped) => LoopStep::CleanClose("teardown"),
            Ok(ReadExactOutcome::CleanEof) => {
                if !self.stop.load(Ordering::Relaxed) {
                    self.cb
                        .on_error(format!("screen TCP peer closed mid-{kind} body"));
                    return LoopStep::Error;
                }
                LoopStep::CleanClose("teardown")
            }
            Err(e) => {
                self.cb.on_error(format!("screen {kind} read: {e}"));
                LoopStep::Error
            }
        }
    }

    fn handle_video_config(&mut self, stream: &mut TcpStream, body_size: usize) -> LoopStep {
        let step = self.read_body(stream, body_size, "config");
        if !matches!(step, LoopStep::Continue) {
            return step;
        }
        quickack(stream.as_raw_fd());
        if let Some(parsed) = parse_avcc_config(&self.rx_buf[..body_size]) {
            self.avcc_cfg = Some(parsed);
            self.force_sps_pps.store(true, Ordering::Relaxed);
        }
        LoopStep::Continue
    }

    fn handle_video_frame(
        &mut self,
        stream: &mut TcpStream,
        hdr: &[u8; SCREEN_HDR_LEN],
        body_size: usize,
    ) -> LoopStep {
        if body_size < TAG_LEN {
            self.cb.on_error(format!(
                "screen encrypted VideoFrame body_size {body_size} < 16"
            ));
            return LoopStep::Error;
        }
        let step = self.read_body(stream, body_size, "frame");
        if !matches!(step, LoopStep::Continue) {
            return step;
        }
        // Arm one-shot `TCP_QUICKACK` ONCE per completed video frame (not per partial `read()`
        // segment) so Linux ACKs every 2*MSS normally without flooding half-duplex 2.4 GHz
        // airtime, while immediately ACKing the trailing segment with zero 40 ms delayed-ACK stall.
        quickack(stream.as_raw_fd());

        let ct_len = body_size - TAG_LEN;
        {
            let (payload, tag_slice) = self.rx_buf[..body_size].split_at_mut(ct_len);
            let Ok(tag): Result<[u8; TAG_LEN], _> = tag_slice.try_into() else {
                self.cb
                    .on_error("screen frame tag slice length mismatch".into());
                return LoopStep::Error;
            };
            let nonce = hap_counter_nonce(self.frame_counter);
            if aead::open_in_place(&self.decrypt_key, &nonce, hdr, payload, &tag).is_err() {
                self.cb.on_error(format!(
                    "screen ChaCha20-Poly1305 auth failed at frame {} (body_size={body_size})",
                    self.frame_counter
                ));
                return LoopStep::Error;
            }
        }
        self.frame_counter = self.frame_counter.wrapping_add(1);

        let now_us = mono_us();
        let cur_pts_ntp = screen_hdr_pts_ntp(hdr);
        self.pll.observe_frame(now_us);
        self.maybe_report_activity(now_us);
        self.cadence.observe_frame(now_us, cur_pts_ntp, ct_len);

        let fd = stream.as_raw_fd();
        if let Some((is_early, summary)) = self
            .cadence
            .maybe_flush(now_us, || query_screen_tcp_metrics(fd))
        {
            self.cb.on_cadence(is_early, summary);
        }

        let want_sps = self.force_sps_pps.swap(false, Ordering::Relaxed);
        if let Some(is_idr) = encode_avcc_to_vpu_frame(
            &self.rx_buf[..ct_len],
            self.avcc_cfg.as_ref(),
            want_sps,
            &mut self.vpu_buf,
        ) {
            self.forward_to_vpu(is_idr, now_us);
            self.frames_decoded.fetch_add(1, Ordering::Relaxed);
        }
        LoopStep::Continue
    }

    fn forward_to_vpu(&mut self, is_idr: bool, now_us: u64) {
        if self.vpu_sink.is_none()
            && let Ok(s) = VpuSink::open(&self.cfg.vpu_stream_sock)
        {
            self.cb.on_vpu_attached("reconnect");
            self.vpu_sink = Some(s);
        }
        if let Some(ref mut sink) = self.vpu_sink {
            let vpu_t0 = mono_us();
            let write_res = sink.write_frame(&self.vpu_buf);
            let vpu_us = mono_us().saturating_sub(vpu_t0);
            self.cadence.record_vpu_write_us(vpu_us);
            if let Err(e) = write_res {
                self.cb
                    .on_error(format!("VPU write failed ({e}); reconnecting"));
                self.vpu_sink = None;
                self.force_sps_pps.store(true, Ordering::Relaxed);
                self.cb.on_need_keyframe();
            } else if is_idr && !self.first_idr_seen {
                self.first_idr_seen = true;
                self.cadence.note_first_idr(now_us);
                self.cb.on_first_idr(self.vpu_buf.len() - 4);
            }
        }
    }

    fn handle_clean_eof(&mut self) -> &'static str {
        // Immediately drop VPU socket BEFORE waiting so no frozen frame stalls!
        drop(self.vpu_sink.take());
        self.pll.reset();
        // iOS frequently closes the Screen TCP socket milliseconds before sending RTSP
        // `TEARDOWN streams:[110]` on normal Home<->CarPlay mode switches. Wait briefly (up to
        // 150 ms) for the matching RTSP TEARDOWN/ChangeModes signal so normal yields classify
        // cleanly without false SCREEN_ERROR.
        for _ in 0..15 {
            if self.stop.load(Ordering::Acquire) || self.expect_teardown.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if self.stop.load(Ordering::Acquire) || self.expect_teardown.load(Ordering::Acquire) {
            "teardown"
        } else {
            "peer_eof"
        }
    }

    fn dispatch_opcode(
        &mut self,
        stream: &mut TcpStream,
        hdr: &[u8; SCREEN_HDR_LEN],
        opcode: u8,
        body_size: usize,
    ) -> LoopStep {
        match opcode {
            OPCODE_VIDEO_CONFIG => self.handle_video_config(stream, body_size),
            OPCODE_VIDEO_FRAME => self.handle_video_frame(stream, hdr, body_size),
            OPCODE_KEEPALIVE | OPCODE_KEEPALIVE_BODY => {
                if body_size > 0 {
                    let step = self.read_body(stream, body_size, "keepalive");
                    if !matches!(step, LoopStep::Continue) {
                        return step;
                    }
                }
                quickack(stream.as_raw_fd());
                self.maybe_report_activity(mono_us());
                LoopStep::Continue
            }
            _ => {
                if body_size > 0 {
                    self.read_body(stream, body_size, "opcode")
                } else {
                    LoopStep::Continue
                }
            }
        }
    }

    fn run_stream(mut self, stream: &mut TcpStream) {
        if self.vpu_sink.is_none() {
            match VpuSink::open(&self.cfg.vpu_stream_sock) {
                Ok(s) => {
                    self.cb.on_vpu_attached("direct");
                    self.vpu_sink = Some(s);
                }
                Err(e) => self.cb.on_error(format!("VPU attach failed: {e}")),
            }
        }

        let mut hdr = [0u8; SCREEN_HDR_LEN];
        let mut clean_close_reason: Option<&'static str> = None;
        let mut saw_error = false;

        while !self.stop.load(Ordering::Relaxed) {
            match read_exact_stoppable(stream, &mut hdr, &self.stop) {
                Ok(ReadExactOutcome::Complete) => {}
                Ok(ReadExactOutcome::Stopped) => {
                    clean_close_reason = Some("teardown");
                    break;
                }
                Ok(ReadExactOutcome::CleanEof) => {
                    clean_close_reason = Some(self.handle_clean_eof());
                    break;
                }
                Err(e) => {
                    saw_error = true;
                    self.cb.on_error(format!("screen hdr read: {e}"));
                    break;
                }
            }

            let body_size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let opcode = hdr[4];
            if body_size > MAX_VPU_FRAME_BYTES {
                saw_error = true;
                self.cb
                    .on_error(format!("screen body_size {body_size} exceeds 4 MiB"));
                break;
            }

            match self.dispatch_opcode(stream, &hdr, opcode, body_size) {
                LoopStep::Continue => {}
                LoopStep::CleanClose(reason) => {
                    clean_close_reason = Some(reason);
                    break;
                }
                LoopStep::Error => {
                    saw_error = true;
                    break;
                }
            }
        }

        // Immediately close VPU stream socket (EOF) so no frozen frame remains on screen!
        drop(self.vpu_sink);
        self.pll.reset();
        if !saw_error {
            let reason = clean_close_reason.unwrap_or("teardown");
            self.cb.on_closed(reason);
        }
    }
}

fn run_screen_thread<C: ScreenCallbacks>(
    setup: ScreenWorkerSetup<C>,
    listener: TcpListener,
    bind_at: Instant,
) {
    elevate_screen_thread_priority();

    // Pre-open the VPU Unix stream socket BEFORE waiting on the peer's Screen TCP SYN-ACK
    // so VPU attach overlaps completely with the TCP handshake (`-10 to -25 ms`).
    let vpu_sink = match VpuSink::open(&setup.cfg.vpu_stream_sock) {
        Ok(s) => {
            setup.cb.on_vpu_attached("direct");
            Some(s)
        }
        Err(_) => None,
    };

    let Some(mut stream) = accept_stoppable(&listener, &setup.stop, &setup.cb) else {
        return;
    };

    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    tune_screen_socket(stream.as_raw_fd(), setup.cfg.screen_rcvbuf);
    let accept_ms = bind_at.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
    setup.cb.on_accepted(format_screen_accepted(
        accept_ms,
        query_screen_tcp_metrics(stream.as_raw_fd()),
    ));

    // Derive stream keys, allocate frame buffers, and start the cadence window strictly AFTER
    // accept() returns so accept wait time never shortens or suppresses SCREEN_CADENCE_EARLY.
    let worker = ScreenWorker::from_accepted(setup, vpu_sink);
    worker.run_stream(&mut stream);
}

fn elevate_screen_thread_priority() {
    // Gently elevate video decrypt/VPU-handoff thread priority on Linux if permitted
    // (below ALSA mixer -15, above background tasks on dual-core embedded CPUs).
    #[cfg(target_os = "linux")]
    // SAFETY: `setpriority(PRIO_PROCESS, 0, -10)` adjusts only the calling thread's nice value.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, -10);
    }
}

fn accept_stoppable<C: ScreenCallbacks>(
    listener: &TcpListener,
    stop: &AtomicBool,
    cb: &C,
) -> Option<TcpStream> {
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        match listener.accept() {
            Ok((s, _)) => return Some(s),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `&mut pfd` points to a single valid `pollfd` for the open listener fd.
                let _ = unsafe { libc::poll(&raw mut pfd, 1, 50) };
            }
            Err(e) => {
                cb.on_error(format!("screen accept failed: {e}"));
                return None;
            }
        }
    }
}

/// Binds the Screen H.264 TCP listener and spawns the zero-alloc NEON decrypt -> VPU worker.
pub fn spawn_screen_receiver<C: ScreenCallbacks>(
    cfg: ScreenStreamConfig,
    pll: Arc<VideoFramePll>,
    cb: C,
) -> io::Result<(u16, ScreenStreamHandle)> {
    let listener = bind_screen_listener()?;
    let bind_at = Instant::now();
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let expect_teardown = Arc::new(AtomicBool::new(false));
    let frames_decoded = Arc::new(AtomicU32::new(0));
    let force_sps_pps = Arc::new(AtomicBool::new(true));

    let handle = ScreenStreamHandle {
        stop: Arc::clone(&stop),
        expect_teardown: Arc::clone(&expect_teardown),
        frames_decoded: Arc::clone(&frames_decoded),
        force_sps_pps: Arc::clone(&force_sps_pps),
    };

    let setup = ScreenWorkerSetup {
        cfg,
        pll,
        cb,
        stop,
        expect_teardown,
        frames_decoded,
        force_sps_pps,
    };

    thread::Builder::new()
        .name("cprx-screen".into())
        .spawn(move || run_screen_thread(setup, listener, bind_at))?;

    Ok((port, handle))
}
