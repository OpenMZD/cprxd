// SPDX-License-Identifier: GPL-3.0-or-later
//! 60 Hz PLL-locked Unix `SOCK_DGRAM` HID bridge worker thread.

use super::{HidDatagram, HidOutputSink, bind_unix_dgram_safe, mono_us, parse_hid_datagram_bounds};
use crate::knob::{KnobButtons, KnobCoalescer};
use crate::pll::VideoFramePll;
use crate::resampler::{TouchContact, TouchResampler, TouchResamplerConfig};
use crate::wake::WakeNotifier;
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

fn configure_hid_thread_priority() {
    #[cfg(target_os = "linux")]
    // SAFETY: `setpriority(PRIO_PROCESS, 0, -10)` and `prctl(PR_SET_TIMERSLACK, 50_000, ...)`
    // affect only the calling thread's scheduling priority and timer slack.
    unsafe {
        // Match `cprx-screen` / `cprx-events` priority so touch & rotary HID datagrams are never
        // preempted by background tasks on dual-core CPUs.
        libc::setpriority(libc::PRIO_PROCESS, 0, -10);
        // Tighten Linux timer slack to 50 us for crisp 60 Hz touch resampler pacing.
        libc::prctl(libc::PR_SET_TIMERSLACK, 50_000, 0, 0, 0);
    }
}

struct HidWorker<S: HidOutputSink> {
    sock: UnixDatagram,
    sock_path: PathBuf,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: Arc<VideoFramePll>,
    sink: S,
    stop: Arc<AtomicBool>,
    knob_stop_and_wait: bool,
    resampler: TouchResampler,
    knob: KnobCoalescer,
    last_ack: u32,
    next_tick: Option<u64>,
    wake: Option<Arc<WakeNotifier>>,
    buf: [u8; 256],
}

impl<S: HidOutputSink> HidWorker<S> {
    fn new(
        sock: UnixDatagram,
        sock_path: PathBuf,
        rs_cfg: TouchResamplerConfig,
        phase_us: u64,
        pll: Arc<VideoFramePll>,
        sink: S,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let knob_stop_and_wait = sink.knob_stop_and_wait();
        let last_ack = sink.hid_ack_counter();
        let wake = sink.wake_notifier();
        Self {
            sock,
            sock_path,
            rs_cfg,
            phase_us,
            pll,
            sink,
            stop,
            knob_stop_and_wait,
            resampler: TouchResampler::new(rs_cfg),
            knob: KnobCoalescer::new(),
            last_ack,
            next_tick: None,
            wake,
            buf: [0u8; 256],
        }
    }

    fn process_pending_reset_and_acks(&mut self) {
        // Drain wake fd strictly BEFORE checking session_reset and hid_ack_counter so
        // any signal arriving concurrently leaves wake fd readable (zero lost wakeups).
        if let Some(ref w) = self.wake {
            w.drain();
        }
        if self.sink.take_session_reset() {
            self.resampler.reset();
            self.knob.reset();
            self.next_tick = None;
            self.last_ack = self.sink.hid_ack_counter();
        }
        if self.knob_stop_and_wait {
            let cur_ack = self.sink.hid_ack_counter();
            if cur_ack != self.last_ack {
                self.last_ack = cur_ack;
                let g = self.knob.session_gen();
                if let Some(rep) = self.knob.on_ack(g)
                    && !self.sink.send_knob_report(&rep)
                {
                    self.knob.on_send_failed();
                }
            }
        }
    }

    fn poll_timeout_us(&self, now: u64) -> u64 {
        // With an eventfd/pipe WakeNotifier, block with a long safety-net timeout when
        // no 60 Hz touch tick is scheduled (0 idle/ACK polling wakeups; <0.2 ms ACK wake).
        // Legacy mock sinks without a WakeNotifier fall back to 2 ms inflight / 20 ms idle.
        let base_timeout_us: u64 = if self.wake.is_some() {
            if self.knob.is_inflight() {
                500_000
            } else {
                1_000_000
            }
        } else if self.knob.is_inflight() {
            2_000
        } else {
            20_000
        };
        match self.next_tick {
            Some(t) => t.saturating_sub(now).min(base_timeout_us),
            None => base_timeout_us,
        }
    }

    fn poll_wait(&self, timeout_us: u64) {
        let mut pfds = [
            libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.as_ref().map_or(-1, |w| w.read_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if self.wake.is_some() { 2 } else { 1 };
        #[cfg(target_os = "linux")]
        {
            let ts = libc::timespec {
                tv_sec: (timeout_us / 1_000_000) as libc::time_t,
                tv_nsec: ((timeout_us % 1_000_000) * 1_000) as libc::c_long,
            };
            // SAFETY: `pfds` has `nfds` (`1` or `2`) valid entries and `&ts` is a valid timespec.
            let _ = unsafe { libc::ppoll(pfds.as_mut_ptr(), nfds, &ts, std::ptr::null()) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let timeout_ms = timeout_us.div_ceil(1_000) as libc::c_int;
            // SAFETY: `pfds` has `nfds` (`1` or `2`) valid entries for `poll(2)`.
            let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        }
    }

    fn handle_touch(&mut self, contacts: &[TouchContact], rx_us: u64) {
        let mut send_failed = false;
        for rep in self.resampler.feed(contacts, rx_us) {
            if !self.sink.send_touch_report(&rep) {
                send_failed = true;
                break;
            }
        }
        if !send_failed && self.resampler.any_streaming(rx_us) {
            if self.next_tick.is_none() {
                self.next_tick = Some(self.pll.next_tick_us(rx_us, 2_000, self.phase_us));
            }
        } else {
            self.next_tick = None;
        }
    }

    fn handle_knob(&mut self, buttons: KnobButtons, wheel: i8) {
        if self.knob_stop_and_wait {
            if let Some(rep) = self.knob.feed(buttons, wheel) {
                // Snapshot knob ACK counter before queueing so a stale ACK
                // cannot prematurely complete this newly dispatched report.
                self.last_ack = self.sink.hid_ack_counter();
                if !self.sink.send_knob_report(&rep) {
                    self.knob.on_send_failed();
                }
            }
        } else {
            for rep in self.knob.feed_pipelined(buttons, wheel) {
                if !self.sink.send_knob_report(&rep) {
                    self.knob.on_send_failed();
                    break;
                }
            }
        }
    }

    fn drain_datagrams(&mut self) {
        // Drain all queued Unix SOCK_DGRAM HID datagrams immediately (< 50 us edge latency).
        while let Ok(n) = self.sock.recv(&mut self.buf) {
            let rx_us = mono_us();
            let parsed = std::str::from_utf8(&self.buf[..n]).ok().and_then(|s| {
                parse_hid_datagram_bounds(s, self.rs_cfg.display_width, self.rs_cfg.display_height)
            });
            let Some(msg) = parsed else {
                self.sink.on_parse_error(&self.buf[..n]);
                continue;
            };
            match msg {
                HidDatagram::Touch(contacts) => self.handle_touch(&contacts, rx_us),
                HidDatagram::Knob { buttons, wheel } => self.handle_knob(buttons, wheel),
            }
        }
    }

    fn maybe_run_tick(&mut self) {
        let tick_now = mono_us();
        if let Some(t) = self.next_tick
            && tick_now >= t
        {
            let mut keep_ticking = true;
            if let Some(rep) = self.resampler.tick(tick_now)
                && !self.sink.send_touch_report(&rep)
            {
                keep_ticking = false;
            }
            if keep_ticking && self.resampler.any_streaming(tick_now) {
                self.next_tick = Some(self.pll.next_tick_us(tick_now, 2_000, self.phase_us));
            } else {
                self.next_tick = None;
            }
        }
    }

    fn run(mut self) {
        configure_hid_thread_priority();
        while !self.stop.load(Ordering::Acquire) {
            self.process_pending_reset_and_acks();
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            let timeout_us = self.poll_timeout_us(mono_us());
            self.poll_wait(timeout_us);
            self.drain_datagrams();
            self.maybe_run_tick();
        }
        if fs::symlink_metadata(&self.sock_path).is_ok_and(|m| m.file_type().is_socket()) {
            let _ = fs::remove_file(&self.sock_path);
        }
    }
}

/// Spawns the Unix `SOCK_DGRAM` HID bridge (`unix_path`, mode `0660`, symlink-safe) with the
/// 50->60 Hz PLL-locked PWL-EMA touch resampler and rotary knob coalescer.
pub fn spawn_hid_bridge<S: HidOutputSink>(
    unix_path: &Path,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: Arc<VideoFramePll>,
    sink: S,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let sock = bind_unix_dgram_safe(unix_path)?;
    let sock_path = unix_path.to_path_buf();

    thread::Builder::new()
        .name("cprx-hid-dgram".into())
        .spawn(move || {
            HidWorker::new(sock, sock_path, rs_cfg, phase_us, pll, sink, stop).run();
        })?;

    Ok(())
}
