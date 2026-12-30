// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone simulated CarPlay daemon (`cprxd --sim`) for local UI and headless CI testing.
//!
//! Binds the exact production `v1` Unix sockets (`control.sock`, `hid.sock`, and `gps.sock`)
//! using the production `ipc` and `cprx-hid` parsers with zero BlueZ, Wi-Fi SoftAP, ALSA,
//! or MFi hardware dependencies, and optionally feeds framed H.264 Annex-B keyframes to a
//! listening `--vpu-sock` decoder.

mod actions;
mod driver;
mod dsl;
mod ingress;
mod modes;
mod state;

#[cfg(test)]
mod tests;

use crate::config::EnvConfig;
use crate::ipc::{ControlServer, GpsDgramServer, ensure_run_dir};
use crate::log;
use crate::{cprx_err, cprx_life};
use driver::{SimDriver, SimHidDgram};
use dsl::{DEFAULT_BT_MAC, DEFAULT_DEVICE_NAME, SimAction, parse_sim_script};
use state::SimState;
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const AUTO_ATTACH_DELAY_MS: u64 = 100;

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Default)]
pub(crate) struct SimRunStats {
    pub(crate) keyframe_requests: u32,
    pub(crate) hid_touch_count: u32,
    pub(crate) hid_knob_count: u32,
    pub(crate) hid_parse_err_count: u32,
    pub(crate) location_tx_batches: u32,
    pub(crate) location_tx_sentences: u32,
    pub(crate) location_rejected: u32,
}

enum PendingStep {
    WaitClient { deadline: Option<Instant> },
    Sleep { until: Instant },
}

pub(crate) fn format_sim_bind_error(label: &str, path: &Path, err: &io::Error) -> String {
    let hint = if path.as_os_str().len() >= 100 {
        " (Unix socket path may exceed OS UNIX_PATH_MAX; try a shorter path such as --run-dir /tmp/cprxd-sim)"
    } else {
        ""
    };
    format!("{label} bind failed on {}: {err}{hint}", path.display())
}

struct AutoAttachTimer {
    armed: bool,
    deadline: Option<Instant>,
}

impl AutoAttachTimer {
    fn new(enabled: bool) -> Self {
        Self {
            armed: enabled,
            deadline: None,
        }
    }

    fn on_clients_accepted(&mut self, accepted: usize, connected: bool) {
        if accepted > 0 && self.armed && !connected {
            self.armed = false;
            self.deadline = Instant::now().checked_add(Duration::from_millis(AUTO_ATTACH_DELAY_MS));
        }
    }

    fn poll_fire(&mut self, state: &mut SimState, control: &mut ControlServer) {
        if let Some(at) = self.deadline
            && Instant::now() >= at
        {
            self.deadline = None;
            if !state.is_connected() {
                state.attach(control, DEFAULT_DEVICE_NAME.into(), DEFAULT_BT_MAC.into());
            }
        }
    }
}

fn poll_pending_step(pending: &mut Option<PendingStep>, client_count: usize) -> Result<(), String> {
    let clear = match pending {
        Some(PendingStep::WaitClient { deadline }) => {
            if client_count > 0 {
                true
            } else if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err("wait-client timed out".into());
            } else {
                false
            }
        }
        Some(PendingStep::Sleep { until }) => Instant::now() >= *until,
        None => false,
    };
    if clear {
        *pending = None;
    }
    Ok(())
}

fn drain_driver_actions(
    driver: &mut SimDriver,
    state: &mut SimState,
    control: &mut ControlServer,
    pending: &mut Option<PendingStep>,
    stop: &AtomicBool,
) -> bool {
    let mut quit_requested = false;
    while pending.is_none() && !quit_requested && !stop.load(Ordering::Acquire) {
        let Some(act) = driver.next_action() else {
            break;
        };
        match act {
            SimAction::WaitClient { timeout_ms } => {
                if control.client_count() == 0 {
                    *pending = Some(PendingStep::WaitClient {
                        deadline: (timeout_ms > 0)
                            .then(|| Instant::now().checked_add(Duration::from_millis(timeout_ms)))
                            .flatten(),
                    });
                }
            }
            SimAction::Sleep { ms } => {
                if ms > 0
                    && let Some(until) = Instant::now().checked_add(Duration::from_millis(ms))
                {
                    *pending = Some(PendingStep::Sleep { until });
                }
            }
            other => {
                quit_requested = state.execute_action(control, other);
            }
        }
    }
    quit_requested
}

fn compute_poll_timeout_ms(auto_attach: &AutoAttachTimer, pending: &Option<PendingStep>) -> u64 {
    let mut timeout_ms: u64 = 100;
    let now = Instant::now();
    if let Some(at) = auto_attach.deadline {
        timeout_ms = timeout_ms.min(at.saturating_duration_since(now).as_millis().max(1) as u64);
    }
    match pending {
        Some(PendingStep::Sleep { until })
        | Some(PendingStep::WaitClient {
            deadline: Some(until),
        }) => {
            timeout_ms =
                timeout_ms.min(until.saturating_duration_since(now).as_millis().max(1) as u64);
        }
        Some(PendingStep::WaitClient { deadline: None }) | None => {}
    }
    timeout_ms
}

fn poll_sim_fds(
    pfds: &mut Vec<libc::pollfd>,
    driver: &mut SimDriver,
    control: &ControlServer,
    hid: &SimHidDgram,
    gps: &Option<GpsDgramServer>,
    timeout_ms: u64,
) {
    pfds.clear();
    let interactive_idx = driver.interactive_raw_fd().map(|raw_fd| {
        pfds.push(libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        0usize
    });
    control.collect_poll_fds(pfds);
    pfds.push(libc::pollfd {
        fd: hid.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    if let Some(gps_srv) = gps {
        pfds.push(libc::pollfd {
            fd: gps_srv.raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    // SAFETY: `pfds` is a valid mutable slice of `libc::pollfd` structs with length `pfds.len()`,
    // and every fd inside was obtained from a live socket or interactive fd still open across the call.
    let rc = unsafe {
        libc::poll(
            pfds.as_mut_ptr(),
            pfds.len() as libc::nfds_t,
            timeout_ms.min(libc::c_int::MAX as u64) as libc::c_int,
        )
    };
    if rc > 0
        && let Some(idx) = interactive_idx
    {
        driver.read_interactive_if_ready(pfds[idx].revents);
    }
}

pub(crate) fn run_sim_loop(
    cfg: &EnvConfig,
    mut driver: SimDriver,
    stop: &AtomicBool,
    dump_diag: &AtomicBool,
) -> Result<SimRunStats, String> {
    ensure_run_dir(&cfg.run_dir)
        .map_err(|e| format!("failed to prepare run_dir {}: {e}", cfg.run_dir.display()))?;
    let mut control = ControlServer::bind(&cfg.control_sock)
        .map_err(|e| format_sim_bind_error("control.sock", &cfg.control_sock, &e))?;
    let hid = SimHidDgram::bind(&cfg.hid_sock)
        .map_err(|e| format_sim_bind_error("hid.sock", &cfg.hid_sock, &e))?;
    let mut gps = match GpsDgramServer::bind(&cfg.gps_sock) {
        Ok(g) => Some(g),
        Err(e) => {
            cprx_err!(
                "SIM_GPS_BIND_WARN: {}",
                format_sim_bind_error("gps.sock", &cfg.gps_sock, &e)
            );
            None
        }
    };

    cprx_life!(
        "SIM_START",
        "control={} hid={} auto_attach={}",
        cfg.control_sock.display(),
        cfg.hid_sock.display(),
        cfg.sim.auto_attach
    );

    let mut state = SimState::new(cfg);
    let mut pending: Option<PendingStep> = None;
    let mut auto_attach = AutoAttachTimer::new(cfg.sim.auto_attach);
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(12);
    let mut quit_requested = false;

    while !stop.load(Ordering::Acquire) && !quit_requested {
        if dump_diag.swap(false, Ordering::SeqCst) {
            log::dump_flight_recorder_to_stderr(0, 0);
        }

        state.drain_hid_datagrams(hid.sock());
        if let Some(ref mut gps_srv) = gps {
            for raw in gps_srv.drain_datagrams(32) {
                state.handle_gps_datagram(&raw, Instant::now());
            }
        }

        for cmd in control.poll_commands() {
            state.handle_ipc_command(&mut control, cmd);
        }
        let accepted = control.accept_pending(log::mono_ms(), || state.initial_control_events());
        auto_attach.on_clients_accepted(accepted, state.is_connected());
        auto_attach.poll_fire(&mut state, &mut control);

        poll_pending_step(&mut pending, control.client_count())?;
        quit_requested =
            drain_driver_actions(&mut driver, &mut state, &mut control, &mut pending, stop);
        if quit_requested || stop.load(Ordering::Acquire) {
            break;
        }

        let timeout_ms = compute_poll_timeout_ms(&auto_attach, &pending);
        poll_sim_fds(&mut pfds, &mut driver, &control, &hid, &gps, timeout_ms);
    }

    Ok(state.finish_shutdown())
}

pub fn run_sim(cfg: &EnvConfig, stop: &AtomicBool, dump_diag: &AtomicBool) -> ExitCode {
    let driver = if let Some(ref script_path) = cfg.sim.script {
        let src = match fs::read_to_string(script_path) {
            Ok(s) => s,
            Err(e) => {
                cprx_err!("Failed to read --sim-script {}: {e}", script_path.display());
                return ExitCode::FAILURE;
            }
        };
        match parse_sim_script(&src) {
            Ok(actions) => SimDriver::Script(VecDeque::from(actions)),
            Err((line, msg)) => {
                cprx_err!(
                    "Invalid --sim-script {} line {line}: {msg}",
                    script_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        SimDriver::interactive_fd(libc::STDIN_FILENO)
    };

    match run_sim_loop(cfg, driver, stop, dump_diag) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            cprx_err!("Simulator error: {e}");
            ExitCode::FAILURE
        }
    }
}
