// SPDX-License-Identifier: GPL-3.0-or-later
//! Event-driven Control NDJSON IPC server (`control.sock`) loop and clean shutdown flushing.

use super::SharedRuntimeState;
use crate::ipc::{ContinuityEvent, ControlServer, GpsDgramServer};
use crate::log;
use crate::{cprx_err, cprx_info, cprx_life};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn accept_control_clients(
    srv: &mut ControlServer,
    state: &SharedRuntimeState,
    last_sent_wifi_priority: &mut bool,
) {
    // Only latch `last_sent_wifi_priority = true` (never clear to false) so an already-connected
    // peer that observed `true` stays tracked until a broadcast `false` reaches every client.
    let mut sent_initial_wifi_priority = false;
    let accepted = srv.accept_pending(log::mono_ms(), || {
        let initial = state.initial_control_events();
        if initial.iter().any(|ev| {
            matches!(
                ev,
                ContinuityEvent::RadioPriority {
                    wifi_priority: true
                }
            )
        }) {
            sent_initial_wifi_priority = true;
        }
        initial
    });
    if accepted > 0 {
        if sent_initial_wifi_priority {
            *last_sent_wifi_priority = true;
        }
        cprx_info!(
            "Control Unix IPC client connected (count={})",
            srv.client_count()
        );
    }
}

fn flush_control_events(
    srv: &mut ControlServer,
    events: Vec<ContinuityEvent>,
    last_sent_wifi_priority: &mut bool,
) {
    for ev in events {
        if let ContinuityEvent::RadioPriority { wifi_priority } = ev {
            *last_sent_wifi_priority = wifi_priority;
        }
        srv.broadcast_event(log::mono_ms(), &ev);
    }
}

fn poll_control_fds(
    pfds: &mut Vec<libc::pollfd>,
    wake: Option<&cprx_hid::wake::WakeNotifier>,
    server: Option<&ControlServer>,
    gps_server: Option<&GpsDgramServer>,
    timeout_ms: libc::c_int,
) {
    pfds.clear();
    if let Some(w) = wake {
        pfds.push(libc::pollfd {
            fd: w.read_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    if let Some(srv) = server {
        srv.collect_poll_fds(pfds);
    }
    if let Some(gps) = gps_server {
        pfds.push(libc::pollfd {
            fd: gps.raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
    }
    if pfds.is_empty() {
        thread::sleep(Duration::from_millis(timeout_ms.min(100) as u64));
    } else {
        // SAFETY: `pfds` contains valid open file descriptors for the duration of `poll(2)`.
        let _ = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    }
}

/// Spawns the event-driven Control NDJSON IPC server thread (`cprxd` binds `/run/cprxd/control.sock`
/// `0660`), blocking in `poll(2)` over `[outbox_wake_fd, listener_fd, client_fds...]` for sub-ms
/// command/event dispatch, session deadline timers, and zero idle polling wakeups.
pub fn spawn_continuity_loop(
    state: Arc<SharedRuntimeState>,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("cprx-control".into())
        .spawn(move || {
            let ctl_path = &state.cfg.control_sock;
            let mut server = ControlServer::bind(ctl_path)
                .inspect(|_| cprx_life!("CONTROL_LISTENING", "path={}", ctl_path.display()))
                .inspect_err(|e| {
                    cprx_err!("Control IPC bind failed on {}: {e}", ctl_path.display())
                })
                .ok();
            let gps_path = &state.cfg.gps_sock;
            let mut gps_server = GpsDgramServer::bind(gps_path)
                .inspect(|_| cprx_life!("GPS_LISTENING", "unix={}", gps_path.display()))
                .inspect_err(|e| {
                    cprx_err!("GPS datagram bind failed on {}: {e}", gps_path.display());
                })
                .ok();

            let wake = state.continuity_out.wake_notifier();
            let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(12);
            // Tracks whether any connected client has received `RadioPriority { wifi_priority: true }`
            // without a subsequent broadcast `RadioPriority { wifi_priority: false }`.
            let mut last_sent_wifi_priority = false;

            while !stop.load(Ordering::Acquire) {
                // Drain wake fd strictly BEFORE checking inbound sockets, timers, & outbound queue
                // so any concurrent outbox push, timer arm, or shutdown leaves wake fd readable.
                if let Some(ref w) = wake {
                    w.drain();
                }

                // 0. Drain raw NMEA-0183 datagrams from /run/cprxd/gps.sock (non-blocking, bounded).
                if let Some(ref mut gps) = gps_server {
                    for raw in gps.drain_datagrams(32) {
                        state.handle_gps_datagram(&raw);
                    }
                }

                // 1. Poll inbound commands first: immediately reaps disconnected peers and ensures
                //    synchronous replies such as NightModeAck / DumpDiag flush in the same tick.
                if let Some(ref mut srv) = server {
                    for cmd in srv.poll_commands() {
                        state.handle_continuity_command(cmd);
                    }
                }

                // 1b. Service due session deadlines before flushing outbound events.
                state.poll_session_timers(Instant::now());

                // 2. Accept pending connections lazily (zero allocs/locks when no peer is pending)
                if let Some(ref mut srv) = server {
                    accept_control_clients(srv, &state, &mut last_sent_wifi_priority);
                }

                // 3. Flush outbound Control events to all connected Unix clients
                let events = state.continuity_out.drain_all();
                if let Some(ref mut srv) = server {
                    flush_control_events(srv, events, &mut last_sent_wifi_priority);
                }

                if stop.load(Ordering::Acquire) {
                    break;
                }
                if !state.continuity_out.is_empty() {
                    continue;
                }
                let Some(timeout_ms) =
                    state.control_poll_timeout_ms(Instant::now(), wake.is_some())
                else {
                    continue;
                };

                poll_control_fds(
                    &mut pfds,
                    wake.as_deref(),
                    server.as_ref(),
                    gps_server.as_ref(),
                    timeout_ms,
                );
            }

            // Guarantee final RadioPriority(false) and any queued shutdown events flush before
            // control.sock closes — even if this loop woke immediately on stop=true OR another
            // thread won `bt_coex.restore_unconditional()` and was preempted before pushing
            // `RadioPriority(false)` to `continuity_out`.
            state.restore_bt_coex("shutdown");
            if let Some(ref mut srv) = server {
                flush_control_events(
                    srv,
                    state.continuity_out.drain_all(),
                    &mut last_sent_wifi_priority,
                );
                if last_sent_wifi_priority {
                    srv.broadcast_event(
                        log::mono_ms(),
                        &ContinuityEvent::RadioPriority {
                            wifi_priority: false,
                        },
                    );
                }
            }
        })
        .inspect_err(|e| cprx_err!("spawn cprx-control thread failed: {e}"))
        .ok()
}
