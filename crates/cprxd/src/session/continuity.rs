// SPDX-License-Identifier: GPL-3.0-or-later
//! Event-driven Control NDJSON IPC server (`control.sock`) and command dispatcher.

use super::hid_sink::dispatch_continuity_hid;
use super::{DEFAULT_PAIRING_MODE_TIMEOUT, SharedRuntimeState, format_mode_change_request_summary};
use crate::ipc::{
    ContinuityCommand, ContinuityEvent, ControlServer, Entity, GpsDgramServer, ModeTransferType,
    ResourceConstraint, SpeechMode,
};
use crate::log;
use crate::{cprx_err, cprx_info, cprx_life};
use cprx_hap::store::is_read_only_fs_error;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::events::EventPriority;
use cprx_rtsp::server::build_change_modes_plist;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(super) fn handle_continuity_command(state: &Arc<SharedRuntimeState>, cmd: ContinuityCommand) {
    match cmd {
        ContinuityCommand::SetNightMode { enabled } => {
            state.night_mode.store(enabled, Ordering::SeqCst);
            if let Some(tx) = state.session_ctl.event_sender()
                && !tx.send_night_mode(enabled)
            {
                cprx_err!("SET_NIGHT_MODE_DROP: reverse event channel closed enabled={enabled}");
            }
            state
                .continuity_out
                .push(ContinuityEvent::NightModeAck { enabled });
        }
        ContinuityCommand::ChangeModes { request } => {
            let Some(tx) = state.session_ctl.event_sender() else {
                cprx_life!("CHANGE_MODES_IGNORED", "reason=no_active_session");
                return;
            };
            let map_tr = |tr: crate::ipc::ResourceTransfer| -> (u8, u16, u16) {
                let tt = match (tr.transfer, tr.entity) {
                    (ModeTransferType::Take, Entity::Controller) => 2, // Untake
                    (ModeTransferType::Take, Entity::Accessory) => 1,  // Take
                    (ModeTransferType::Borrow, _) => 3,
                    (ModeTransferType::Unborrow, _) => 4,
                };
                let map_c = |c: Option<ResourceConstraint>| match c {
                    Some(ResourceConstraint::Never) => 1000,
                    Some(ResourceConstraint::UserInitiated) => 500,
                    _ => 100,
                };
                (tt, map_c(tr.take_constraint), map_c(tr.borrow_constraint))
            };
            let map_ent = |e: Option<Entity>| match e {
                None => 0,
                Some(Entity::Controller) => 1,
                Some(Entity::Accessory) => 2,
            };
            let summary = format_mode_change_request_summary(&request);
            let screen = request.screen.map(map_tr);
            if matches!(screen, Some((1 | 3, _, _))) {
                // Host taking or borrowing MainScreen (e.g. Home/Settings or Reverse camera)
                // -> expect clean Screen TCP EOF right alongside RTSP TEARDOWN streams:[110].
                state.mark_screen_expect_teardown();
            }
            let audio = request.main_audio.map(map_tr);
            let tbt = request.turn_by_turn.map(map_ent);
            let call = request.phone_call.map(map_ent);
            let speech = request.speech.map(|opt| match opt {
                None => (0u8, -1i8),
                Some(s) => (
                    map_ent(Some(s.entity)),
                    match s.mode {
                        SpeechMode::Speaking => 1,
                        SpeechMode::Recognizing => 2,
                    },
                ),
            });
            let pl = build_change_modes_plist(screen, audio, tbt, call, speech);
            cprx_life!("CHANGE_MODES_TX", "dir=host {summary}");
            if !tx.send_command("changeModes", pl, EventPriority::Control) {
                cprx_err!("CHANGE_MODES_DROP: reverse event channel closed {summary}");
            }
        }
        ContinuityCommand::RequestUi { url } => match state.session_ctl.event_sender() {
            Some(tx) => {
                if !tx.send_request_ui(&url) {
                    cprx_err!(
                        "REQUEST_UI_DROP: reverse event channel closed url_len={}",
                        url.len()
                    );
                }
            }
            None => {
                cprx_life!(
                    "REQUEST_UI_IGNORED",
                    "reason=no_active_session url_len={}",
                    url.len()
                );
            }
        },
        ContinuityCommand::RequestKeyframe => {
            state.request_keyframe();
        }
        ContinuityCommand::SendHid { action } => {
            dispatch_continuity_hid(
                state.session_ctl.event_sender(),
                &state.hid_pulses,
                action,
                state.cfg.soft_home_xy,
                state.cfg.hid_mt,
            );
        }
        ContinuityCommand::SetOemIcons { label, icons } => {
            state.apply_oem_icons_from_ipc(label, icons);
        }
        ContinuityCommand::SendLocation { nmea_sentences, .. } => {
            state.forward_nmea_sentences("ipc", &nmea_sentences);
        }
        ContinuityCommand::SetNavGain { gain_db } => {
            if let Ok(mut g) = state.nav_gain_db.lock() {
                *g = gain_db;
            }
            if let Some(m) = state.audio_mixer() {
                m.set_nav_gain_db(gain_db);
            }
            cprx_info!("SetNavGain gain_db={gain_db:.1}");
        }
        ContinuityCommand::SetNavSplit { enabled, hold } => {
            if let Ok(mut g) = state.nav_split.lock() {
                *g = (enabled, enabled && hold);
            }
            if let Some(m) = state.audio_mixer() {
                m.set_nav_split(enabled, hold);
            }
            cprx_life!("SET_NAV_SPLIT", "enabled={enabled} hold={hold}");
        }
        ContinuityCommand::SetAudioOutputReady { ready } => {
            state.set_audio_output_ready(ready);
        }
        ContinuityCommand::DisconnectSession {
            clear_bt_last: clear_flag,
            bt_mac,
        } => {
            // Record the disconnected peer's BT MAC, HAP controller_id, and live peer IP BEFORE
            // tearing down the session so a subsequent `ConnectSession(Phone B)` cannot be hijacked
            // by Phone A still associated on Wi-Fi (even when DisconnectSession arrived with bt_mac=None).
            let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
            let active_peer = state.active_session_peer();
            let active_cid = active_peer.as_ref().map(|(cid, _)| cid.clone());
            let active_ip = active_peer.as_ref().map(|(_, ip)| *ip);
            let mapped_cid = norm_mac
                .as_deref()
                .and_then(|m| state.lookup_controller_for_mac(m));
            let mapped_mac = active_cid
                .as_deref()
                .and_then(|cid| state.lookup_mac_for_controller(cid));
            let eff_mac = norm_mac.or(mapped_mac);
            let eff_cid = mapped_cid.or(active_cid);
            let was_wifi_active = state.session_ctl.is_active();
            let in_pairing = state.policy.on_disconnect_session(
                Instant::now(),
                eff_mac.clone(),
                eff_cid,
                active_ip,
                was_wifi_active,
            );
            cprx_life!(
                "DISCONNECT_SESSION",
                "reason=ipc_command clear_bt_last={clear_flag} bt_mac={bt_mac:?} pairing_window={in_pairing}"
            );
            state.clear_ctrl_inviter_peers();
            state.send_mdns_goodbye();
            if clear_flag
                && let Ok(mut s) = state.store.lock()
                && let Err(e) = s.clear_last_bt_mac()
                && !is_read_only_fs_error(&e)
            {
                cprx_err!("DisconnectSession clear_last_bt_mac failed: {e}");
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.defer_paging(Duration::from_secs(2));
                if let Some(target_mac) = eff_mac {
                    ctl.request_disconnect(Some(target_mac), clear_flag);
                } else if !(in_pairing || was_wifi_active) {
                    ctl.request_disconnect(None, clear_flag);
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = (bt_mac, eff_mac);
            state.session_ctl.disconnect_active();
            state.clear_carplay_incoming();
            state.restore_bt_coex("disconnect_cmd");
        }
        ContinuityCommand::ConnectSession { bt_mac } => {
            cprx_life!("CONNECT_SESSION", "bt_mac={bt_mac:?}");
            let norm_target = bt_mac.as_deref().and_then(normalize_mac);
            let mapped_cid = norm_target
                .as_deref()
                .and_then(|m| state.lookup_controller_for_mac(m));
            if let Some(wifi_priority) = state.policy.begin_connect(
                Instant::now(),
                norm_target.as_deref(),
                mapped_cid.as_deref(),
                &state.stop,
            ) {
                state.emit_radio_priority(wifi_priority);
            }
            if norm_target.is_some() {
                // Evict cached peers from any previously connected phone so we never waste 2 s
                // inviting a dead or non-target phone during a multi-phone switch.
                state.clear_ctrl_inviter_peers();
                state.clear_mdns_peer_cache();
            }
            state.clear_ctrl_inviter_pause();
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.trigger_connect(norm_target);
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = norm_target;
            #[cfg(target_os = "linux")]
            if !state.session_ctl.is_active() {
                state.boost_mdns_discovery();
            }
        }
        ContinuityCommand::SetPairingMode { active } => {
            state.set_pairing_mode_for(active, DEFAULT_PAIRING_MODE_TIMEOUT);
        }
        ContinuityCommand::ForgetDevice {
            bt_mac,
            controller_id,
        } => {
            let active_peer = state.active_session_peer();
            state.clear_ctrl_inviter_peers();
            state.send_mdns_goodbye();

            let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
            let outcome = state.store.lock().ok().and_then(|mut s| {
                s.sync_from_disk();
                match s.forget_peer(bt_mac.as_deref(), controller_id.as_deref()) {
                    Ok(out) => Some(out),
                    Err(e) => {
                        cprx_err!("ForgetDevice PairingStore update failed: {e}");
                        None
                    }
                }
            });
            let (removed, removed_cid, matched, remaining_controllers, eff_mac) = match outcome {
                Some(out) => (
                    out.removed_controller,
                    out.removed_controller_id,
                    out.matched.as_str(),
                    out.remaining_controllers,
                    out.resolved_bt_mac.or(norm_mac),
                ),
                None => (
                    false,
                    None,
                    "error",
                    state.store.lock().map(|s| s.paired_count()).unwrap_or(0),
                    norm_mac,
                ),
            };
            if let Ok(mut g) = state.last_bt_peer_mac.lock()
                && (eff_mac.is_none() || g.as_ref().map(|(m, _)| m.as_str()) == eff_mac.as_deref())
            {
                *g = None;
            }
            if removed && let Ok(mut c) = state.info_cache.lock() {
                *c = None;
            }

            let active_matches_forget = active_peer.as_ref().is_some_and(|(ac, _)| {
                removed_cid.as_deref() == Some(ac.as_str())
                    || controller_id.as_deref() == Some(ac.as_str())
                    || remaining_controllers == 0
            });
            let forgotten_ip = if active_matches_forget {
                active_peer.as_ref().map(|(_, ip)| *ip)
            } else {
                None
            };
            state.policy.on_forget_device(
                Instant::now(),
                eff_mac.clone(),
                removed_cid.or_else(|| controller_id.clone()),
                forgotten_ip,
                remaining_controllers,
                state.session_ctl.is_active(),
            );

            cprx_life!(
                "FORGET_DEVICE",
                "bt_mac={bt_mac:?} controller_id={controller_id:?} hap_removed={removed} matched={matched} remaining_controllers={remaining_controllers}"
            );

            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                if remaining_controllers == 0 {
                    ctl.reset_for_cleared_pairings(eff_mac);
                } else {
                    ctl.defer_paging(Duration::from_secs(2));
                    ctl.request_disconnect(eff_mac, true);
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = eff_mac;
            if remaining_controllers == 0 {
                state.pause_ctrl_inviter(Duration::from_secs(3));
            }
            state.session_ctl.disconnect_active();
            state.clear_carplay_incoming();
            state.restore_bt_coex("forget_device");
        }
        ContinuityCommand::ClearPairings => {
            cprx_life!("CLEAR_PAIRINGS", "reason=ipc_command");
            state
                .policy
                .on_clear_pairings(state.session_ctl.is_active());
            state.clear_ctrl_inviter_peers();
            state.pause_ctrl_inviter(Duration::from_secs(3));
            state.send_mdns_goodbye();
            state.clear_carplay_incoming();
            if let Ok(mut g) = state.last_bt_peer_mac.lock() {
                *g = None;
            }
            if let Ok(mut s) = state.store.lock()
                && let Err(e) = s.clear_all_pairings()
            {
                cprx_err!("ClearPairings clear_all_pairings failed: {e}");
            }
            if let Ok(mut c) = state.info_cache.lock() {
                *c = None;
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.reset_for_cleared_pairings(None);
            }
            state.session_ctl.disconnect_active();
            state.restore_bt_coex("clear_pairings");
        }
        ContinuityCommand::DumpDiag => {
            state.dump_diag(true);
        }
    }
}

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

                pfds.clear();
                if let Some(ref w) = wake {
                    pfds.push(libc::pollfd {
                        fd: w.read_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
                if let Some(ref srv) = server {
                    srv.collect_poll_fds(&mut pfds);
                }
                if let Some(ref gps) = gps_server {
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
                    let _ = unsafe {
                        libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms)
                    };
                }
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
