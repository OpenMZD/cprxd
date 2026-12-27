// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus manager thread entry point, adapter readiness wait, and bounded reconnect loop.

use super::control::BluezControl;
use super::dbus_ops::{
    bluez_has_owner, probe_and_configure_adapter, register_bluez_profiles, set_adapter_bool,
};
use super::disconnect::dispatch_async_disconnect;
use super::handlers::{
    register_method_call_handler, register_owner_watcher, register_properties_watcher,
};
use super::pager::maybe_launch_page_attempt;
use super::policy::AdapterPairingTracker;
use super::shared::{BluezConfig, BluezShared, BtStatusEvent};
use super::{
    HCI_WAIT_WARN_INITIAL, HCI_WAIT_WARN_INTERVAL, dbus_connect_retry_interval,
    late_bluez_suppress_wait_or_page,
};
use crate::bt_cache::parse_mac;
use cprx_mfi::MfiProvider;
use dbus::blocking::Connection;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use super::rfcomm::run_direct_rfcomm_boot_fast_path;

/// Starts the Direct-RFCOMM cold-boot fast path AND the BlueZ D-Bus manager thread
/// (profile + EIR + SSP agent + bounded reconnect pager, tolerant of deferred D-Bus startup).
pub fn spawn_bluez_manager<F>(
    cfg: BluezConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    on_status: F,
) -> BluezControl
where
    F: Fn(BtStatusEvent) + Send + Sync + 'static,
{
    let shared = BluezShared::new(cfg, mfi, stop, Arc::new(on_status));
    let control = BluezControl::new(Arc::clone(&shared));

    // Kick off zero-D-Bus Direct-RFCOMM fast connect FIRST (fires within ~5–15 ms of DAEMON_START
    // when `bt-last.txt` + `bt-rfcomm-channels.txt` + BlueZ `[LinkKey]` are present).
    #[cfg(target_os = "linux")]
    {
        let shared_direct = Arc::clone(&shared);
        if let Err(e) = thread::Builder::new()
            .name("cprx-bt-direct".into())
            .spawn(move || run_direct_rfcomm_boot_fast_path(shared_direct))
        {
            shared.emit(BtStatusEvent::Error(format!(
                "spawn cprx-bt-direct thread failed: {e}"
            )));
        }
    }

    let shared_loop = Arc::clone(&shared);
    if let Err(e) = thread::Builder::new()
        .name("cprx-bluez".into())
        .spawn(move || run_bluez_loop(shared_loop))
    {
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-bluez thread failed: {e}"
        )));
    }

    control
}

fn connect_system_dbus(stop: &AtomicBool) -> Option<Connection> {
    // Gracefully tolerate deferred `dbus-daemon` startup: poll every 25 ms during the initial
    // 10 s window, then step down to calm 200 ms backoff with zero spam or crash.
    let wait_start = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        match Connection::new_system() {
            Ok(c) => return Some(c),
            Err(_) => thread::sleep(dbus_connect_retry_interval(wait_start.elapsed())),
        }
    }
}

fn wait_for_adapter_ready(
    conn: &Connection,
    adapter_path: &str,
    shared: &BluezShared,
) -> Option<(String, bool, bool)> {
    let wait_start = Instant::now();
    let mut next_hci_warn_at = wait_start + HCI_WAIT_WARN_INITIAL;
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            return None;
        }
        let bluez_online = bluez_has_owner(conn);
        if bluez_online
            && let Some(found) = probe_and_configure_adapter(
                conn,
                adapter_path,
                &shared.cfg,
                shared.wifi_carplay_active.load(Ordering::Relaxed),
                shared.on_status.as_ref(),
            )
        {
            return Some(found);
        }
        let now = Instant::now();
        if now >= next_hci_warn_at {
            let paused = shared
                .pause_paging
                .lock()
                .map(|p| p.is_paused(now))
                .unwrap_or(false);
            if !late_bluez_suppress_wait_or_page(
                shared.wifi_carplay_active.load(Ordering::Relaxed),
                paused,
            ) {
                shared.emit(BtStatusEvent::WaitingHci {
                    hci: shared.cfg.hci.clone(),
                    elapsed_s: wait_start.elapsed().as_secs(),
                    bluez_online,
                });
            }
            next_hci_warn_at = now + HCI_WAIT_WARN_INTERVAL;
        }
        thread::sleep(dbus_connect_retry_interval(wait_start.elapsed()));
    }
}

struct LoopTickState {
    completed_rereg_seq: u32,
    prev_wifi_active: bool,
    prev_explicit_pairing: bool,
    next_rereg_try: Instant,
    rereg_wait_start: Option<Instant>,
    next_rereg_warn_at: Option<Instant>,
    first_loop_iter: bool,
}

impl LoopTickState {
    fn new(initial_wifi_active: bool, initial_rereg_seq: u32) -> Self {
        Self {
            completed_rereg_seq: initial_rereg_seq,
            prev_wifi_active: initial_wifi_active,
            prev_explicit_pairing: false,
            next_rereg_try: Instant::now(),
            rereg_wait_start: None,
            next_rereg_warn_at: None,
            first_loop_iter: true,
        }
    }

    fn next_process_timeout(&mut self) -> Duration {
        // Skip the initial 20 ms block on iteration #0 so cold-boot paging fires immediately
        // if direct-RFCOMM did not already connect.
        if self.first_loop_iter {
            self.first_loop_iter = false;
            Duration::ZERO
        } else {
            Duration::from_millis(20)
        }
    }

    fn maybe_reregister(
        &mut self,
        conn: &Connection,
        adapter_path: &str,
        shared: &BluezShared,
        pairing_tracker: &Mutex<AdapterPairingTracker>,
        rereg_seq: &AtomicU32,
        now: Instant,
    ) {
        let target_rereg_seq = rereg_seq.load(Ordering::Acquire);
        if target_rereg_seq == self.completed_rereg_seq || now < self.next_rereg_try {
            return;
        }
        let online_now = bluez_has_owner(conn);
        if online_now
            && let Some((new_mac, new_disc, new_pair)) = probe_and_configure_adapter(
                conn,
                adapter_path,
                &shared.cfg,
                shared.wifi_carplay_active.load(Ordering::Relaxed),
                shared.on_status.as_ref(),
            )
        {
            if let Ok(mut g) = shared.adapter_mac_state.lock() {
                *g = (new_mac.clone(), parse_mac(&new_mac).unwrap_or([0u8; 6]));
            }
            if !shared.cfg.manage_discoverable
                && let Ok(mut tr) = pairing_tracker.lock()
                && let Some(active) = tr.update(Some(new_disc), Some(new_pair))
            {
                shared.emit(BtStatusEvent::AdapterPairingWindow { active });
            }
            if register_bluez_profiles(conn, &shared.cfg, shared.on_status.as_ref()) {
                shared.emit(BtStatusEvent::ProfilesReady);
                shared.emit(BtStatusEvent::HciReady {
                    adapter_mac: new_mac,
                });
                if let Ok(mut pg) = shared.pager.lock() {
                    pg.reset_and_arm(now, Duration::from_millis(300));
                }
                self.completed_rereg_seq = target_rereg_seq;
                self.rereg_wait_start = None;
                self.next_rereg_warn_at = None;
            } else {
                self.next_rereg_try = now + Duration::from_millis(250);
            }
        } else {
            let started = *self.rereg_wait_start.get_or_insert(now);
            let warn_at = *self
                .next_rereg_warn_at
                .get_or_insert(started + HCI_WAIT_WARN_INITIAL);
            if now >= warn_at {
                shared.emit(BtStatusEvent::WaitingHci {
                    hci: shared.cfg.hci.clone(),
                    elapsed_s: started.elapsed().as_secs(),
                    bluez_online: online_now,
                });
                self.next_rereg_warn_at = Some(now + HCI_WAIT_WARN_INTERVAL);
            }
            self.next_rereg_try = now + Duration::from_millis(200);
        }
    }

    fn sync_adapter_modes(
        &mut self,
        conn: &Connection,
        adapter_path: &str,
        shared: &BluezShared,
        bluez_ready: bool,
        pairing_now: bool,
    ) {
        if pairing_now != self.prev_explicit_pairing {
            self.prev_explicit_pairing = pairing_now;
            if shared.cfg.manage_discoverable && bluez_ready {
                let adapter_proxy =
                    conn.with_proxy("org.bluez", adapter_path, Duration::from_secs(1));
                set_adapter_bool(&adapter_proxy, "Pairable", true, shared.on_status.as_ref());
                set_adapter_bool(
                    &adapter_proxy,
                    "Discoverable",
                    pairing_now || !shared.wifi_carplay_active.load(Ordering::Relaxed),
                    shared.on_status.as_ref(),
                );
            }
        }

        let wifi_now = shared.wifi_carplay_active.load(Ordering::Relaxed);
        let disable_bt_edge = shared.disable_bt_for_session.swap(false, Ordering::SeqCst);
        if wifi_now != self.prev_wifi_active || disable_bt_edge {
            let wifi_changed = wifi_now != self.prev_wifi_active;
            self.prev_wifi_active = wifi_now;
            if shared.cfg.manage_discoverable && bluez_ready {
                let adapter_proxy =
                    conn.with_proxy("org.bluez", adapter_path, Duration::from_secs(1));
                // Drop BT inquiry/page scan while Wi-Fi CarPlay is live (and explicitly on
                // iOS `disableBluetooth`) to preserve 2.4 GHz airtime; restore on session end.
                set_adapter_bool(
                    &adapter_proxy,
                    "Discoverable",
                    !wifi_now,
                    shared.on_status.as_ref(),
                );
                set_adapter_bool(
                    &adapter_proxy,
                    "Pairable",
                    !wifi_now,
                    shared.on_status.as_ref(),
                );
            }
            if wifi_changed
                && !wifi_now
                && let Ok(mut pg) = shared.pager.lock()
            {
                pg.reset_and_arm(Instant::now(), Duration::from_millis(300));
            }
        }
    }
}

fn drain_disconnect_requests(shared: &Arc<BluezShared>) {
    let pending_disc = shared.disconnect_req.lock().ok().and_then(|mut g| g.take());
    if let Some((target_mac_opt, clear_cache)) = pending_disc {
        let target_mac = shared.resolve_target_mac(target_mac_opt);
        if clear_cache && let Ok(mut g) = shared.last_connected_mac.lock() {
            *g = None;
        }
        if let Some(mac) = target_mac {
            dispatch_async_disconnect(shared, mac);
        }
    }
}

fn run_bluez_loop(shared: Arc<BluezShared>) {
    let Some(conn) = connect_system_dbus(&shared.stop) else {
        return;
    };
    let adapter_path = format!("/org/bluez/{}", shared.cfg.hci);
    let Some((initial_mac, init_disc, init_pair)) =
        wait_for_adapter_ready(&conn, &adapter_path, &shared)
    else {
        return;
    };

    let pairing_tracker = Arc::new(Mutex::new(AdapterPairingTracker::new(init_disc, init_pair)));
    if !shared.cfg.manage_discoverable && init_disc {
        shared.emit(BtStatusEvent::AdapterPairingWindow { active: true });
    }
    if let Ok(mut g) = shared.adapter_mac_state.lock() {
        *g = (
            initial_mac.clone(),
            parse_mac(&initial_mac).unwrap_or([0u8; 6]),
        );
    }
    shared.bluez_online.store(true, Ordering::SeqCst);
    let rereg_seq = Arc::new(AtomicU32::new(0));

    register_owner_watcher(&conn, &shared, &rereg_seq);
    register_properties_watcher(&conn, &shared, &adapter_path, &pairing_tracker);
    register_method_call_handler(&conn, &shared, &pairing_tracker);

    let initial_rereg_seq = rereg_seq.load(Ordering::Acquire);
    if register_bluez_profiles(&conn, &shared.cfg, shared.on_status.as_ref()) {
        shared.emit(BtStatusEvent::ProfilesReady);
        shared.emit(BtStatusEvent::HciReady {
            adapter_mac: initial_mac,
        });
    } else {
        rereg_seq.fetch_add(1, Ordering::SeqCst);
    }

    let mut tick = LoopTickState::new(
        shared.wifi_carplay_active.load(Ordering::Relaxed),
        initial_rereg_seq,
    );
    while !shared.stop.load(Ordering::Relaxed) {
        let _ = conn.process(tick.next_process_timeout());
        let now = Instant::now();
        tick.maybe_reregister(
            &conn,
            &adapter_path,
            &shared,
            &pairing_tracker,
            &rereg_seq,
            now,
        );
        let bluez_ready = shared.bluez_online.load(Ordering::Relaxed)
            && rereg_seq.load(Ordering::Acquire) == tick.completed_rereg_seq;
        let pairing_now = shared
            .hold
            .lock()
            .map(|h| h.is_explicit_pairing_active(now))
            .unwrap_or(false);
        tick.sync_adapter_modes(&conn, &adapter_path, &shared, bluez_ready, pairing_now);
        drain_disconnect_requests(&shared);
        maybe_launch_page_attempt(&shared, &pairing_tracker, bluez_ready, pairing_now);
    }
}
