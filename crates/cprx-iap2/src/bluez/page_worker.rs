// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus outbound page launcher and `cprx-bt-page` worker thread.

use super::dbus_ops::{IAP2_PHONE_UUID, mac_to_device_path};
use super::pager::{PageAttemptOutcome, classify_dbus_page_error, collect_paging_candidates};
use super::policy::AdapterPairingTracker;
#[cfg(target_os = "linux")]
use super::rfcomm::try_direct_rfcomm_page;
use super::shared::{BluezShared, BtStatusEvent, PageInFlightGuard};
use crate::bt_cache::list_bonded_peers;
use dbus::blocking::Connection;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Evaluates paging gates and spawns one bounded outbound page worker (`cprx-bt-page`) when due.
pub(super) fn maybe_launch_page_attempt(
    shared: &Arc<BluezShared>,
    pairing_tracker: &Mutex<AdapterPairingTracker>,
    bluez_ready: bool,
    pairing_now: bool,
) {
    let wifi_now = shared.wifi_carplay_active.load(Ordering::Relaxed);
    let now = Instant::now();
    let (ready_to_page, pager_event_triggered) = shared
        .pager
        .lock()
        .map(|pg| (pg.is_due(now), pg.is_event_triggered()))
        .unwrap_or((false, false));
    let paging_paused = shared
        .pause_paging
        .lock()
        .map(|p| p.is_paused(now))
        .unwrap_or(false);
    let hold_active = shared.cfg.policy.is_paging_suppressed(now);
    let disc_suppress = pairing_now
        || pairing_tracker
            .lock()
            .map(|t| t.is_discoverable())
            .unwrap_or(false);
    let allow_page = !paging_paused && !hold_active && (pager_event_triggered || !disc_suppress);

    if !(bluez_ready
        && !wifi_now
        && allow_page
        && !shared.active_rfcomm.load(Ordering::Relaxed)
        && !shared.page_in_flight.load(Ordering::Relaxed)
        && ready_to_page)
    {
        return;
    }

    let adapter_mac = shared
        .adapter_mac_state
        .lock()
        .map(|g| g.0.clone())
        .unwrap_or_default();
    let last_conn_opt = shared
        .last_connected_mac
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let bt_last_opt = shared.cfg.peer_cache.last_bt_mac();
    let bonded = list_bonded_peers(&shared.cfg.bt_lib_dir, &adapter_mac);
    let raw_candidates = collect_paging_candidates(
        &adapter_mac,
        last_conn_opt.as_deref(),
        bt_last_opt.as_deref(),
        shared.cfg.explicit_bt_mac.as_deref(),
        &bonded,
    );
    let candidates = shared
        .cfg
        .policy
        .filter_paging_candidates(raw_candidates, now);

    let Some(page_guard) = shared.try_claim_page_in_flight() else {
        return;
    };
    let target_and_gen = shared.pager.lock().ok().and_then(|mut pg| {
        if let Some(mac) = pg.pick_candidate(&candidates).map(str::to_string) {
            let launched_gen = pg.begin_attempt_for(&mac);
            Some((mac, launched_gen))
        } else {
            // Zero bonded candidates -> re-check calmly without consuming budget.
            pg.defer_at_least(now, Duration::from_millis(500));
            None
        }
    });
    let Some((peer_mac, launched_gen)) = target_and_gen else {
        return;
    };
    shared.emit(BtStatusEvent::PageSent {
        peer_mac: peer_mac.clone(),
    });

    let shared_w = Arc::clone(shared);
    if let Err(e) = thread::Builder::new()
        .name("cprx-bt-page".into())
        .spawn(move || run_bt_page_worker(shared_w, peer_mac, launched_gen, page_guard))
    {
        if let Ok(mut pg) = shared.pager.lock() {
            pg.abort_attempt(launched_gen, Instant::now(), Duration::from_secs(2));
        }
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-bt-page thread failed: {e}"
        )));
    }
}

fn run_bt_page_worker(
    shared: Arc<BluezShared>,
    peer_mac: String,
    launched_gen: u32,
    _page_guard: PageInFlightGuard,
) {
    // Prefer direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` when a cached channel exists, falling
    // straight through to BlueZ `Device1.ConnectProfile` on channel rotation.
    #[cfg(target_os = "linux")]
    let direct_outcome = try_direct_rfcomm_page(&shared, &peer_mac);
    #[cfg(not(target_os = "linux"))]
    let direct_outcome: Option<PageAttemptOutcome> = None;

    let final_outcome = direct_outcome.unwrap_or_else(|| {
        let dev_path = mac_to_device_path(&shared.cfg.hci, &peer_mac);
        match Connection::new_system() {
            Ok(c) => {
                let dev_proxy = c.with_proxy("org.bluez", &dev_path, Duration::from_millis(2500));
                let res: Result<(), dbus::Error> = dev_proxy.method_call(
                    "org.bluez.Device1",
                    "ConnectProfile",
                    (IAP2_PHONE_UUID,),
                );
                match res {
                    Ok(()) => PageAttemptOutcome::Ok,
                    Err(err) => classify_dbus_page_error(err.name(), err.message()),
                }
            }
            Err(err) => {
                shared.emit(BtStatusEvent::Error(format!(
                    "cprx-bt-page dbus connect failed: {err}"
                )));
                PageAttemptOutcome::OtherError
            }
        }
    });
    if let Ok(mut pg) = shared.pager.lock() {
        pg.record_outcome(launched_gen, Instant::now(), final_outcome);
    }
}
