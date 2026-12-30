// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus outbound page launcher and `cprx-bt-page` worker thread.

use super::CONNECT_PROFILE_DBUS_TIMEOUT;
use super::dbus_ops::{IAP2_PHONE_UUID, mac_to_device_path};
use super::disconnect::dispatch_pending_disconnect;
use super::pager::{
    PageAttemptOutcome, classify_dbus_page_error, collect_paging_candidates,
    is_connection_refused_dbus_error,
};
use super::policy::{AdapterPairingTracker, PageLaunchKind};
#[cfg(target_os = "linux")]
use super::rfcomm::{DirectPageResult, try_direct_rfcomm_page};
use super::shared::{BluezShared, BtStatusEvent, PageInFlightGuard};
use super::state::PageCompletionInput;
use crate::bt_cache::list_bonded_peers;
use dbus::blocking::Connection;
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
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
    if !bluez_ready || shared.wifi_carplay_active.load(Ordering::Relaxed) {
        return;
    }
    let launched_abort_epoch = shared.page_abort_epoch.load(Ordering::Acquire);
    let now = Instant::now();
    let policy_suppressed = shared.cfg.policy.is_paging_suppressed(now);
    let disc_suppress = pairing_now
        || pairing_tracker
            .lock()
            .map(|t| t.is_discoverable())
            .unwrap_or(false);

    let Some((launch_kind, last_conn_opt)) = shared.state.lock().ok().and_then(|st| {
        let kind = st.can_launch_page(now, policy_suppressed, disc_suppress)?;
        Some((kind, st.last_connected_mac().map(str::to_string)))
    }) else {
        return;
    };

    let adapter_mac = shared
        .adapter_mac_state
        .lock()
        .map(|g| g.0.clone())
        .unwrap_or_default();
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

    let Some((active, page_guard)) =
        shared.try_begin_page_from_candidates(&candidates, now, launched_abort_epoch, launch_kind)
    else {
        return;
    };
    let peer_mac = active.peer_mac;
    let launched_gen = active.gen_id;
    let peer_mac_err = peer_mac.clone();
    shared.emit(BtStatusEvent::PageSent {
        peer_mac: peer_mac.clone(),
    });

    let shared_w = Arc::clone(shared);
    if let Err(e) = thread::Builder::new()
        .name("cprx-bt-page".into())
        .spawn(move || {
            run_bt_page_worker(
                shared_w,
                peer_mac,
                launched_gen,
                launched_abort_epoch,
                launch_kind,
                page_guard,
            );
        })
    {
        if let Ok(mut st) = shared.state.lock() {
            st.abort_unspawned_page(
                &peer_mac_err,
                launched_gen,
                Instant::now(),
                Duration::from_secs(2),
            );
        }
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-bt-page thread failed: {e}"
        )));
    }
}

fn call_connect_profile(shared: &BluezShared, peer_mac: &str) -> (PageAttemptOutcome, bool, bool) {
    let dev_path = mac_to_device_path(&shared.cfg.hci, peer_mac);
    match Connection::new_system() {
        Ok(c) => {
            let dev_proxy = c.with_proxy("org.bluez", &dev_path, CONNECT_PROFILE_DBUS_TIMEOUT);
            let res: Result<(), dbus::Error> =
                dev_proxy.method_call("org.bluez.Device1", "ConnectProfile", (IAP2_PHONE_UUID,));
            match res {
                Ok(()) => (PageAttemptOutcome::Ok, false, false),
                Err(err) => {
                    let outcome = classify_dbus_page_error(err.name(), err.message());
                    let is_refused = is_connection_refused_dbus_error(err.name(), err.message());
                    let acl_connected = is_refused
                        && dev_proxy
                            .get::<bool>("org.bluez.Device1", "Connected")
                            .unwrap_or(false);
                    (outcome, is_refused, acl_connected)
                }
            }
        }
        Err(err) => {
            shared.emit(BtStatusEvent::Error(format!(
                "cprx-bt-page dbus connect failed: {err}"
            )));
            (PageAttemptOutcome::OtherError, false, false)
        }
    }
}

fn finish_aborted_page(shared: &BluezShared, launched_gen: u32) {
    if let Ok(mut st) = shared.state.lock() {
        st.finish_page_without_backoff(launched_gen, Instant::now());
    }
}

fn run_bt_page_worker(
    shared: Arc<BluezShared>,
    peer_mac: String,
    launched_gen: u32,
    launched_abort_epoch: u32,
    launch_kind: PageLaunchKind,
    _page_guard: PageInFlightGuard,
) {
    if shared.is_page_worker_aborted(launched_abort_epoch, launch_kind) {
        finish_aborted_page(&shared, launched_gen);
        return;
    }

    // Prefer direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` when a cached channel exists, falling
    // straight through to BlueZ `Device1.ConnectProfile` on channel rotation.
    #[cfg(target_os = "linux")]
    let direct_outcome =
        match try_direct_rfcomm_page(&shared, &peer_mac, launched_abort_epoch, launch_kind) {
            DirectPageResult::Aborted => {
                finish_aborted_page(&shared, launched_gen);
                return;
            }
            DirectPageResult::Outcome(out) => Some(out),
            DirectPageResult::FallbackToBluez => None,
        };
    #[cfg(not(target_os = "linux"))]
    let direct_outcome: Option<PageAttemptOutcome> = None;

    let (final_outcome, is_refused, acl_connected) = match direct_outcome {
        Some(out) => (out, false, false),
        None => {
            if shared.is_page_worker_aborted(launched_abort_epoch, launch_kind) {
                finish_aborted_page(&shared, launched_gen);
                return;
            }
            call_connect_profile(&shared, &peer_mac)
        }
    };
    if shared.page_abort_epoch.load(Ordering::Acquire) != launched_abort_epoch {
        finish_aborted_page(&shared, launched_gen);
        return;
    }

    let now = Instant::now();
    let eligible_stale_heal = is_refused
        && acl_connected
        && shared.cfg.disconnect_acl_on_bootstrap
        && !shared.stop.load(Ordering::Relaxed)
        && !shared.wifi_carplay_active.load(Ordering::Relaxed)
        && !shared.active_rfcomm.load(Ordering::Relaxed)
        && !shared.cfg.policy.is_explicit_pairing_active(now)
        && !shared.cfg.policy.is_paging_suppressed(now);
    let bluez_online = shared.bluez_online.load(Ordering::Acquire);

    let immediate_disconnect = shared.state.lock().ok().and_then(|mut st| {
        st.complete_page_attempt(PageCompletionInput {
            peer_mac: &peer_mac,
            launched_gen,
            now,
            outcome: final_outcome,
            connection_refused: is_refused,
            eligible_stale_heal,
            bluez_online,
        })
    });
    if let Some(pending) = immediate_disconnect {
        dispatch_pending_disconnect(&shared, pending);
    }
}
