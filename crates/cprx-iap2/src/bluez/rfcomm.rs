// SPDX-License-Identifier: GPL-3.0-or-later
//! Bluetooth iAP2 RFCOMM session worker and zero-D-Bus direct-RFCOMM fast-connect paths.

use super::POST_WIFI_DISCONNECT_WAIT;
use super::disconnect::disconnect_peer_sync_cached;
use super::shared::{ActiveRfcommGuard, BluezShared, BtStatusEvent};
use super::should_persist_bt_last;
use crate::bt_cache::parse_mac;
use crate::control::{Iap2Event, Iap2SessionConfig, Iap2TransportMode};
use crate::rfcomm_runner::{
    PostWifiClosePolicy, RfcommSessionOptions, UNPAIRED_RFCOMM_MAX_HOLD,
    run_rfcomm_session_with_options,
};
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use super::DIRECT_RFCOMM_BOOT_TIMEOUT;
#[cfg(target_os = "linux")]
use super::pager::PageAttemptOutcome;
#[cfg(target_os = "linux")]
use crate::bt_cache::format_mac;
#[cfg(target_os = "linux")]
use crate::bt_mgmt::DirectRfcommOutcome;

fn build_iap2_session_config(shared: &BluezShared) -> Iap2SessionConfig {
    let cfg = &shared.cfg;
    let serial = format!(
        "CP{:02X}{:02X}{:02X}{:02X}",
        cfg.wifi_bssid[2], cfg.wifi_bssid[3], cfg.wifi_bssid[4], cfg.wifi_bssid[5]
    );
    let adapter_mac_bytes = shared
        .adapter_mac_state
        .lock()
        .map(|g| g.1)
        .unwrap_or([0u8; 6]);
    let enable_call_state = !cfg.audio_output_ready.load(Ordering::Acquire);
    Iap2SessionConfig {
        mode: Iap2TransportMode::BluetoothBootstrap,
        name: cfg.alias.clone(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial,
        firmware_version: cfg.firmware_version.clone(),
        hardware_version: "1.0".into(),
        bt_mac: adapter_mac_bytes,
        wifi_bssid: cfg.wifi_bssid,
        wifi_ssid: cfg.wifi_ssid.clone(),
        wifi_passphrase: cfg.wifi_passphrase.clone(),
        wifi_channel: cfg.wifi_channel,
        enable_location: false,
        enable_route_guidance: false,
        enable_call_state,
    }
}

fn run_rfcomm_worker(
    fd: RawFd,
    peer_mac: String,
    sess_cfg: Iap2SessionConfig,
    shared_t: Arc<BluezShared>,
    active_guard: ActiveRfcommGuard,
) {
    let _active_guard = active_guard;
    let mut wifi_creds_sent = false;
    // Latched on the first `WifiCredentialsSent` strictly before `shared_t.emit(...)` so a
    // pre-credentials retry or delayed `Discoverable=true` edge cannot cancel `0x5703` at 0 ms,
    // while synchronous `TargetMismatch` cancellation or Wi-Fi arrival / control preemption
    // during/after `WifiCredentialsSent` releases the unpaired hold promptly.
    let hold_cancel_epoch = Arc::new(AtomicU32::new(
        shared_t.rfcomm_cancel_epoch.load(Ordering::Acquire),
    ));
    let hold_cancel_epoch_ev = Arc::clone(&hold_cancel_epoch);
    // Resolved strictly on `WifiCredentialsSent` (immediately after `shared_t.emit(...)` updates
    // `ConnectionPolicy`) so RFCOMM close policy and post-close sync ACL teardown stay 1:1 with
    // `begin_post_creds_handoff` even if the peer paired over Wi-Fi mid-handshake.
    let paired_handoff_at_creds = Arc::new(AtomicBool::new(false));
    let paired_handoff_policy = Arc::clone(&paired_handoff_at_creds);
    let shared_policy = Arc::clone(&shared_t);
    let peer_mac_policy = peer_mac.clone();
    let shared_cancel = Arc::clone(&shared_t);
    let res = run_rfcomm_session_with_options(
        fd,
        sess_cfg,
        Arc::clone(&shared_t.mfi),
        Arc::clone(&shared_t.stop),
        RfcommSessionOptions {
            audio_output_ready: Arc::clone(&shared_t.cfg.audio_output_ready),
            resolve_post_wifi_policy: move || {
                let paired_now = shared_policy.cfg.policy.is_bootstrap_handoff_in_flight()
                    || shared_policy
                        .cfg
                        .peer_cache
                        .is_peer_hap_paired(&peer_mac_policy);
                paired_handoff_policy.store(paired_now, Ordering::Release);
                if paired_now {
                    PostWifiClosePolicy::FastClose
                } else {
                    PostWifiClosePolicy::HoldUntilPeerOrCancel {
                        max_hold: UNPAIRED_RFCOMM_MAX_HOLD,
                    }
                }
            },
            should_cancel_hold: move || {
                shared_cancel.rfcomm_cancel_epoch.load(Ordering::Acquire)
                    != hold_cancel_epoch.load(Ordering::Acquire)
                    || shared_cancel.wifi_carplay_active.load(Ordering::Relaxed)
            },
        },
        |ev| {
            if matches!(ev, Iap2Event::WifiCredentialsSent) && !wifi_creds_sent {
                wifi_creds_sent = true;
                hold_cancel_epoch_ev.store(
                    shared_t.rfcomm_cancel_epoch.load(Ordering::Acquire),
                    Ordering::Release,
                );
            }
            shared_t.emit(BtStatusEvent::Iap2Event {
                peer_mac: peer_mac.clone(),
                event: ev,
            });
        },
    );
    let outcome = match res {
        Ok(out) => out,
        Err((out, err)) => {
            shared_t.emit(BtStatusEvent::Error(format!(
                "BT iAP2 session error: {err}"
            )));
            // Back off 5 s after auth/identification errors so we don't thrash BT.
            if let Ok(mut pg) = shared_t.pager.lock() {
                pg.defer_at_least(Instant::now(), Duration::from_secs(5));
            }
            out
        }
    };
    // `run_rfcomm_session_with_options` has already closed `fd` via FdGuard.
    // For already-HAP-paired peers, tear down the peer BR/EDR ACL sequentially on this
    // worker thread after sending Wi-Fi credentials so `LMP_DETACH` completes cleanly
    // before `active_rfcomm` drops or the host switches 2.4 GHz radio priority to Wi-Fi.
    // First-time unpaired peers skip immediate ACL teardown here so iOS's "Use CarPlay?"
    // consent prompts complete without disconnection; Wi-Fi arrival handles ACL teardown.
    let disconnect = if wifi_creds_sent
        && paired_handoff_at_creds.load(Ordering::Acquire)
        && shared_t.cfg.disconnect_acl_on_bootstrap
        && !shared_t.stop.load(Ordering::Relaxed)
        && !shared_t.wifi_carplay_active.load(Ordering::Relaxed)
        && parse_mac(&peer_mac).is_some_and(|m| m != [0u8; 6])
    {
        Some(disconnect_peer_sync_cached(
            &shared_t,
            &peer_mac,
            POST_WIFI_DISCONNECT_WAIT,
        ))
    } else {
        None
    };
    shared_t.emit(BtStatusEvent::BtBootstrapComplete {
        peer_mac,
        wifi_creds_sent,
        disconnect,
        close_reason: outcome.close_reason,
        elapsed_ms: outcome.elapsed_ms,
        unacked: outcome.unacked,
    });
    drop(_active_guard);
}

/// Spawns the `cprx-iap2-bt` RFCOMM worker thread, transferring exclusive ownership of `fd` and
/// `active_guard` before invoking `AclConnected` callbacks or persisting `bt-last.txt`.
pub(super) fn spawn_rfcomm_worker(
    fd: RawFd,
    peer_mac: String,
    persist_bt_last: bool,
    shared: &Arc<BluezShared>,
    active_guard: ActiveRfcommGuard,
) {
    let sess_cfg = build_iap2_session_config(shared);
    let peer_mac_post_spawn = peer_mac.clone();
    let shared_t = Arc::clone(shared);

    // Spawn `cprx-iap2-bt` BEFORE `on_status(AclConnected)` and any persistent `bt-last.txt`
    // disk I/O so `iAP2_DETECT #1` hits the wire in < 1 ms regardless of callback or storage
    // work, and `AclConnected` is skipped if thread spawn fails.
    if let Err(e) = thread::Builder::new()
        .name("cprx-iap2-bt".into())
        .spawn(move || {
            run_rfcomm_worker(fd, peer_mac, sess_cfg, shared_t, active_guard);
        })
    {
        // SAFETY: `fd` is an open, exclusively owned RFCOMM descriptor that was not transferred
        // to `run_rfcomm_session_with_options` because spawning `cprx-iap2-bt` failed.
        unsafe {
            libc::close(fd);
        }
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-iap2-bt thread failed: {e}"
        )));
        return;
    }

    if parse_mac(&peer_mac_post_spawn).is_some_and(|m| m != [0u8; 6]) {
        if let Ok(mut ad) = shared.acl_disconnected.lock() {
            ad.on_acl_connected(&peer_mac_post_spawn);
        }
        if let Ok(mut g) = shared.last_connected_mac.lock() {
            *g = Some(peer_mac_post_spawn.clone());
        }
    }
    shared.emit(BtStatusEvent::AclConnected {
        peer_mac: peer_mac_post_spawn.clone(),
    });

    if should_persist_bt_last(persist_bt_last, &peer_mac_post_spawn)
        && let Err(e) = shared.cfg.peer_cache.set_last_bt_mac(&peer_mac_post_spawn)
    {
        shared.emit(BtStatusEvent::Error(format!(
            "write bt_last cache failed: {e}"
        )));
    }
}

#[cfg(target_os = "linux")]
fn record_refused_direct_channel(shared: &BluezShared, peer_mac: &str, channel: u8) {
    if let Ok(mut rc) = shared.refused_rfcomm.lock() {
        rc.record_refused(peer_mac, channel);
    }
    if let Err(e) = shared.cfg.peer_cache.remove_rfcomm_channel(peer_mac) {
        shared.emit(BtStatusEvent::Error(format!(
            "remove stale rfcomm channel entry failed: {e}"
        )));
    }
    shared.emit(BtStatusEvent::DirectRfcomm {
        peer_mac: peer_mac.to_string(),
        channel,
        outcome: "channel_refused_fallback".into(),
    });
}

#[cfg(target_os = "linux")]
fn accept_direct_rfcomm_fd(
    fd: RawFd,
    peer_mac: String,
    channel: u8,
    persist_bt_last: bool,
    suppressed: bool,
    shared: &Arc<BluezShared>,
) {
    if suppressed {
        // SAFETY: `fd` was just returned exclusively by `connect_direct_rfcomm` and will not
        // be handed to a worker because paging was suppressed while connecting.
        unsafe {
            libc::close(fd);
        }
        return;
    }
    let Some(active_guard) = shared.try_claim_active_rfcomm() else {
        // SAFETY: `fd` was just returned exclusively by `connect_direct_rfcomm` and another
        // RFCOMM session already holds `active_rfcomm`.
        unsafe {
            libc::close(fd);
        }
        return;
    };
    shared.emit(BtStatusEvent::DirectRfcomm {
        peer_mac: peer_mac.clone(),
        channel,
        outcome: "connected".into(),
    });
    spawn_rfcomm_worker(fd, peer_mac, persist_bt_last, shared, active_guard);
}

#[cfg(target_os = "linux")]
fn handle_boot_direct_rfcomm_outcome(
    shared: &Arc<BluezShared>,
    peer_mac: String,
    channel: u8,
    launched_gen: u32,
    outcome: DirectRfcommOutcome,
) {
    match outcome {
        DirectRfcommOutcome::Connected(fd) => {
            if let Ok(mut pg) = shared.pager.lock() {
                pg.finish_attempt_without_backoff(launched_gen, Instant::now());
            }
            // `peer_mac` was just read verbatim from `bt-last.txt` above: skip redundant disk I/O.
            accept_direct_rfcomm_fd(
                fd,
                peer_mac,
                channel,
                false,
                shared.is_direct_rfcomm_suppressed(),
                shared,
            );
        }
        DirectRfcommOutcome::ChannelRefused => {
            if let Ok(mut pg) = shared.pager.lock() {
                pg.finish_attempt_without_backoff(launched_gen, Instant::now());
            }
            record_refused_direct_channel(shared, &peer_mac, channel);
        }
        DirectRfcommOutcome::AuthFailed(msg) => {
            if let Ok(mut pg) = shared.pager.lock() {
                pg.record_outcome(launched_gen, Instant::now(), PageAttemptOutcome::AuthFailed);
            }
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: format!("auth_failed({msg})"),
            });
        }
        DirectRfcommOutcome::TimedOut => {
            if let Ok(mut pg) = shared.pager.lock() {
                pg.finish_attempt_without_backoff(launched_gen, Instant::now());
            }
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: "timeout_fallback".into(),
            });
        }
        DirectRfcommOutcome::Aborted => {
            if let Ok(mut pg) = shared.pager.lock() {
                pg.finish_attempt_without_backoff(launched_gen, Instant::now());
            }
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: "aborted".into(),
            });
        }
        DirectRfcommOutcome::Unavailable(msg) => {
            if let Ok(mut pg) = shared.pager.lock() {
                pg.finish_attempt_without_backoff(launched_gen, Instant::now());
            }
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: format!("unavailable_fallback({msg})"),
            });
        }
    }
}

/// Zero-D-Bus cold-boot fast connector: runs immediately at `DAEMON_START + ~5 ms` before
/// `dbus-daemon` / `bluetoothd` even start, bringing up `hci0` via Linux MGMT (`SET_BREDR`,
/// `SET_SSP`, `SET_CONNECTABLE`, `SET_FAST_CONNECTABLE`, `LOAD_LINK_KEYS`, `SET_POWERED`) if cold
/// and dialing `(bt_last, cached_rc_channel)` directly over `AF_BLUETOOTH` `BTPROTO_RFCOMM`.
#[cfg(target_os = "linux")]
pub(super) fn run_direct_rfcomm_boot_fast_path(shared: Arc<BluezShared>) {
    let Some(peer_mac) = shared.cfg.peer_cache.last_bt_mac() else {
        return;
    };
    let Some(peer_bytes) = parse_mac(&peer_mac) else {
        return;
    };
    let Some(channel) = shared.cfg.peer_cache.rfcomm_channel(&peer_mac) else {
        return;
    };
    if shared
        .refused_rfcomm
        .lock()
        .map(|rc| rc.is_refused(&peer_mac, channel))
        .unwrap_or(false)
    {
        return;
    }
    if shared.is_direct_rfcomm_suppressed() {
        return;
    }
    let Some(_page_guard) = shared.try_claim_page_in_flight() else {
        return;
    };

    let local_adapter_mac = match crate::bt_mgmt::linux::ensure_hci_ready_for_direct_rfcomm(
        &shared.cfg.hci,
        &shared.cfg.bt_lib_dir,
        &shared.stop,
        Duration::from_millis(1_500),
    ) {
        Ok((info, warnings)) => {
            for w in warnings {
                shared.emit(BtStatusEvent::Error(w));
            }
            let adapter_str = format_mac(&info.adapter_mac);
            if let Ok(mut g) = shared.adapter_mac_state.lock() {
                *g = (adapter_str.clone(), info.adapter_mac);
            }
            shared.emit(BtStatusEvent::HciReady {
                adapter_mac: adapter_str,
            });
            Some(info.adapter_mac)
        }
        Err(reason) => {
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: format!("mgmt_fallback({reason})"),
            });
            return;
        }
    };

    if shared.is_direct_rfcomm_suppressed() {
        return;
    }

    let launched_gen = shared
        .pager
        .lock()
        .map(|mut pg| pg.begin_attempt_for(&peer_mac))
        .unwrap_or(0);
    shared.emit(BtStatusEvent::PageSent {
        peer_mac: peer_mac.clone(),
    });

    let outcome = crate::bt_mgmt::linux::connect_direct_rfcomm(
        local_adapter_mac,
        peer_bytes,
        channel,
        DIRECT_RFCOMM_BOOT_TIMEOUT,
        || shared.is_direct_rfcomm_suppressed(),
    );
    handle_boot_direct_rfcomm_outcome(&shared, peer_mac, channel, launched_gen, outcome);
}

/// Attempts direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` paging on a cached channel before falling
/// back to BlueZ `Device1.ConnectProfile(IAP2_PHONE_UUID)`.
#[cfg(target_os = "linux")]
pub(super) fn try_direct_rfcomm_page(
    shared: &Arc<BluezShared>,
    peer_mac: &str,
) -> Option<PageAttemptOutcome> {
    let ch = shared.cfg.peer_cache.rfcomm_channel(peer_mac)?;
    if shared
        .refused_rfcomm
        .lock()
        .map(|rc| rc.is_refused(peer_mac, ch))
        .unwrap_or(false)
    {
        return None;
    }
    let peer_bytes = parse_mac(peer_mac)?;
    let local_mac = shared
        .adapter_mac_state
        .lock()
        .ok()
        .map(|g| g.1)
        .filter(|m| *m != [0u8; 6]);
    match crate::bt_mgmt::linux::connect_direct_rfcomm(
        local_mac,
        peer_bytes,
        ch,
        Duration::from_millis(2_000),
        || shared.is_page_worker_aborted(),
    ) {
        DirectRfcommOutcome::Connected(fd) => {
            accept_direct_rfcomm_fd(
                fd,
                peer_mac.to_string(),
                ch,
                true,
                shared.is_page_worker_aborted(),
                shared,
            );
            Some(PageAttemptOutcome::Ok)
        }
        DirectRfcommOutcome::ChannelRefused => {
            record_refused_direct_channel(shared, peer_mac, ch);
            None
        }
        DirectRfcommOutcome::AuthFailed(msg) => {
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac: peer_mac.to_string(),
                channel: ch,
                outcome: format!("auth_failed({msg})"),
            });
            Some(PageAttemptOutcome::AuthFailed)
        }
        DirectRfcommOutcome::TimedOut => Some(PageAttemptOutcome::OtherError),
        DirectRfcommOutcome::Aborted => Some(PageAttemptOutcome::Ok),
        DirectRfcommOutcome::Unavailable(_) => None,
    }
}
