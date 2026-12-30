// SPDX-License-Identifier: GPL-3.0-or-later
//! Bluetooth BR/EDR ACL disconnect tracking, MGMT-first resolution, and D-Bus fallback execution.

use crate::bt_cache::parse_mac;
use crate::rfcomm_runner::RfcommCloseReason;
use std::time::{Duration, Instant};

#[cfg(feature = "bluez-dbus")]
use super::dbus_ops::mac_to_device_path;
#[cfg(feature = "bluez-dbus")]
use super::shared::{BluezShared, BtStatusEvent};
#[cfg(feature = "bluez-dbus")]
use super::state::PendingDisconnect;
#[cfg(feature = "bluez-dbus")]
use super::{BT_DISCONNECT_POLL_INTERVAL, CANCEL_PAGE_DBUS_TIMEOUT, POST_WIFI_DISCONNECT_WAIT};
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::Connection;
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
#[cfg(feature = "bluez-dbus")]
use std::sync::Arc;
#[cfg(feature = "bluez-dbus")]
use std::thread;

/// Execution mode for an asynchronous Bluetooth ACL disconnect request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectMode {
    /// Normal ACL teardown: honors [`super::state::PeerLinkMap`] deduplication state and uses
    /// MGMT-first (falling back to D-Bus only when MGMT did not confirm).
    Cached,
    /// Forced ACL teardown (e.g. stale-ACL `ECONNREFUSED` self-heal or post-`0x5703` RFCOMM
    /// teardown): bypasses confirmed-disconnected deduplication because the ACL was observed live.
    ForceAcl,
    /// Forced pending-page cancellation (e.g. `SetPairingMode(true)` or `Discoverable=true`
    /// while an outbound 5.12 s BR/EDR page is in flight): bypasses confirmed-disconnected
    /// deduplication and issues both `MGMT_OP_DISCONNECT` (`HCI_OP_CREATE_CONN_CANCEL` /
    /// `HCI_Disconnect`) and BlueZ `Device1.Disconnect()` (when D-Bus is ready) so any queued
    /// `ConnectProfile` inside `bluetoothd` is also cancelled promptly.
    CancelPendingPage,
}

impl DisconnectMode {
    pub const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::CancelPendingPage, _) | (_, Self::CancelPendingPage) => Self::CancelPendingPage,
            (Self::ForceAcl, _) | (_, Self::ForceAcl) => Self::ForceAcl,
            (Self::Cached, Self::Cached) => Self::Cached,
        }
    }

    pub const fn bypass_cache(self) -> bool {
        !matches!(self, Self::Cached)
    }

    pub const fn cancel_pending_page(self) -> bool {
        matches!(self, Self::CancelPendingPage)
    }
}

/// Result of an iAP2 RFCOMM session relevant to synchronous post-close BR/EDR ACL teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfcommBootstrapMode {
    /// No `0x5703 WiFiConfigurationInformation` was sent on this RFCOMM session.
    NoCredentialsSent,
    /// Already-HAP-paired fast-close handoff (`0x5703` sent).
    PairedCredsSent,
    /// First-time unpaired hold handoff (`0x5703` sent).
    UnpairedCredsSent,
}

/// Returns `true` when `cprx-iap2-bt` should synchronously tear down the peer BR/EDR ACL
/// immediately after closing RFCOMM.
///
/// - Already-HAP-paired handoffs always tear down the ACL once `0x5703` is sent.
/// - First-time unpaired peers tear down the stale ACL ONLY when the passive hold expired by
///   [`RfcommCloseReason::Timeout`] without Wi-Fi CarPlay arriving (never on early `PeerEof` or
///   `Cancelled`), preventing iOS's post-`0x5703` `ECONNREFUSED` deadlock on retry.
pub fn should_disconnect_acl_after_rfcomm(
    mode: RfcommBootstrapMode,
    close_reason: RfcommCloseReason,
    disconnect_acl_on_bootstrap: bool,
    runtime_idle_for_teardown: bool,
    peer_mac: &str,
) -> bool {
    let mode_requires_disconnect = match mode {
        RfcommBootstrapMode::NoCredentialsSent => false,
        RfcommBootstrapMode::PairedCredsSent => true,
        RfcommBootstrapMode::UnpairedCredsSent => close_reason == RfcommCloseReason::Timeout,
    };
    mode_requires_disconnect
        && disconnect_acl_on_bootstrap
        && runtime_idle_for_teardown
        && parse_mac(peer_mac).is_some_and(|m| m != [0u8; 6])
}

/// Returns `true` if a BlueZ `Device1.Disconnect()` D-Bus error indicates the peer ACL is
/// already disconnected or the `Device1` object was removed concurrently (e.g. during Forget).
pub fn is_already_disconnected_dbus_err(msg: &str) -> bool {
    msg.contains("NotConnected")
        || msg.contains("Not Connected")
        || msg.contains("Not connected")
        || msg.contains("DoesNotExist")
        || msg.contains("Does Not Exist")
        || msg.contains("UnknownObject")
        || msg.contains("doesn't exist")
        || msg.contains("No such interface")
}

/// Synchronously polls `is_connected` up to `timeout` (in `poll_interval` steps) until the
/// peer reports disconnected. Returns `(confirmed_disconnected, elapsed)`.
pub fn wait_for_bt_disconnect<F>(
    timeout: Duration,
    poll_interval: Duration,
    mut is_connected: F,
) -> (bool, Duration)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    if !is_connected() {
        return (true, start.elapsed());
    }
    let step = poll_interval.max(Duration::from_millis(1));
    while start.elapsed() < timeout {
        let rem = timeout.saturating_sub(start.elapsed());
        if rem.is_zero() {
            break;
        }
        std::thread::sleep(step.min(rem));
        if !is_connected() {
            return (true, start.elapsed());
        }
    }
    (!is_connected(), start.elapsed())
}

/// Outcome of a synchronous BT ACL disconnect (kernel `MGMT_OP_DISCONNECT` primary,
/// BlueZ D-Bus `Device1.Disconnect()` fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtAclDisconnectResult {
    pub peer_mac: Option<String>,
    pub confirmed: bool,
    pub elapsed_ms: u64,
    pub via: &'static str,
    pub error: Option<String>,
}

/// Checks whether the system D-Bus socket is reachable (either via an explicit
/// `DBUS_SYSTEM_BUS_ADDRESS` override or `/run/dbus/system_bus_socket`).
pub fn system_dbus_socket_ready() -> bool {
    std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
        || std::path::Path::new("/run/dbus/system_bus_socket").exists()
}

/// Resolves a synchronous BT ACL disconnect using Linux kernel `MGMT_OP_DISCONNECT` first,
/// falling back to BlueZ D-Bus `Device1.Disconnect()` only when MGMT did not confirm the
/// disconnect AND the system D-Bus socket is ready.
pub fn resolve_bt_disconnect_with<FDbus>(
    peer_mac: &str,
    mgmt_result: Option<Result<crate::bt_mgmt::MgmtDisconnectOutcome, String>>,
    fallback_elapsed_ms: u64,
    dbus_socket_ready: bool,
    run_dbus: FDbus,
) -> BtAclDisconnectResult
where
    FDbus: FnOnce() -> BtAclDisconnectResult,
{
    match mgmt_result {
        Some(Ok(mgmt_res)) if mgmt_res.confirmed => BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: true,
            elapsed_ms: mgmt_res.elapsed_ms,
            via: "mgmt",
            error: None,
        },
        Some(Ok(mgmt_res)) if !dbus_socket_ready => BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: false,
            elapsed_ms: mgmt_res.elapsed_ms,
            via: "mgmt",
            error: Some(format!("MGMT DISCONNECT status=0x{:02x}", mgmt_res.status)),
        },
        Some(Err(mgmt_err)) if !dbus_socket_ready => BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: false,
            elapsed_ms: fallback_elapsed_ms,
            via: "mgmt",
            error: Some(mgmt_err),
        },
        _ => run_dbus(),
    }
}

/// Resolves a forced pending-page cancellation disconnect: runs `MGMT_OP_DISCONNECT` first to
/// abort any active kernel `BT_CONNECT` / `BT_CONNECTED` `hci_conn`, and when the system D-Bus
/// socket is ready ALSO invokes `run_dbus_cancel` (`Device1.Disconnect()`) so any queued
/// `ConnectProfile` inside `bluetoothd` is cancelled even before kernel connection setup.
pub fn resolve_cancel_page_disconnect_with<FDbus>(
    peer_mac: &str,
    mgmt_result: Option<Result<crate::bt_mgmt::MgmtDisconnectOutcome, String>>,
    fallback_elapsed_ms: u64,
    dbus_socket_ready: bool,
    run_dbus_cancel: FDbus,
) -> BtAclDisconnectResult
where
    FDbus: FnOnce() -> BtAclDisconnectResult,
{
    if !dbus_socket_ready {
        return resolve_bt_disconnect_with(
            peer_mac,
            mgmt_result,
            fallback_elapsed_ms,
            false,
            run_dbus_cancel,
        );
    }
    let mgmt_confirmed = matches!(&mgmt_result, Some(Ok(r)) if r.confirmed);
    let dbus_res = run_dbus_cancel();
    if mgmt_confirmed && dbus_res.confirmed {
        BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: true,
            elapsed_ms: dbus_res.elapsed_ms,
            via: "mgmt+dbus_cancel",
            error: None,
        }
    } else if dbus_res.confirmed {
        BtAclDisconnectResult {
            via: "dbus_cancel",
            ..dbus_res
        }
    } else if mgmt_confirmed {
        BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: false,
            elapsed_ms: dbus_res.elapsed_ms,
            via: "mgmt+dbus_cancel",
            error: dbus_res.error,
        }
    } else {
        dbus_res
    }
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn dispatch_pending_disconnect(shared: &Arc<BluezShared>, pending: PendingDisconnect) {
    if pending.skip_already_disconnected {
        shared.emit(BtStatusEvent::AclDisconnected {
            peer_mac: pending.peer_mac,
            confirmed: true,
            elapsed_ms: 0,
            via: "skipped_already_disconnected",
            error: None,
        });
        return;
    }
    let shared_t = Arc::clone(shared);
    if let Err(e) = thread::Builder::new()
        .name("cprx-bt-disc".into())
        .spawn(move || {
            let res = disconnect_peer_sync_with_mode(
                &shared_t.cfg.hci,
                &pending.peer_mac,
                POST_WIFI_DISCONNECT_WAIT,
                pending.mode,
            );
            if let Ok(mut st) = shared_t.state.lock() {
                st.on_disconnect_finished(
                    &pending.peer_mac,
                    Some(pending.acl_epoch),
                    res.confirmed,
                    res.error.is_some(),
                );
            }
            shared_t.emit(BtStatusEvent::AclDisconnected {
                peer_mac: pending.peer_mac,
                confirmed: res.confirmed,
                elapsed_ms: res.elapsed_ms,
                via: res.via,
                error: res.error,
            });
        })
    {
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-bt-disc thread failed: {e}"
        )));
    }
}

#[cfg(feature = "bluez-dbus")]
fn format_dbus_error(err: &dbus::Error) -> String {
    match (err.name(), err.message()) {
        (Some(n), Some(m)) => format!("{n}: {m}"),
        (Some(n), None) => n.to_string(),
        (None, Some(m)) => m.to_string(),
        (None, None) => err.to_string(),
    }
}

/// Computes the D-Bus `Device1.Disconnect()` call timeout from a dedicated `budget_elapsed`
/// window (`CANCEL_PAGE_DBUS_TIMEOUT` for `CancelPendingPage`, or clamped
/// `[BT_DISCONNECT_DBUS_TIMEOUT_MIN, BT_DISCONNECT_DBUS_TIMEOUT_MAX]` for normal teardowns).
pub fn dbus_disconnect_call_timeout(timeout: Duration, budget_elapsed: Duration) -> Duration {
    let rem_for_dbus = timeout.saturating_sub(budget_elapsed);
    if timeout < super::BT_DISCONNECT_DBUS_TIMEOUT_MIN {
        rem_for_dbus.max(Duration::from_millis(250))
    } else {
        super::disconnect_dbus_timeout(rem_for_dbus)
    }
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn disconnect_peer_sync_with_mode(
    hci: &str,
    peer_mac: &str,
    timeout: Duration,
    mode: DisconnectMode,
) -> BtAclDisconnectResult {
    let total_start = Instant::now();
    // Fast path: Linux kernel `MGMT_OP_DISCONNECT (0x0014)` tears down BR/EDR ACL or aborts an
    // active `BT_CONNECT` page directly (~15-155 ms, or confirms `0x02`/`0x0E` in <1 ms),
    // bypassing BlueZ's 2 s `DISCONNECT_TIMER` and working before `bluetoothd` starts.
    #[cfg(target_os = "linux")]
    let mgmt_res = Some(crate::bt_mgmt::linux::mgmt_disconnect_acl(
        hci, peer_mac, timeout,
    ));
    #[cfg(not(target_os = "linux"))]
    let mgmt_res = None;

    if mode.cancel_pending_page() {
        resolve_cancel_page_disconnect_with(
            peer_mac,
            mgmt_res,
            total_start.elapsed().as_millis() as u64,
            system_dbus_socket_ready(),
            || {
                // Give `Device1.Disconnect()` its own `CANCEL_PAGE_DBUS_TIMEOUT` budget so a slow
                // pre-D-Bus MGMT teardown cannot starve the cancel call or poll window to 0 ms.
                disconnect_peer_via_dbus(
                    hci,
                    peer_mac,
                    timeout.min(CANCEL_PAGE_DBUS_TIMEOUT),
                    Instant::now(),
                    total_start,
                )
            },
        )
    } else {
        resolve_bt_disconnect_with(
            peer_mac,
            mgmt_res,
            total_start.elapsed().as_millis() as u64,
            system_dbus_socket_ready(),
            || disconnect_peer_via_dbus(hci, peer_mac, timeout, total_start, total_start),
        )
    }
}

#[cfg(feature = "bluez-dbus")]
fn disconnect_peer_via_dbus(
    hci: &str,
    peer_mac: &str,
    timeout: Duration,
    budget_start: Instant,
    total_start: Instant,
) -> BtAclDisconnectResult {
    let dev_path = mac_to_device_path(hci, peer_mac);
    let conn = match Connection::new_system() {
        Ok(c) => c,
        Err(e) => {
            return BtAclDisconnectResult {
                peer_mac: Some(peer_mac.to_string()),
                confirmed: false,
                elapsed_ms: total_start.elapsed().as_millis() as u64,
                via: "dbus",
                error: Some(format!("dbus connect failed: {e}")),
            };
        }
    };
    let dbus_timeout = dbus_disconnect_call_timeout(timeout, budget_start.elapsed());
    let dev_proxy = conn.with_proxy("org.bluez", &dev_path, dbus_timeout);
    if let Err(e) = dev_proxy.method_call::<(), _, _, _>("org.bluez.Device1", "Disconnect", ()) {
        let msg = format_dbus_error(&e);
        let already = is_already_disconnected_dbus_err(&msg);
        return BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: already,
            elapsed_ms: total_start.elapsed().as_millis() as u64,
            via: "dbus",
            error: (!already).then_some(msg),
        };
    }
    let rem = timeout.saturating_sub(budget_start.elapsed());
    let (confirmed, _) =
        wait_for_bt_disconnect(rem, BT_DISCONNECT_POLL_INTERVAL, || {
            match dev_proxy.get::<bool>("org.bluez.Device1", "Connected") {
                Ok(conn_state) => conn_state,
                Err(e) => !is_already_disconnected_dbus_err(&format_dbus_error(&e)),
            }
        });
    BtAclDisconnectResult {
        peer_mac: Some(peer_mac.to_string()),
        confirmed,
        elapsed_ms: total_start.elapsed().as_millis() as u64,
        via: "dbus",
        error: None,
    }
}
