// SPDX-License-Identifier: GPL-3.0-or-later
//! Bluetooth BR/EDR ACL disconnect tracking, MGMT-first resolution, and D-Bus fallback execution.

use crate::bt_cache::parse_mac;
use std::time::{Duration, Instant};

#[cfg(feature = "bluez-dbus")]
use super::dbus_ops::mac_to_device_path;
#[cfg(feature = "bluez-dbus")]
use super::shared::{BluezShared, BtStatusEvent};
#[cfg(feature = "bluez-dbus")]
use super::{BT_DISCONNECT_POLL_INTERVAL, POST_WIFI_DISCONNECT_WAIT, disconnect_dbus_timeout};
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::Connection;
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
#[cfg(feature = "bluez-dbus")]
use std::sync::Arc;
#[cfg(feature = "bluez-dbus")]
use std::thread;

/// Tracks peer BT MACs whose BR/EDR ACL disconnect has already been confirmed so subsequent
/// redundant disconnect triggers (`CARPLAY_CTRL_INVITE`, `disableBluetooth`) do not wake the
/// shared BT controller with duplicate `MGMT_OP_DISCONNECT` HCI commands until a fresh
/// `AclConnected` / `Device1.Connected=true` event clears the latch.
#[derive(Debug, Default)]
pub struct AclDisconnectTracker {
    disconnected_macs: Vec<[u8; 6]>,
}

impl AclDisconnectTracker {
    const MAX_ENTRIES: usize = 8;

    fn normalize(mac: &str) -> Option<[u8; 6]> {
        let bytes = parse_mac(mac)?;
        (bytes != [0u8; 6]).then_some(bytes)
    }

    pub fn should_execute_disconnect(&self, mac: &str) -> bool {
        let Some(norm) = Self::normalize(mac) else {
            return true;
        };
        !self.disconnected_macs.contains(&norm)
    }

    pub fn record_disconnect_result(&mut self, mac: &str, confirmed: bool, has_error: bool) {
        if !confirmed || has_error {
            return;
        }
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        if self.disconnected_macs.contains(&norm) {
            return;
        }
        if self.disconnected_macs.len() >= Self::MAX_ENTRIES {
            self.disconnected_macs.remove(0);
        }
        self.disconnected_macs.push(norm);
    }

    pub fn on_acl_connected(&mut self, mac: &str) {
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        self.disconnected_macs.retain(|m| *m != norm);
    }

    pub fn clear(&mut self) {
        self.disconnected_macs.clear();
    }
}

/// Returns `true` if a BlueZ `Device1.Disconnect()` D-Bus error indicates the peer ACL is
/// already disconnected or the `Device1` object was removed concurrently (e.g. during Forget).
pub fn is_already_disconnected_dbus_err(msg: &str) -> bool {
    msg.contains("NotConnected")
        || msg.contains("DoesNotExist")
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

#[cfg(feature = "bluez-dbus")]
pub(super) fn dispatch_async_disconnect(shared: &Arc<BluezShared>, mac: String) {
    let already_disc = shared
        .acl_disconnected
        .lock()
        .map(|ad| !ad.should_execute_disconnect(&mac))
        .unwrap_or(false);
    if already_disc {
        shared.emit(BtStatusEvent::AclDisconnected {
            peer_mac: mac,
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
            let res = disconnect_peer_sync(&shared_t.cfg.hci, &mac, POST_WIFI_DISCONNECT_WAIT);
            if let Ok(mut ad) = shared_t.acl_disconnected.lock() {
                ad.record_disconnect_result(&mac, res.confirmed, res.error.is_some());
            }
            shared_t.emit(BtStatusEvent::AclDisconnected {
                peer_mac: mac,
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
pub(super) fn disconnect_peer_sync_cached(
    shared: &BluezShared,
    peer_mac: &str,
    timeout: Duration,
) -> BtAclDisconnectResult {
    let already_disc = shared
        .acl_disconnected
        .lock()
        .map(|ad| !ad.should_execute_disconnect(peer_mac))
        .unwrap_or(false);
    if already_disc {
        return BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: true,
            elapsed_ms: 0,
            via: "skipped_already_disconnected",
            error: None,
        };
    }
    let res = disconnect_peer_sync(&shared.cfg.hci, peer_mac, timeout);
    if let Ok(mut ad) = shared.acl_disconnected.lock() {
        ad.record_disconnect_result(peer_mac, res.confirmed, res.error.is_some());
    }
    res
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn disconnect_peer_sync(
    hci: &str,
    peer_mac: &str,
    timeout: Duration,
) -> BtAclDisconnectResult {
    let start = Instant::now();
    // Fast path: Linux kernel `MGMT_OP_DISCONNECT (0x0014)` tears down BR/EDR ACL directly
    // in ~15–155 ms (or confirms already-disconnected `0x02`/`0x0E` in <1 ms), bypassing
    // BlueZ's 2 s `DISCONNECT_TIMER` and working even before `dbus-daemon`/`bluetoothd` start.
    #[cfg(target_os = "linux")]
    let mgmt_res = Some(crate::bt_mgmt::linux::mgmt_disconnect_acl(
        hci, peer_mac, timeout,
    ));
    #[cfg(not(target_os = "linux"))]
    let mgmt_res = None;

    resolve_bt_disconnect_with(
        peer_mac,
        mgmt_res,
        start.elapsed().as_millis() as u64,
        system_dbus_socket_ready(),
        || disconnect_peer_via_dbus(hci, peer_mac, timeout, start),
    )
}

#[cfg(feature = "bluez-dbus")]
fn disconnect_peer_via_dbus(
    hci: &str,
    peer_mac: &str,
    timeout: Duration,
    start: Instant,
) -> BtAclDisconnectResult {
    let dev_path = mac_to_device_path(hci, peer_mac);
    let conn = match Connection::new_system() {
        Ok(c) => c,
        Err(e) => {
            return BtAclDisconnectResult {
                peer_mac: Some(peer_mac.to_string()),
                confirmed: false,
                elapsed_ms: start.elapsed().as_millis() as u64,
                via: "dbus",
                error: Some(format!("dbus connect failed: {e}")),
            };
        }
    };
    let rem_for_dbus = timeout.saturating_sub(start.elapsed());
    let dbus_timeout = disconnect_dbus_timeout(rem_for_dbus);
    let dev_proxy = conn.with_proxy("org.bluez", &dev_path, dbus_timeout);
    if let Err(e) = dev_proxy.method_call::<(), _, _, _>("org.bluez.Device1", "Disconnect", ()) {
        let msg = e.to_string();
        let already = is_already_disconnected_dbus_err(&msg);
        return BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: already,
            elapsed_ms: start.elapsed().as_millis() as u64,
            via: "dbus",
            error: (!already).then_some(msg),
        };
    }
    let rem = timeout.saturating_sub(start.elapsed());
    let (confirmed, _) =
        wait_for_bt_disconnect(rem, BT_DISCONNECT_POLL_INTERVAL, || {
            match dev_proxy.get::<bool>("org.bluez.Device1", "Connected") {
                Ok(conn_state) => conn_state,
                Err(e) => !is_already_disconnected_dbus_err(&e.to_string()),
            }
        });
    BtAclDisconnectResult {
        peer_mac: Some(peer_mac.to_string()),
        confirmed,
        elapsed_ms: start.elapsed().as_millis() as u64,
        via: "dbus",
        error: None,
    }
}
