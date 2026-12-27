// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus signal and method-call handlers (`NameOwnerChanged`, `PropertiesChanged`,
//! `Agent1`, and `Profile1.NewConnection`).

use super::dbus_ops::{
    BluezOwnerAction, BluezOwnerTracker, IAP2_CLIENT_PROFILE_PATH, device_path_to_mac,
    get_bluez_owner,
};
use super::policy::AdapterPairingTracker;
use super::rfcomm::spawn_rfcomm_worker;
use super::shared::{BluezShared, BtStatusEvent};
use crate::bt_cache::parse_mac;
use dbus::Message;
use dbus::arg::{ArgType, Iter, OwnedFd};
use dbus::blocking::Connection;
use dbus::channel::{MatchingReceiver, Sender};
use dbus::message::MatchRule;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(target_os = "linux")]
use crate::bt_cache::{bt_rfcomm_channels_path, is_read_only_fs_err, write_bt_rfcomm_channel};

/// Subscribes to `org.freedesktop.DBus.NameOwnerChanged` strictly BEFORE querying
/// `GetNameOwner("org.bluez")` so a `bluetoothd` restart during startup is never missed.
pub(super) fn register_owner_watcher(
    conn: &Connection,
    shared: &Arc<BluezShared>,
    rereg_seq: &Arc<AtomicU32>,
) {
    let mut mr_owner = MatchRule::new_signal("org.freedesktop.DBus", "NameOwnerChanged");
    mr_owner.sender = Some("org.freedesktop.DBus".into());
    if let Err(e) = conn.add_match_no_cb(&mr_owner.match_str()) {
        shared.emit(BtStatusEvent::Error(format!(
            "D-Bus add_match(NameOwnerChanged) failed: {e}"
        )));
    }
    let owner_tracker = Arc::new(Mutex::new(BluezOwnerTracker::new(get_bluez_owner(conn))));
    let shared_sig = Arc::clone(shared);
    let rereg_sig = Arc::clone(rereg_seq);
    conn.start_receive(
        mr_owner,
        Box::new(move |msg, _conn| {
            let mut iter = msg.iter_init();
            let name = iter.read::<&str>().unwrap_or("");
            let _old_owner = iter.read::<&str>().unwrap_or("");
            let new_owner = iter.read::<&str>().unwrap_or("");
            let action = owner_tracker
                .lock()
                .map(|mut t| t.on_name_owner_changed(name, new_owner))
                .unwrap_or(BluezOwnerAction::Noop);
            match action {
                BluezOwnerAction::Noop => {}
                BluezOwnerAction::WentOffline => {
                    shared_sig.bluez_online.store(false, Ordering::SeqCst);
                    shared_sig.emit(BtStatusEvent::Error(
                        "org.bluez owner lost (bluetoothd stopped/restarting)".into(),
                    ));
                }
                BluezOwnerAction::NeedsReregister => {
                    shared_sig.bluez_online.store(true, Ordering::SeqCst);
                    rereg_sig.fetch_add(1, Ordering::SeqCst);
                }
            }
            true
        }),
    );
}

/// Subscribes to `org.freedesktop.DBus.Properties.PropertiesChanged` for `Device1`
/// (`Connected` / `ServicesResolved`) and `Adapter1` (`Discoverable` / `Pairable`).
pub(super) fn register_properties_watcher(
    conn: &Connection,
    shared: &Arc<BluezShared>,
    adapter_path: &str,
    pairing_tracker: &Arc<Mutex<AdapterPairingTracker>>,
) {
    let mr = MatchRule::new_signal("org.freedesktop.DBus.Properties", "PropertiesChanged");
    if let Err(e) = conn.add_match_no_cb(&mr.match_str()) {
        shared.emit(BtStatusEvent::Error(format!(
            "D-Bus add_match(PropertiesChanged) failed: {e}"
        )));
    }
    let shared_sig = Arc::clone(shared);
    let adapter_path_sig = adapter_path.to_string();
    let tracker_sig = Arc::clone(pairing_tracker);
    conn.start_receive(
        mr,
        Box::new(move |msg, _conn| {
            let mut iter = msg.iter_init();
            let iface_name = iter.read::<&str>().unwrap_or("");
            if iface_name == "org.bluez.Device1" {
                handle_device_properties_changed(&msg, &mut iter, &shared_sig, &tracker_sig);
            } else if !shared_sig.cfg.manage_discoverable
                && iface_name == "org.bluez.Adapter1"
                && msg.path().is_some_and(|p| *p == adapter_path_sig)
            {
                handle_adapter_properties_changed(&mut iter, &shared_sig, &tracker_sig);
            }
            true
        }),
    );
}

fn handle_device_properties_changed(
    msg: &Message,
    iter: &mut Iter<'_>,
    shared: &BluezShared,
    pairing_tracker: &Mutex<AdapterPairingTracker>,
) {
    let Some(mut arr) = iter.recurse(ArgType::Array) else {
        return;
    };
    let mut saw_connected = false;
    let mut saw_services_resolved = false;
    while let Some(mut entry) = arr.recurse(ArgType::DictEntry) {
        let key = entry.read::<&str>().unwrap_or("");
        if (key == "Connected" || key == "ServicesResolved")
            && let Some(mut var) = entry.recurse(ArgType::Variant)
            && var.get::<bool>() == Some(true)
        {
            if key == "ServicesResolved" {
                saw_services_resolved = true;
            } else {
                saw_connected = true;
            }
        }
        if !arr.next() {
            break;
        }
    }
    if !(saw_connected || saw_services_resolved) {
        return;
    }

    let peer_mac = msg.path().and_then(|p| device_path_to_mac(&p));
    if let Some(ref mac) = peer_mac
        && let Ok(mut ad) = shared.acl_disconnected.lock()
    {
        ad.on_acl_connected(mac);
    }
    if shared.wifi_carplay_active.load(Ordering::Relaxed)
        || shared.active_rfcomm.load(Ordering::Relaxed)
    {
        return;
    }

    let now = Instant::now();
    let ext_pairing = shared.is_external_pairing_active(pairing_tracker);
    let allowed = match peer_mac.as_deref() {
        Some(mac) => shared
            .hold
            .lock()
            .map(|mut h| {
                let in_pairing = h.is_explicit_pairing_active(now) || ext_pairing;
                h.policy.on_device_connected(mac, now, in_pairing)
            })
            .unwrap_or(true),
        None => shared
            .hold
            .lock()
            .map(|h| {
                let in_pairing = h.is_explicit_pairing_active(now) || ext_pairing;
                !h.policy.is_paging_suppressed(now)
                    && (in_pairing || h.policy.active_connect_target(now).is_none())
            })
            .unwrap_or(false),
    };
    if !allowed {
        return;
    }

    let wake_pager = shared
        .pause_paging
        .lock()
        .map(|mut p| p.should_wake_on_device_connected(peer_mac.as_deref(), now))
        .unwrap_or(true);
    if wake_pager {
        if let Some(mac) = peer_mac
            && let Ok(mut g) = shared.last_connected_mac.lock()
        {
            *g = Some(mac);
        }
        if let Ok(mut pg) = shared.pager.lock() {
            pg.on_device_connected_signal(now, saw_services_resolved);
        }
    }
}

fn handle_adapter_properties_changed(
    iter: &mut Iter<'_>,
    shared: &BluezShared,
    pairing_tracker: &Mutex<AdapterPairingTracker>,
) {
    let Some(mut arr) = iter.recurse(ArgType::Array) else {
        return;
    };
    let mut disc_upd = None;
    let mut pair_upd = None;
    while let Some(mut entry) = arr.recurse(ArgType::DictEntry) {
        let key = entry.read::<&str>().unwrap_or("");
        if (key == "Discoverable" || key == "Pairable")
            && let Some(mut var) = entry.recurse(ArgType::Variant)
            && let Some(val) = var.get::<bool>()
        {
            if key == "Discoverable" {
                disc_upd = Some(val);
            } else {
                pair_upd = Some(val);
            }
        }
        if !arr.next() {
            break;
        }
    }
    if (disc_upd.is_some() || pair_upd.is_some())
        && let Ok(mut tr) = pairing_tracker.lock()
        && let Some(active) = tr.update(disc_upd, pair_upd)
    {
        shared.emit(BtStatusEvent::AdapterPairingWindow { active });
    }
}

/// Registers the incoming D-Bus method-call handler for `Agent1` and `Profile1` strictly BEFORE
/// calling `ProfileManager1.RegisterProfile`.
pub(super) fn register_method_call_handler(
    conn: &Connection,
    shared: &Arc<BluezShared>,
    pairing_tracker: &Arc<Mutex<AdapterPairingTracker>>,
) {
    let shared_c = Arc::clone(shared);
    let tracker_c = Arc::clone(pairing_tracker);
    conn.start_receive(
        MatchRule::new_method_call(),
        Box::new(move |msg, conn| {
            let iface = msg.interface().map(|i| i.to_string()).unwrap_or_default();
            let member = msg.member().map(|m| m.to_string()).unwrap_or_default();
            if iface == "org.bluez.Agent1" {
                handle_agent_call(&msg, conn, &member, &shared_c);
            } else if iface == "org.bluez.Profile1" {
                if member == "NewConnection" {
                    handle_profile_new_connection(&msg, conn, &shared_c, &tracker_c);
                } else if conn.send(msg.method_return()).is_err() {
                    shared_c.emit(BtStatusEvent::Error(format!(
                        "D-Bus Profile1.{member} reply send failed"
                    )));
                }
            }
            true
        }),
    );
}

fn handle_agent_call(msg: &Message, conn: &Connection, member: &str, shared: &BluezShared) {
    let reply = match member {
        "RequestPinCode" => msg.method_return().append1("0000"),
        "RequestPasskey" => msg.method_return().append1(0u32),
        _ => msg.method_return(),
    };
    if conn.send(reply).is_err() {
        shared.emit(BtStatusEvent::Error(format!(
            "D-Bus Agent1.{member} reply send failed"
        )));
    }
}

fn handle_profile_new_connection(
    msg: &Message,
    conn: &Connection,
    shared: &Arc<BluezShared>,
    pairing_tracker: &Mutex<AdapterPairingTracker>,
) {
    let mut iter = msg.iter_init();
    let dev_path = iter
        .read::<dbus::Path<'_>>()
        .map(|p| p.to_string())
        .unwrap_or_default();
    let owned_fd = iter.read::<OwnedFd>().ok();
    let peer_mac = device_path_to_mac(&dev_path).unwrap_or_else(|| "00:00:00:00:00:00".into());

    // Never run redundant BT iAP2 Wi-Fi bootstrap while Wi-Fi CarPlay is already live.
    if shared.wifi_carplay_active.load(Ordering::Relaxed) {
        if conn
            .send(msg.error(
                &dbus::strings::ErrorName::from("org.bluez.Error.Rejected"),
                c"wifi_carplay_active: ignoring redundant BT iAP2 bootstrap",
            ))
            .is_err()
        {
            shared.emit(BtStatusEvent::Error(format!(
                "D-Bus Profile1.NewConnection reject send failed for {peer_mac}"
            )));
        }
        return;
    }

    let now = Instant::now();
    let ext_pairing = shared.is_external_pairing_active(pairing_tracker);
    let allowed = if parse_mac(&peer_mac).is_some() && peer_mac != "00:00:00:00:00:00" {
        shared
            .hold
            .lock()
            .map(|mut h| {
                let in_pairing = h.is_explicit_pairing_active(now) || ext_pairing;
                h.policy
                    .on_inbound_profile_connection(&peer_mac, now, in_pairing)
            })
            .unwrap_or(true)
    } else {
        shared
            .hold
            .lock()
            .map(|h| {
                let in_pairing = h.is_explicit_pairing_active(now) || ext_pairing;
                in_pairing
                    || (h.policy.active_connect_target(now).is_none()
                        && (!h.policy.is_user_disconnected()
                            || h.policy.suppressed_mac().is_none()))
            })
            .unwrap_or(true)
    };
    if !allowed {
        if conn
            .send(msg.error(
                &dbus::strings::ErrorName::from("org.bluez.Error.Rejected"),
                c"reconnect_suppressed: suppressing held peer reconnect",
            ))
            .is_err()
        {
            shared.emit(BtStatusEvent::Error(format!(
                "D-Bus Profile1.NewConnection suppress-reply send failed for {peer_mac}"
            )));
        }
        return;
    }

    if conn.send(msg.method_return()).is_err() {
        shared.emit(BtStatusEvent::Error(format!(
            "D-Bus Profile1.NewConnection ack send failed for {peer_mac}"
        )));
    }
    accept_profile_fd(msg, owned_fd, peer_mac, shared);
}

fn accept_profile_fd(
    msg: &Message,
    owned_fd: Option<OwnedFd>,
    peer_mac: String,
    shared: &Arc<BluezShared>,
) {
    let Some(ofd) = owned_fd else {
        shared.emit(BtStatusEvent::Error(format!(
            "Profile1.NewConnection missing RFCOMM fd for {peer_mac}"
        )));
        return;
    };
    let is_client_profile = msg.path().is_some_and(|p| &*p == IAP2_CLIENT_PROFILE_PATH);
    // SAFETY: `ofd` is a live `OwnedFd` delivered by D-Bus `Profile1.NewConnection`; duplicating
    // it with `F_DUPFD_CLOEXEC` yields an independent cloexec descriptor for `cprx-iap2-bt`.
    let dup_fd = unsafe { libc::fcntl(ofd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        shared.emit(BtStatusEvent::Error(format!(
            "Profile1.NewConnection F_DUPFD_CLOEXEC failed for {peer_mac}: {}",
            std::io::Error::last_os_error()
        )));
        return;
    }

    // Learn iPhone's outbound `IAP2_PHONE_UUID` RFCOMM channel ONLY on the outbound client
    // profile (never pollute the cache with our own inbound server channel 19).
    #[cfg(target_os = "linux")]
    if is_client_profile
        && parse_mac(&peer_mac).is_some()
        && peer_mac != "00:00:00:00:00:00"
        && let Some(ch) = crate::bt_mgmt::linux::get_rfcomm_peer_channel(dup_fd)
    {
        if let Ok(mut rc) = shared.refused_rfcomm.lock() {
            rc.clear_peer(&peer_mac);
        }
        let ch_path = bt_rfcomm_channels_path(&shared.cfg.bt_cache_path);
        if let Err(e) = write_bt_rfcomm_channel(&ch_path, &peer_mac, ch)
            && !is_read_only_fs_err(&e)
        {
            shared.emit(BtStatusEvent::Error(format!(
                "write bt-rfcomm-channels cache failed: {e}"
            )));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = is_client_profile;

    let Some(active_guard) = shared.try_claim_active_rfcomm() else {
        // SAFETY: `dup_fd` was just created by `fcntl(F_DUPFD_CLOEXEC)` above and is exclusively
        // owned here because another RFCOMM worker already holds `active_rfcomm`.
        unsafe {
            libc::close(dup_fd);
        }
        return;
    };
    spawn_rfcomm_worker(dup_fd, peer_mac, true, shared, active_guard);
}
