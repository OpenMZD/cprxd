// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus ownership tracking, adapter configuration, and profile/agent registration.

#[cfg(feature = "bluez-dbus")]
use super::shared::{BluezConfig, BtStatusEvent};
#[cfg(feature = "bluez-dbus")]
use crate::bt_cache::parse_mac;
#[cfg(feature = "bluez-dbus")]
use dbus::arg::{PropMap, RefArg, Variant, prop_cast};
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::Connection;
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
#[cfg(feature = "bluez-dbus")]
use std::collections::HashMap;
#[cfg(feature = "bluez-dbus")]
use std::time::Duration;

#[cfg(feature = "bluez-dbus")]
pub const IAP2_ACCESSORY_UUID: &str = "00000000-deca-fade-deca-deafdecacaff";
#[cfg(feature = "bluez-dbus")]
pub const IAP2_PHONE_UUID: &str = "00000000-deca-fade-deca-deafdecacafe";
#[cfg(feature = "bluez-dbus")]
pub const CARPLAY_ACCESSORY_EIR_UUID: &str = "ec884348-cd41-40a2-9727-575d50bf1fd3";
#[cfg(feature = "bluez-dbus")]
pub const IAP2_RFCOMM_CHANNEL: u16 = 19;

#[cfg(feature = "bluez-dbus")]
pub(super) const IAP2_SERVER_PROFILE_PATH: &str = "/org/bluez/iap_server";
#[cfg(feature = "bluez-dbus")]
pub(super) const IAP2_CLIENT_PROFILE_PATH: &str = "/org/bluez/iap_client";
#[cfg(feature = "bluez-dbus")]
pub(super) const CARPLAY_EIR_PROFILE_PATH: &str = "/org/cprxd/carplay_eir";
#[cfg(feature = "bluez-dbus")]
pub(super) const AGENT_PATH: &str = "/org/cprxd/agent";

#[cfg(feature = "bluez-dbus")]
const IAP2_SDP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<record>
  <attribute id="0x0001">
    <sequence>
      <uuid value="00000000-deca-fade-deca-deafdecacaff"/>
    </sequence>
  </attribute>
  <attribute id="0x0004">
    <sequence>
      <sequence>
        <uuid value="0x0100"/>
      </sequence>
      <sequence>
        <uuid value="0x0003"/>
        <uint8 value="19"/>
      </sequence>
    </sequence>
  </attribute>
  <attribute id="0x0009">
    <sequence>
      <sequence>
        <uuid value="0x1101"/>
        <uint16 value="0x0102"/>
      </sequence>
    </sequence>
  </attribute>
  <attribute id="0x0100">
    <text value="Wireless iAP"/>
  </attribute>
</record>"#;

/// Action derived from a D-Bus `org.freedesktop.DBus.NameOwnerChanged` signal for `org.bluez`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BluezOwnerAction {
    Noop,
    WentOffline,
    NeedsReregister,
}

/// Tracks the active D-Bus unique owner of `org.bluez` so `bluetoothd` restarts reliably trigger
/// profile & CarPlay EIR re-registration without duplicate startup registrations.
#[derive(Debug, Default)]
pub struct BluezOwnerTracker {
    current_owner: Option<String>,
}

impl BluezOwnerTracker {
    pub fn new(initial_owner: Option<String>) -> Self {
        Self {
            current_owner: initial_owner.filter(|s| !s.is_empty()),
        }
    }

    pub fn current_owner(&self) -> Option<&str> {
        self.current_owner.as_deref()
    }

    pub fn on_name_owner_changed(&mut self, name: &str, new_owner: &str) -> BluezOwnerAction {
        if name != "org.bluez" {
            return BluezOwnerAction::Noop;
        }
        if new_owner.is_empty() {
            if self.current_owner.take().is_some() {
                BluezOwnerAction::WentOffline
            } else {
                BluezOwnerAction::Noop
            }
        } else if self.current_owner.as_deref() == Some(new_owner) {
            BluezOwnerAction::Noop
        } else {
            self.current_owner = Some(new_owner.to_string());
            BluezOwnerAction::NeedsReregister
        }
    }
}

/// Returns `true` if a BlueZ `RegisterProfile` / `RegisterAgent` D-Bus error is
/// `org.bluez.Error.AlreadyExists`, making partial-failure retries and startup restart
/// re-registrations 100% idempotent (never livelocking on an already-registered endpoint).
pub fn is_bluez_already_exists_err(err_name: Option<&str>, msg: &str) -> bool {
    err_name == Some("org.bluez.Error.AlreadyExists") || msg.contains("AlreadyExists")
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn device_path_to_mac(dev_path: &str) -> Option<String> {
    let tail = dev_path.rsplit('/').next()?;
    let raw = tail.strip_prefix("dev_")?;
    let mac = raw.replace('_', ":");
    parse_mac(&mac)?;
    Some(mac.to_ascii_uppercase())
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn mac_to_device_path(hci: &str, mac: &str) -> String {
    format!(
        "/org/bluez/{}/dev_{}",
        hci,
        mac.to_ascii_uppercase().replace(':', "_")
    )
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn bluez_has_owner(conn: &Connection) -> bool {
    let dbus_proxy = conn.with_proxy(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        Duration::from_secs(1),
    );
    dbus_proxy
        .method_call::<(bool,), _, _, _>("org.freedesktop.DBus", "NameHasOwner", ("org.bluez",))
        .map(|(owned,)| owned)
        .unwrap_or(false)
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn get_bluez_owner(conn: &Connection) -> Option<String> {
    let dbus_proxy = conn.with_proxy(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        Duration::from_secs(1),
    );
    dbus_proxy
        .method_call::<(String,), _, _, _>("org.freedesktop.DBus", "GetNameOwner", ("org.bluez",))
        .ok()
        .map(|(owner,)| owner)
        .filter(|s| !s.is_empty())
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn set_adapter_bool(
    proxy: &dbus::blocking::Proxy<'_, &Connection>,
    prop: &str,
    val: bool,
    on_status: &dyn Fn(BtStatusEvent),
) {
    if let Err(e) = proxy.set("org.bluez.Adapter1", prop, val) {
        on_status(BtStatusEvent::Error(format!(
            "Adapter1.Set({prop}={val}) failed: {e}"
        )));
    }
}

#[cfg(feature = "bluez-dbus")]
fn set_adapter_string(
    proxy: &dbus::blocking::Proxy<'_, &Connection>,
    prop: &str,
    val: &str,
    on_status: &dyn Fn(BtStatusEvent),
) {
    if let Err(e) = proxy.set("org.bluez.Adapter1", prop, val.to_string()) {
        on_status(BtStatusEvent::Error(format!(
            "Adapter1.Set({prop}={val:?}) failed: {e}"
        )));
    }
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn probe_and_configure_adapter(
    conn: &Connection,
    adapter_path: &str,
    cfg: &BluezConfig,
    wifi_active: bool,
    on_status: &dyn Fn(BtStatusEvent),
) -> Option<(String, bool, bool)> {
    let proxy = conn.with_proxy("org.bluez", adapter_path, Duration::from_secs(2));
    // Single D-Bus `Properties.GetAll("org.bluez.Adapter1")` round-trip instead of 4 sequential calls.
    let props = proxy.get_all("org.bluez.Adapter1").ok()?;
    let addr = prop_cast::<String>(&props, "Address")?.clone();
    parse_mac(&addr)?;
    let already_powered = prop_cast::<bool>(&props, "Powered")
        .copied()
        .unwrap_or(false);
    let cur_alias = prop_cast::<String>(&props, "Alias").map(String::as_str);
    let mut d = prop_cast::<bool>(&props, "Discoverable")
        .copied()
        .unwrap_or(false);
    let mut p = prop_cast::<bool>(&props, "Pairable")
        .copied()
        .unwrap_or(false);

    if !already_powered {
        set_adapter_bool(&proxy, "Powered", true, on_status);
    }
    if cfg.manage_discoverable {
        if cur_alias != Some(cfg.alias.as_str()) {
            set_adapter_string(&proxy, "Alias", &cfg.alias, on_status);
        }
        let want_open = !wifi_active;
        if p != want_open {
            set_adapter_bool(&proxy, "Pairable", want_open, on_status);
            p = want_open;
        }
        if d != want_open {
            set_adapter_bool(&proxy, "Discoverable", want_open, on_status);
            d = want_open;
        }
    }
    Some((addr.to_ascii_uppercase(), d, p))
}

#[cfg(feature = "bluez-dbus")]
fn register_ssp_agent(
    bluez_root: &dbus::blocking::Proxy<'_, &Connection>,
    on_status: &dyn Fn(BtStatusEvent),
) -> bool {
    let Ok(agent_path) = dbus::Path::new(AGENT_PATH) else {
        return true;
    };
    let mut ok = true;
    if let Err(e) = bluez_root.method_call::<(), _, _, _>(
        "org.bluez.AgentManager1",
        "RegisterAgent",
        (agent_path.clone(), "NoInputNoOutput"),
    ) && !is_bluez_already_exists_err(e.name(), &e.to_string())
    {
        ok = false;
        on_status(BtStatusEvent::Error(format!(
            "AgentManager1.RegisterAgent failed: {e}"
        )));
    }
    if let Err(e) = bluez_root.method_call::<(), _, _, _>(
        "org.bluez.AgentManager1",
        "RequestDefaultAgent",
        (agent_path,),
    ) {
        ok = false;
        on_status(BtStatusEvent::Error(format!(
            "AgentManager1.RequestDefaultAgent failed: {e}"
        )));
    }
    ok
}

#[cfg(feature = "bluez-dbus")]
fn register_profile_endpoint(
    bluez_root: &dbus::blocking::Proxy<'_, &Connection>,
    path: &str,
    uuid: &str,
    opts: PropMap,
    label: &str,
    on_status: &dyn Fn(BtStatusEvent),
) -> bool {
    let Ok(dbus_path) = dbus::Path::new(path) else {
        return true;
    };
    if let Err(e) = bluez_root.method_call::<(), _, _, _>(
        "org.bluez.ProfileManager1",
        "RegisterProfile",
        (dbus_path, uuid, opts),
    ) && !is_bluez_already_exists_err(e.name(), &e.to_string())
    {
        on_status(BtStatusEvent::Error(format!(
            "RegisterProfile {label} failed: {e}"
        )));
        return false;
    }
    true
}

#[cfg(feature = "bluez-dbus")]
pub(super) fn register_bluez_profiles(
    conn: &Connection,
    cfg: &BluezConfig,
    on_status: &dyn Fn(BtStatusEvent),
) -> bool {
    let bluez_root = conn.with_proxy("org.bluez", "/org/bluez", Duration::from_secs(3));
    let mut all_ok = true;

    // Register SSP Agent1 only when explicitly opted in (`CPRX_BT_MANAGE_AGENT=1`)
    // so the host supervisor stays the sole default BlueZ pairing agent.
    if cfg.manage_agent {
        all_ok &= register_ssp_agent(&bluez_root, on_status);
    }

    // Register iAP2 Accessory Server Profile (inbound from iPhone, ch 19 + SDP XML).
    let mut srv_opts: PropMap = HashMap::new();
    srv_opts.insert(
        "Role".into(),
        Variant(Box::new("server".to_string()) as Box<dyn RefArg>),
    );
    srv_opts.insert(
        "Channel".into(),
        Variant(Box::new(IAP2_RFCOMM_CHANNEL) as Box<dyn RefArg>),
    );
    srv_opts.insert(
        "RequireAuthentication".into(),
        Variant(Box::new(true) as Box<dyn RefArg>),
    );
    srv_opts.insert(
        "RequireAuthorization".into(),
        Variant(Box::new(false) as Box<dyn RefArg>),
    );
    srv_opts.insert(
        "ServiceRecord".into(),
        Variant(Box::new(IAP2_SDP_XML.to_string()) as Box<dyn RefArg>),
    );
    all_ok &= register_profile_endpoint(
        &bluez_root,
        IAP2_SERVER_PROFILE_PATH,
        IAP2_ACCESSORY_UUID,
        srv_opts,
        "iAP2 server",
        on_status,
    );

    // Register iAP2 Phone Client Profile (outbound ConnectProfile to iPhone ...deafdecacafe).
    // Omit Channel, ServiceRecord, and AutoConnect so BlueZ resolves the peer's channel via SDP
    // without unsolicited `ext_connect()` glare.
    let mut cli_opts: PropMap = HashMap::new();
    cli_opts.insert(
        "Role".into(),
        Variant(Box::new("client".to_string()) as Box<dyn RefArg>),
    );
    all_ok &= register_profile_endpoint(
        &bluez_root,
        IAP2_CLIENT_PROFILE_PATH,
        IAP2_PHONE_UUID,
        cli_opts,
        "iAP2 client",
        on_status,
    );

    // Register CarPlay EIR UUID so iOS Settings -> General -> CarPlay discovers the head unit.
    let mut eir_opts: PropMap = HashMap::new();
    eir_opts.insert(
        "Role".into(),
        Variant(Box::new("server".to_string()) as Box<dyn RefArg>),
    );
    eir_opts.insert(
        "Name".into(),
        Variant(Box::new("CarPlay".to_string()) as Box<dyn RefArg>),
    );
    all_ok &= register_profile_endpoint(
        &bluez_root,
        CARPLAY_EIR_PROFILE_PATH,
        CARPLAY_ACCESSORY_EIR_UUID,
        eir_opts,
        "CarPlay EIR",
        on_status,
    );

    all_ok
}
