// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RFC 6762 / RFC 6763 mDNS responder (`_airplay._tcp.local.`) and
//! `_carplay-ctrl._tcp.local.` browser (`docs/WIRE_SPEC.md` §6).

mod cache;
#[cfg(target_os = "linux")]
mod control;
mod discovery;
mod netlink;
#[cfg(target_os = "linux")]
mod responder;
#[cfg(target_os = "linux")]
mod sockets;
#[cfg(test)]
mod tests;
mod wire;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use cache::{MdnsPeerCache, is_usable_ap_peer_ip};
#[cfg(target_os = "linux")]
pub use control::MdnsControl;
pub use discovery::{
    MDNS_BOOST_WINDOW, MDNS_BOOSTED_QUERY_INTERVAL, MDNS_BURST_SCHEDULE_MS,
    MDNS_CTRL_ANNOUNCE_THROTTLE, MDNS_NEIGH_BOOST_WINDOW, MDNS_NEIGH_BURST_COOLDOWN,
    MDNS_STALE_REFRESH_COOLDOWN, MDNS_STEADY_QUERY_INTERVAL, MDNS_TRACE_MAX_PER_CYCLE,
    MdnsDiscoveryMode, MdnsDiscoveryState, MdnsIfaceRefreshPlan, MdnsNeighborOutcome,
    MdnsPeriodicAction, MdnsPeriodicKind, MdnsSocketAction, MdnsSocketFlags,
    format_mdns_trace_neigh_active, format_mdns_trace_rx_ctrl_peer, format_mdns_trace_rx_query,
    format_mdns_trace_trigger, format_mdns_trace_tx, mdns_addr_refresh_interval,
    mdns_poll_timeout_ms, plan_mdns_iface_refresh,
};
pub use netlink::{NetlinkRouteWake, parse_netlink_route_events};
#[cfg(target_os = "linux")]
pub use responder::spawn_mdns_responder;
pub use wire::{
    ParsedQuestion, build_airplay_response, build_carplay_ctrl_query, parse_carplay_ctrl_response,
    parse_relevant_query,
};

pub const MDNS_PORT: u16 = 5353;
pub const MDNS_MCAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_ANY: u16 = 255;

pub const CLASS_IN: u16 = 1;
pub const CLASS_IN_FLUSH: u16 = 0x8001;

pub const AIRPLAY_SERVICE: &str = "_airplay._tcp.local";
pub const CARPLAY_CTRL_SERVICE: &str = "_carplay-ctrl._tcp.local";
pub const DNSSD_SERVICES_ENUM: &str = "_services._dns-sd._udp.local";

#[derive(Debug, Clone)]
pub struct MdnsServiceConfig {
    pub iface: String,
    pub instance_name: String,
    pub host_label: String,
    pub port: u16,
    pub device_id_mac: String,
    pub features: u64,
    pub flags: u32,
    pub model: String,
    pub srcvers: String,
    pub protovers: String,
    pub pi_uuid: String,
    pub pk_hex: String,
}

impl MdnsServiceConfig {
    pub fn features_txt_value(&self) -> String {
        let low = (self.features & 0xFFFF_FFFF) as u32;
        let high = (self.features >> 32) as u32;
        format!("0x{low:X},0x{high:X}")
    }

    pub fn txt_entries(&self) -> Vec<String> {
        // Exact Wireless CarPlay `_airplay._tcp` TXT set (no AppleTV `vv`/`pw` keys).
        vec![
            format!("deviceid={}", self.device_id_mac),
            format!("features={}", self.features_txt_value()),
            format!("flags=0x{:02x}", self.flags),
            format!("model={}", self.model),
            format!("pi={}", self.pi_uuid),
            format!("pk={}", self.pk_hex),
            format!("protovers={}", self.protovers),
            format!("srcvers={}", self.srcvers),
        ]
    }

    pub fn instance_fqdn(&self) -> String {
        format!("{}.{AIRPLAY_SERVICE}", self.instance_name)
    }

    pub fn host_fqdn(&self) -> String {
        format!("{}.local", self.host_label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarPlayCtrlPeer {
    pub instance: String,
    pub bt_id: Option<String>,
    pub port: u16,
    pub addrs: Vec<IpAddr>,
}
