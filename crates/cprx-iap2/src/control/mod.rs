// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Apple iAP2 Control Session (`0x40 0x40`) codec & state machine
//! (`docs/WIRE_SPEC.md` §5.3).

mod csm;
mod handoff;
mod route_guidance;
mod session;
#[cfg(test)]
mod tests;

use std::time::Duration;

pub use csm::CsmMessage;
pub use handoff::{BtCallTracker, BtHandoffPhase};
pub use route_guidance::{RouteGuidanceManeuverEntry, RouteGuidanceUpdateData};
pub use session::Iap2ControlSession;

pub const CSM_START: [u8; 2] = [0x40, 0x40];

// Authentication
pub const MSG_REQUEST_AUTH_CERT: u16 = 0xAA00;
pub const MSG_AUTH_CERT: u16 = 0xAA01;
pub const MSG_REQUEST_AUTH_CHALLENGE: u16 = 0xAA02;
pub const MSG_AUTH_RESPONSE: u16 = 0xAA03;
pub const MSG_AUTH_FAILED: u16 = 0xAA04;
pub const MSG_AUTH_SUCCEEDED: u16 = 0xAA05;

// Identification
pub const MSG_START_IDENTIFICATION: u16 = 0x1D00;
pub const MSG_IDENTIFICATION_INFO: u16 = 0x1D01;
pub const MSG_IDENTIFICATION_ACCEPTED: u16 = 0x1D02;
pub const MSG_IDENTIFICATION_REJECTED: u16 = 0x1D03;

// Wireless CarPlay Wi-Fi credential handoff
pub const MSG_REQUEST_WIFI_CONFIG: u16 = 0x5702;
pub const MSG_WIFI_CONFIG_INFO: u16 = 0x5703;

// Bluetooth connection updates
pub const MSG_START_BT_UPDATES: u16 = 0x4E03;
pub const MSG_BT_CONNECTION_UPDATE: u16 = 0x4E04;

// Location
pub const MSG_START_LOCATION: u16 = 0xFFFA;
pub const MSG_LOCATION_INFO: u16 = 0xFFFB;
pub const MSG_STOP_LOCATION: u16 = 0xFFFC;

// Route Guidance (HUD)
pub const MSG_START_ROUTE_GUIDANCE: u16 = 0x5200;
pub const MSG_ROUTE_GUIDANCE_UPDATE: u16 = 0x5201;
pub const MSG_ROUTE_GUIDANCE_MANEUVER: u16 = 0x5202;
pub const MSG_STOP_ROUTE_GUIDANCE: u16 = 0x5203;
/// ComponentID declared in `0x001E RouteGuidanceDisplayComponent` and sent in `0x5200`/`0x5203`.
pub const ROUTE_GUIDANCE_COMPONENT_ID: u16 = 5001;
/// Hard cap on cached `0x5202 RouteGuidanceManeuverUpdate` entries per active route.
pub const MAX_ROUTE_GUIDANCE_MANEUVER_CACHE: usize = 64;
/// Maximum number of `(param_id, byte_len)` entries included in wire diagnostic summaries.
pub const MAX_RAW_PARAM_SUMMARY: usize = 20;

// Telephony Call State
pub const MSG_START_CALL_STATE: u16 = 0x4154;
pub const MSG_CALL_STATE_UPDATE: u16 = 0x4155;
pub const MSG_STOP_CALL_STATE: u16 = 0x4156;
/// Maximum probe window when `0x5702 RequestWiFiConfig` arrives before the peer's initial
/// `0x4155 CallStateUpdate` snapshot while audio output is not yet ready (bounds non-call pre-wake).
pub const BT_CALL_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
/// Hard cap on simultaneously tracked active `0x4155` `CallUUID`s during Bluetooth bootstrap.
pub const MAX_TRACKED_BT_CALLS: usize = 8;

/// Returns `true` when an iAP2 `CallStateUpdate` (`0x4155`) status represents an active/in-progress
/// phone call (`1=Sending/Dialing`, `2=Ringing`, `3=Connecting`, `4=Active`, `5=Held`).
/// `0=Disconnected` and `6=Disconnecting` return `false`.
pub const fn is_call_state_active(status: u8) -> bool {
    matches!(status, 1..=5)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iap2TransportMode {
    BluetoothBootstrap,
    WifiInSession,
}

#[derive(Debug, Clone)]
pub struct Iap2SessionConfig {
    pub mode: Iap2TransportMode,
    pub name: String,
    pub model: String,
    pub manufacturer: String,
    pub serial: String,
    pub firmware_version: String,
    pub hardware_version: String,
    pub bt_mac: [u8; 6],
    pub wifi_bssid: [u8; 6],
    pub wifi_ssid: String,
    pub wifi_passphrase: String,
    pub wifi_channel: u8,
    pub enable_location: bool,
    pub enable_route_guidance: bool,
    pub enable_call_state: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocationMask {
    pub gpgga: bool,
    pub gprmc: bool,
    pub gphdt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallStateUpdateData {
    pub remote_id: Option<String>,
    pub display_name: Option<String>,
    pub status: u8,
    pub direction: Option<u8>,
    pub call_uuid: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Iap2Event {
    Authenticated,
    AuthFailed,
    Identified,
    IdentificationRejected,
    WifiCredentialsSent,
    /// Emitted when a duplicate `0x5702 RequestWiFiConfig` arrives while the previous
    /// `0x5703 WiFiConfigurationInformation` link frame is still unacknowledged in flight.
    WifiConfigRequestSuppressedInFlight {
        elapsed_ms: u64,
        unacked_count: usize,
    },
    /// Emitted when BT bootstrap defers `0x5703 WiFiConfigurationInformation` while audio output
    /// is not ready (`call_active=true`: active phone call; `false`: bounded initial probe window).
    WifiCredentialsDeferred {
        call_active: bool,
    },
    LocationControl {
        active: bool,
        mask: LocationMask,
        raw_param_ids: Vec<u16>,
    },
    RouteGuidance(Box<RouteGuidanceUpdateData>),
    /// Emitted when `0x5202` caches a non-active maneuver index (for bounded wire diagnostics
    /// without pushing a redundant `ContinuityEvent::RouteGuidance` IPC event).
    RouteGuidanceManeuverCached {
        index: u16,
        active_index: Option<u16>,
        maneuver_type: Option<u16>,
        raw_param_summary: Vec<(u16, usize)>,
    },
    CallState(CallStateUpdateData),
    /// Aggregate Bluetooth bootstrap call activity across all tracked `0x4155` `CallUUID`s
    /// (emitted strictly while BT `0x4154` call-state monitoring is active).
    BtCallActivity {
        active: bool,
    },
    /// Emitted when an unrecognized iAP2 Control Session message ID arrives.
    UnhandledMessage {
        msg_id: u16,
        param_summary: Vec<(u16, usize)>,
    },
}

impl std::fmt::Debug for Iap2Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticated => f.write_str("Authenticated"),
            Self::AuthFailed => f.write_str("AuthFailed"),
            Self::Identified => f.write_str("Identified"),
            Self::IdentificationRejected => f.write_str("IdentificationRejected"),
            Self::WifiCredentialsSent => f.write_str("WifiCredentialsSent"),
            Self::WifiConfigRequestSuppressedInFlight {
                elapsed_ms,
                unacked_count,
            } => write!(
                f,
                "WifiConfigRequestSuppressedInFlight(elapsed_ms={elapsed_ms},unacked={unacked_count})"
            ),
            Self::WifiCredentialsDeferred { call_active } => {
                write!(f, "WifiCredentialsDeferred(call_active={call_active})")
            }
            Self::LocationControl { active, .. } => write!(f, "LocationControl(active={active})"),
            Self::RouteGuidance(rg) => write!(f, "RouteGuidance(state={})", rg.route_state),
            Self::RouteGuidanceManeuverCached { index, .. } => {
                write!(f, "RouteGuidanceManeuverCached(idx={index})")
            }
            Self::CallState(cs) => write!(f, "CallState(status={})", cs.status),
            Self::BtCallActivity { active } => write!(f, "BtCallActivity(active={active})"),
            Self::UnhandledMessage { msg_id, .. } => {
                write!(f, "UnhandledMessage(0x{msg_id:04x})")
            }
        }
    }
}
