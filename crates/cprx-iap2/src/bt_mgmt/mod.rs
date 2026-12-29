// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Linux Kernel Bluetooth Management API (`HCI_CHANNEL_CONTROL`) &
//! Direct `AF_BLUETOOTH` / `BTPROTO_RFCOMM` fast-connect / immediate ACL disconnect.
//!
//! Eliminates two major BlueZ D-Bus cold-connect bottlenecks while staying 100%
//! head-unit-agnostic and falling back transparently to BlueZ D-Bus on miss or error:
//! 1. **Zero-D-Bus Direct RFCOMM (`BTPROTO_RFCOMM` + `BT_SECURITY_MEDIUM`):**
//!    Brings up `hci0` (`SET_BREDR`, `SET_SSP`, `SET_SECURE_CONN`, `SET_CONNECTABLE`,
//!    `SET_FAST_CONNECTABLE`, `LOAD_LINK_KEYS`, `SET_POWERED`) if not already powered, then
//!    dials the cached `(peer_mac, rc_channel)` directly — skipping BlueZ's `psm=1` SDP query
//!    and `L2CAP Config Timeout` (`-800 to -1,300 ms`), and allowing `dbus-daemon` +
//!    `bluetoothd` to boot cleanly after early splash/guest init.
//! 2. **Immediate `MGMT_OP_DISCONNECT (0x0014)`:**
//!    Tears down BR/EDR ACL immediately after `BT_RFCOMM_CLOSED` (`~50–155 ms` on
//!    hardware vs `1,800–2,700 ms` via BlueZ `Device1.Disconnect()`).

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(test)]
mod tests;

use crate::bt_cache::BluezLinkKey;

// Standard Linux kernel Bluetooth Management UAPI constants (`include/net/bluetooth/mgmt.h`)
pub const MGMT_HDR_SIZE: usize = 6;
pub const MGMT_OP_READ_INFO: u16 = 0x0004;
pub const MGMT_OP_SET_POWERED: u16 = 0x0005;
pub const MGMT_OP_SET_CONNECTABLE: u16 = 0x0007;
pub const MGMT_OP_SET_FAST_CONNECTABLE: u16 = 0x0008;
pub const MGMT_OP_SET_SSP: u16 = 0x000B;
pub const MGMT_OP_LOAD_LINK_KEYS: u16 = 0x0012;
pub const MGMT_OP_DISCONNECT: u16 = 0x0014;
pub const MGMT_OP_SET_BREDR: u16 = 0x002A;
pub const MGMT_OP_SET_SECURE_CONN: u16 = 0x002D;

pub const MGMT_EV_CMD_COMPLETE: u16 = 0x0001;
pub const MGMT_EV_CMD_STATUS: u16 = 0x0002;

pub const MGMT_STATUS_SUCCESS: u8 = 0x00;
pub const MGMT_STATUS_NOT_CONNECTED: u8 = 0x02;
/// Returned by Linux 6.x/7.x `net/bluetooth/mgmt.c` `disconnect_sync()` via
/// `mgmt_status(-ENOTCONN)` when the target peer ACL is already disconnected.
pub const MGMT_STATUS_DISCONNECTED: u8 = 0x0E;
pub const MGMT_STATUS_NOT_POWERED: u8 = 0x0F;
pub const MGMT_STATUS_INVALID_INDEX: u8 = 0x11;

/// Returns `true` when a Linux `MGMT_OP_DISCONNECT (0x0014)` completion status confirms
/// the target peer has no active BR/EDR ACL link (`SUCCESS`, `NOT_CONNECTED`, `DISCONNECTED`,
/// or `NOT_POWERED`). Real failures (e.g. `FAILED 0x03`, `TIMEOUT 0x08`, `INVALID_PARAMS 0x0D`)
/// return `false`.
#[inline]
pub const fn is_mgmt_disconnect_confirmed(status: u8) -> bool {
    matches!(
        status,
        MGMT_STATUS_SUCCESS
            | MGMT_STATUS_NOT_CONNECTED
            | MGMT_STATUS_DISCONNECTED
            | MGMT_STATUS_NOT_POWERED
    )
}

pub const MGMT_SETTING_POWERED: u32 = 1 << 0;
pub const MGMT_SETTING_CONNECTABLE: u32 = 1 << 1;
pub const MGMT_SETTING_FAST_CONNECTABLE: u32 = 1 << 2;
pub const MGMT_SETTING_SSP: u32 = 1 << 6;
pub const MGMT_SETTING_BREDR: u32 = 1 << 7;
pub const MGMT_SETTING_SECURE_CONN: u32 = 1 << 11;

const COLD_POWER_SETTINGS_MASK: u32 = MGMT_SETTING_BREDR
    | MGMT_SETTING_SSP
    | MGMT_SETTING_SECURE_CONN
    | MGMT_SETTING_CONNECTABLE
    | MGMT_SETTING_FAST_CONNECTABLE;

pub const BDADDR_BREDR: u8 = 0x00;

/// Parses `"hci0"` -> `Some(0)`, `"hci1"` -> `Some(1)`.
pub fn parse_hci_index(hci: &str) -> Option<u16> {
    hci.trim().strip_prefix("hci")?.parse::<u16>().ok()
}

/// Converts standard display-order MAC `[AA, BB, CC, DD, EE, FF]` to Linux `bdaddr_t` little-endian byte order.
#[inline]
pub fn mac_to_bdaddr_le(mac: [u8; 6]) -> [u8; 6] {
    [mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]]
}

/// Converts Linux `bdaddr_t` little-endian bytes back to display-order MAC `[AA, BB, CC, DD, EE, FF]`.
#[inline]
pub fn bdaddr_le_to_mac(le: [u8; 6]) -> [u8; 6] {
    [le[5], le[4], le[3], le[2], le[1], le[0]]
}

/// Encodes one Linux Bluetooth MGMT command frame (`struct mgmt_hdr` + payload).
pub fn encode_mgmt_cmd(opcode: u16, index: u16, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MGMT_HDR_SIZE + params.len());
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&(params.len() as u16).to_le_bytes());
    out.extend_from_slice(params);
    out
}

/// Encodes `MGMT_OP_LOAD_LINK_KEYS` (`0x0012`) payload (`debug_keys = 0`).
pub fn encode_load_link_keys_params(keys: &[BluezLinkKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + keys.len() * 25);
    out.push(0u8); // debug_keys = false
    let count = keys.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&count.to_le_bytes());
    for k in keys.iter().take(usize::from(count)) {
        out.extend_from_slice(&mac_to_bdaddr_le(k.peer_mac));
        out.push(BDADDR_BREDR);
        out.push(k.key_type);
        out.extend_from_slice(&k.val);
        out.push(k.pin_len);
    }
    out
}

/// Encodes `MGMT_OP_DISCONNECT` (`0x0014`) payload (`struct mgmt_cp_disconnect`, 7 bytes).
pub fn encode_disconnect_params(peer_mac: [u8; 6]) -> [u8; 7] {
    let le = mac_to_bdaddr_le(peer_mac);
    [le[0], le[1], le[2], le[3], le[4], le[5], BDADDR_BREDR]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtReply {
    CmdComplete {
        cmd_opcode: u16,
        status: u8,
        params: Vec<u8>,
    },
    CmdStatus {
        cmd_opcode: u16,
        status: u8,
    },
    OtherEvent {
        evt_code: u16,
    },
}

/// Decodes one MGMT frame for `expected_index`. Returns `None` if malformed or for another index.
pub fn decode_mgmt_frame(buf: &[u8], expected_index: u16) -> Option<MgmtReply> {
    if buf.len() < MGMT_HDR_SIZE {
        return None;
    }
    let evt_code = u16::from_le_bytes([buf[0], buf[1]]);
    let index = u16::from_le_bytes([buf[2], buf[3]]);
    let plen = usize::from(u16::from_le_bytes([buf[4], buf[5]]));
    if index != expected_index || buf.len() < MGMT_HDR_SIZE + plen {
        return None;
    }
    let payload = &buf[MGMT_HDR_SIZE..MGMT_HDR_SIZE + plen];
    match evt_code {
        MGMT_EV_CMD_COMPLETE if payload.len() >= 3 => {
            let cmd_opcode = u16::from_le_bytes([payload[0], payload[1]]);
            let status = payload[2];
            Some(MgmtReply::CmdComplete {
                cmd_opcode,
                status,
                params: payload[3..].to_vec(),
            })
        }
        MGMT_EV_CMD_STATUS if payload.len() >= 3 => {
            let cmd_opcode = u16::from_le_bytes([payload[0], payload[1]]);
            let status = payload[2];
            Some(MgmtReply::CmdStatus { cmd_opcode, status })
        }
        _ => Some(MgmtReply::OtherEvent { evt_code }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MgmtControllerInfo {
    pub adapter_mac: [u8; 6],
    pub supported_settings: u32,
    pub current_settings: u32,
}

impl MgmtControllerInfo {
    pub fn is_powered(&self) -> bool {
        (self.current_settings & MGMT_SETTING_POWERED) != 0
    }
}

/// Parses `MGMT_OP_READ_INFO` (`0x0004`) reply parameters (`bdaddr[6]`, `version`, `manufacturer`,
/// `supported_settings`, `current_settings`, ...).
pub fn parse_read_info_reply(params: &[u8]) -> Option<MgmtControllerInfo> {
    if params.len() < 17 {
        return None;
    }
    let le: [u8; 6] = params[0..6].try_into().ok()?;
    let supported_settings = u32::from_le_bytes([params[9], params[10], params[11], params[12]]);
    let current_settings = u32::from_le_bytes([params[13], params[14], params[15], params[16]]);
    Some(MgmtControllerInfo {
        adapter_mac: bdaddr_le_to_mac(le),
        supported_settings,
        current_settings,
    })
}

/// Ordered Linux MGMT actions needed to power on a cold `hci` controller
/// (strictly BEFORE `bluetoothd` starts) while never touching an already-powered adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdPowerPlan {
    /// Controller is already powered; leave kernel settings and link keys untouched.
    AlreadyPowered,
    /// Cold controller requiring link-key load, `MGMT_OP_SET_POWERED`, and enabling the
    /// missing `MGMT_SETTING_*` bits present in `enable_settings`.
    PowerOn { enable_settings: u32 },
}

impl ColdPowerPlan {
    #[inline]
    pub const fn needs_power_on(self) -> bool {
        matches!(self, Self::PowerOn { .. })
    }

    #[inline]
    pub const fn needs_setting(self, setting: u32) -> bool {
        match self {
            Self::AlreadyPowered => false,
            Self::PowerOn { enable_settings } => (enable_settings & setting) != 0,
        }
    }
}

pub fn plan_cold_power_on(info: &MgmtControllerInfo) -> ColdPowerPlan {
    if info.is_powered() {
        return ColdPowerPlan::AlreadyPowered;
    }
    let enable_settings =
        info.supported_settings & !info.current_settings & COLD_POWER_SETTINGS_MASK;
    ColdPowerPlan::PowerOn { enable_settings }
}

/// Cross-platform classification of a `connect(2)` / `SO_ERROR` errno returned by a direct
/// `AF_BLUETOOTH` `BTPROTO_RFCOMM` dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectRfcommErrnoClass {
    ChannelRefused,
    AuthFailed,
    TimedOut,
    Unavailable,
}

/// Classifies a `connect(2)` / `SO_ERROR` errno from a direct `BTPROTO_RFCOMM` dial.
///
/// Linux `net/bluetooth/lib.c` (`bt_to_errno`) maps `HCI_ERROR_AUTH_FAILURE` (`0x05`) to
/// `EACCES`, `HCI_ERROR_PIN_OR_KEY_MISSING` (`0x06`) to `EBADE` (`52`, `"Invalid exchange"`),
/// and `HCI_ERROR_PAIRING_NOT_ALLOWED` (`0x18`) to `EPERM` (`EKEYREJECTED` (`129`) is also
/// classified as auth failure for defensive coverage).
pub const fn classify_direct_rfcomm_errno(so_err: i32) -> DirectRfcommErrnoClass {
    #[cfg(target_os = "linux")]
    const EBADE_CODE: i32 = libc::EBADE;
    #[cfg(not(target_os = "linux"))]
    const EBADE_CODE: i32 = 52;
    #[cfg(target_os = "linux")]
    const EKEYREJECTED_CODE: i32 = libc::EKEYREJECTED;
    #[cfg(not(target_os = "linux"))]
    const EKEYREJECTED_CODE: i32 = 129;

    match so_err {
        libc::ECONNREFUSED => DirectRfcommErrnoClass::ChannelRefused,
        libc::EACCES | libc::EPERM | EBADE_CODE | EKEYREJECTED_CODE => {
            DirectRfcommErrnoClass::AuthFailed
        }
        libc::ETIMEDOUT | libc::EHOSTDOWN | libc::EHOSTUNREACH => DirectRfcommErrnoClass::TimedOut,
        _ => DirectRfcommErrnoClass::Unavailable,
    }
}

/// Outcome of a direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` connection attempt.
#[derive(Debug)]
pub enum DirectRfcommOutcome {
    Connected(std::os::unix::io::RawFd),
    /// Remote peer refused the cached RFCOMM server channel (`ECONNREFUSED`, e.g. iOS rotated it).
    ChannelRefused,
    /// Bluetooth link authentication or security rejected (`EACCES`, `EPERM`, `EBADE`,
    /// `EKEYREJECTED`, e.g. mismatched or missing LinkKey).
    AuthFailed(String),
    /// Timed out waiting for peer ACL/RFCOMM (phone not yet in range or radio busy).
    TimedOut,
    /// Aborted because CarPlay went active, disconnect hold armed, or daemon stopped.
    Aborted,
    /// Kernel socket / transport unavailable (fall back cleanly to BlueZ D-Bus).
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MgmtDisconnectOutcome {
    pub confirmed: bool,
    pub elapsed_ms: u64,
    pub status: u8,
}
