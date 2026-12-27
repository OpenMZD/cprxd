// SPDX-License-Identifier: GPL-3.0-or-later
//! RTSP stream setup descriptors and host-daemon callback trait (`RtspCallbacks`).

use super::modes::WireModesState;
use crate::bplist;
use crate::events::ReverseEventSender;
use crate::info::{AccessoryInfoConfig, build_info_plist};
use crate::rtsp_wire::SessionLivenessSnapshot;
use crate::timesync::TimeSyncConfig;
use cprx_hid::wake::WakeNotifier;
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct ScreenStreamSetup {
    pub stream_connection_id: u64,
    pub latency_ms: Option<u64>,
    pub raw_keys: Vec<String>,
    pub shared_secret: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct AudioStreamSetup {
    pub stream_type: u8, // 100, 101, 102
    pub stream_connection_id: u64,
    pub audio_format: u64,
    pub audio_type: String,
    pub audio_latency_ms: u64,
    pub input: bool,
    pub spf: u32,
    pub ct: Option<u64>,
    pub audio_buffer_size: Option<u64>,
    pub raw_keys: Vec<String>,
    pub peer_ip: IpAddr,
    pub peer_scope_id: u32,
    pub peer_data_port: Option<u16>,
    pub peer_control_port: Option<u16>,
    pub shared_secret: [u8; 32],
}

/// Local UDP ports returned by [`RtspCallbacks::on_setup_audio`] and encoded into the RTSP
/// `SETUP` stream response dictionary (`dataPort`, plus `controlPort` when bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioStreamPorts {
    pub data_port: u16,
    pub control_port: Option<u16>,
}

/// Callbacks wired by `cprxd` to connect RTSP session events to Media, HID, BlueZ, and Continuity IPC.
pub trait RtspCallbacks: Send + Sync + 'static {
    fn info_config(&self) -> AccessoryInfoConfig;
    fn info_bplist_bytes(&self) -> Arc<[u8]> {
        let info = build_info_plist(&self.info_config());
        bplist::encode(&info).unwrap_or_default().into()
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig>;
    fn ev_ac_vo(&self) -> bool;
    /// When `true` (`CPRX_EV_STOP_WAIT=1`), caps Reverse Event `POST /command` to strict
    /// 1-in-flight stop-and-wait; when `false` (default), pipelines up to 6 in-flight commands
    /// in strict FIFO wire order so rapid Commander rotary spins stream without RTT stalls.
    fn ev_stop_wait(&self) -> bool {
        false
    }
    /// Adaptive RTCP TimeSync cadence configuration for wireless radio keep-awake.
    fn timesync_config(&self) -> TimeSyncConfig {
        TimeSyncConfig::default()
    }
    fn oem_return_take_screen(&self) -> bool;
    /// Optional pollable wakeup notifier signaled immediately whenever an outbound HID command
    /// receives `200 OK` on the Reverse Event TCP channel.
    fn hid_ack_wake(&self) -> Option<Arc<WakeNotifier>> {
        None
    }

    /// Returns `true` when incoming CarPlay RTSP/AirPlay connections MUST be refused
    /// (e.g. while `SetPairingMode { active: true }` or a post-`DisconnectSession` hold is active).
    fn should_suppress_incoming_session(&self) -> bool {
        false
    }
    /// Returns `true` when incoming RTSP connections from a specific normalized peer IP MUST be
    /// refused (e.g. a disconnected/forgotten phone still lingering on Wi-Fi while connecting
    /// another phone).
    fn should_suppress_incoming_peer(&self, _peer_ip: IpAddr) -> bool {
        false
    }
    /// Returns `true` when `POST /pair-setup` (creating a new HAP pairing) is authorized (e.g.
    /// during an active Bluetooth iAP2 handoff window). Defaults to `true` for standalone
    /// harnesses; `cprxd` enforces BT-backed authorization so forgotten phones on Wi-Fi can never
    /// silently re-pair.
    fn allow_pair_setup(&self) -> bool {
        true
    }
    fn on_pair_setup_denied(&self, _peer: &str) {}
    /// Returns `true` when a HAP Pair-Verify authenticated `controller_id` from `peer_ip` is
    /// allowed to take over CarPlay (rejects suppressed phones or non-target phones during a
    /// targeted `ConnectSession`).
    fn should_allow_verified_controller(&self, _controller_id: &str, _peer_ip: IpAddr) -> bool {
        true
    }
    fn on_verified_session_peer(&self, _controller_id: &str, _peer_ip: IpAddr) {}
    fn on_rtsp_suppressed(&self, _peer: &str) {}

    fn on_rtsp_accepted(&self, _peer: &str) {}
    fn on_rtsp_closed(&self, _session_installed: bool) {}
    fn on_pair_verify_ok(&self, _controller_id: &str) {}
    fn on_pair_verify_failed(&self, reason: &str);
    fn on_auth_setup_ok(&self) {}
    fn on_info_sent(&self, _bytes: usize) {}
    fn on_rtsp_setup_start(&self, device_name: Option<&str>);
    fn on_session_live(&self, device_name: Option<String>, event_tx: ReverseEventSender);
    fn on_session_liveness_summary(&self, _reason: &str, _snap: SessionLivenessSnapshot) {}
    fn on_session_ended(&self, reason: &str);

    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16>;
    fn on_teardown_screen(&self);

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts>;
    fn on_teardown_audio(&self, stream_type: u8);
    fn on_flush_audio(&self);
    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64);
    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64);

    fn on_modes_changed(&self, modes: &WireModesState);
    fn on_oem_return_icon(&self, modes: &WireModesState);
    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8);
    fn on_disable_bluetooth(&self, device_id: &str);
    fn on_wifi_iap2_event(&self, event: Iap2Event);
    fn on_log_info(&self, msg: &str);
    /// Always-on warning/failure diagnostic callback (visible even when `CPRX_VERBOSE=0`).
    fn on_log_warn(&self, msg: &str) {
        self.on_log_info(msg);
    }
    /// Always-on Reverse Event TCP channel telemetry (`HID_EVENT_CADENCE`, `HID_SLOW_ACK`).
    fn on_event_telemetry(&self, _tag: &str, _detail: &str) {}
}
