// SPDX-License-Identifier: GPL-3.0-or-later
//! RTSP stream setup descriptors and host-daemon callback trait (`RtspCallbacks`).

use super::modes::WireModesState;
use crate::bplist;
use crate::events::{EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT, EventTelemetryKind, ReverseEventSender};
use crate::info::{AccessoryInfoConfig, InitialMainAudioPolicy, build_info_plist};
use crate::rtsp_wire::SessionLivenessSnapshot;
use crate::timesync::TimeSyncConfig;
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

/// Disposition returned by [`RtspCallbacks::on_disable_bluetooth`] after verifying the peer's
/// authoritative Bluetooth MAC inside an active HAP-encrypted RTSP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisableBluetoothAction {
    /// Identity verified or unconstrained; keep the active CarPlay session running.
    Continue,
    /// Peer's Bluetooth MAC mismatched the provisional first-pair target; immediately disconnect
    /// the imposter session.
    RejectImposter,
}

/// Callbacks wired by `cprxd` to connect RTSP session events to Media, HID, BlueZ, and Continuity IPC.
pub trait RtspCallbacks: Send + Sync + 'static {
    fn info_config(&self) -> AccessoryInfoConfig;
    /// Returns the encoded `GET /info` binary plist paired atomically with the exact
    /// [`InitialMainAudioPolicy`] encoded inside those bytes (eliminating TOCTOU races between
    /// `/info` serialization and `SetAudioOutputReady` transitions).
    fn info_bplist_snapshot(&self) -> (Arc<[u8]>, InitialMainAudioPolicy) {
        let cfg = self.info_config();
        let initial_main_audio = cfg.initial_main_audio;
        let info = build_info_plist(&cfg);
        (
            bplist::encode(&info).unwrap_or_default().into(),
            initial_main_audio,
        )
    }
    fn info_bplist_bytes(&self) -> Arc<[u8]> {
        self.info_bplist_snapshot().0
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig>;
    fn ev_ac_vo(&self) -> bool;
    /// Maximum simultaneously unacknowledged coalesceable mid-drag touch reports (`1..=6`).
    fn touch_drag_max_inflight(&self) -> usize {
        EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT
    }
    /// Adaptive RTCP TimeSync cadence configuration for wireless radio keep-awake.
    fn timesync_config(&self) -> TimeSyncConfig {
        TimeSyncConfig::default()
    }
    fn oem_return_take_screen(&self) -> bool;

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
    /// Invoked strictly AFTER `POST /pair-setup` M5 verifies the controller signature and strictly
    /// BEFORE `PairingStore` is mutated. Returning `false` rejects concurrent races or attempts to
    /// overwrite a controller already mapped to another peer, with zero store writes.
    fn on_pair_setup_authorize(
        &self,
        _controller_id: &str,
        _existing_mapped_mac: Option<&str>,
        _previous_ltpk: Option<[u8; 32]>,
        _peer_ip: IpAddr,
    ) -> bool {
        true
    }
    /// Invoked when `POST /pair-setup` M6 fails to persist or write to the TCP socket after
    /// `on_pair_setup_authorize` consumed the single-use first-pair token, restoring the prior
    /// store state and reopening the token cleanly for retry.
    fn on_pair_setup_aborted(&self, _controller_id: &str, _previous_ltpk: Option<[u8; 32]>) {}
    fn on_pair_setup_denied(&self, _peer: &str) {}
    /// Returns `true` when a HAP Pair-Verify authenticated `controller_id` from `peer_ip` is
    /// allowed to take over CarPlay (rejects suppressed phones or non-target phones during a
    /// targeted `ConnectSession`).
    fn should_allow_verified_controller(&self, _controller_id: &str, _peer_ip: IpAddr) -> bool {
        true
    }
    fn on_verified_session_peer(&self, _session_id: u64, _controller_id: &str, _peer_ip: IpAddr) {}
    fn on_rtsp_suppressed(&self, _peer: &str) {}

    fn on_rtsp_accepted(&self, _peer: &str) {}
    fn on_rtsp_closed(&self, _session_installed: bool) {}
    fn on_pair_verify_ok(&self, _session_id: u64, _controller_id: &str, _peer_ip: IpAddr) {}
    fn on_pair_verify_failed(&self, reason: &str);
    fn on_auth_setup_ok(&self) {}
    fn on_info_sent(&self, _bytes: usize) {}
    fn on_rtsp_setup_start(&self, device_name: Option<&str>);
    fn on_session_live(
        &self,
        session_id: u64,
        device_name: Option<String>,
        event_tx: ReverseEventSender,
    );
    fn on_session_liveness_summary(&self, _reason: &str, _snap: SessionLivenessSnapshot) {}
    fn on_session_ended(&self, session_id: u64, reason: &str);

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
    fn on_disable_bluetooth(
        &self,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        device_id: &str,
    ) -> DisableBluetoothAction;
    fn on_wifi_iap2_event(&self, event: Iap2Event);
    fn on_log_info(&self, msg: &str);
    /// Always-on warning/failure diagnostic callback (visible even when `CPRX_VERBOSE=0`).
    fn on_log_warn(&self, msg: &str) {
        self.on_log_info(msg);
    }
    /// Always-on Reverse Event TCP and TimeSync structured telemetry.
    fn on_event_telemetry(&self, _kind: EventTelemetryKind, _detail: &str) {}
    /// Always-on `MainAudio` withholding lifecycle telemetry (visible even when `CPRX_VERBOSE=0`).
    fn on_main_audio_hold(&self, _detail: &str) {}
}
