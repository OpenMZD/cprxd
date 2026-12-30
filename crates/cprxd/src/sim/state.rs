// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator session, mode, location, and synthetic VPU state.

use super::SimRunStats;
use super::dsl::{DEFAULT_BT_MAC, DEFAULT_DEVICE_NAME};
use super::ingress::SimLocationState;
use crate::config::EnvConfig;
use crate::cprx_life;
use crate::ipc::{
    BorrowReason, CallDirection, CallStatus, CarPlayCallState, CarPlayManeuverType,
    CarPlayRouteGuidance, CarPlayRouteState, ContinuityEvent, ControlServer, Entity,
    MainAudioModeSnapshot, ModeChangeRequest, ModeStateSnapshot, ModeTransferType,
    ResourceTransfer, ScreenModeSnapshot,
};
use crate::log;
use cprx_iap2::control::LocationMask;
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

const DEFAULT_PEER_IP: &str = "192.0.2.10";
const DEFAULT_CALL_UUID: &str = "00000000-0000-4000-8000-000000000001";

/// Minimal valid H.264 Annex-B SPS (NAL 7) + PPS (NAL 8) + IDR (NAL 5) test frame.
pub(super) const SYNTHETIC_H264_IDR: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x0A, 0xDD, 0xC4, // SPS
    0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80, // PPS
    0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x33, 0xFF, // IDR
];

pub(super) struct SimOptions {
    pub(super) run_dir: PathBuf,
    pub(super) vpu_sock_path: PathBuf,
    pub(super) display_width: u16,
    pub(super) display_height: u16,
    pub(super) oem_return_take_screen: bool,
}

pub(super) struct SimActivePeer {
    pub(super) device_name: String,
    pub(super) bt_mac: String,
    pub(super) vpu_stream: Option<UnixStream>,
}

pub(super) struct SimState {
    pub(super) opts: SimOptions,
    pub(super) active_peer: Option<SimActivePeer>,
    pub(super) last_device_name: String,
    pub(super) last_bt_mac: String,
    pub(super) paired_macs: Vec<String>,
    pub(super) wifi_priority: bool,
    pub(super) alt_audio_active: bool,
    pub(super) location: SimLocationState,
    pub(super) audio_output_ready: bool,
    pub(super) modes: ModeStateSnapshot,
    pub(super) call: CarPlayCallState,
    pub(super) guidance: Option<CarPlayRouteGuidance>,
    pub(super) stats: SimRunStats,
}

impl SimState {
    pub(super) fn new(cfg: &EnvConfig) -> Self {
        Self {
            opts: SimOptions {
                run_dir: cfg.run_dir.clone(),
                vpu_sock_path: cfg.vpu_stream_sock.clone(),
                display_width: cfg.display.width,
                display_height: cfg.display.height,
                oem_return_take_screen: cfg.options.oem_return_take_screen,
            },
            active_peer: None,
            last_device_name: DEFAULT_DEVICE_NAME.into(),
            last_bt_mac: DEFAULT_BT_MAC.into(),
            paired_macs: Vec::new(),
            wifi_priority: false,
            alt_audio_active: false,
            location: SimLocationState::default(),
            audio_output_ready: !cfg.audio.start_audio_output_unready,
            modes: Self::base_modes(false, !cfg.audio.start_audio_output_unready),
            call: Self::idle_call(),
            guidance: None,
            stats: SimRunStats::default(),
        }
    }

    pub(super) fn is_connected(&self) -> bool {
        self.active_peer.is_some()
    }

    pub(super) fn active_bt_mac(&self) -> Option<&str> {
        self.active_peer.as_ref().map(|p| p.bt_mac.as_str())
    }

    pub(super) fn base_modes(connected: bool, audio_output_ready: bool) -> ModeStateSnapshot {
        let screen_owner = if connected {
            Entity::Controller
        } else {
            Entity::Accessory
        };
        let audio_owner = if connected && audio_output_ready {
            Entity::Controller
        } else {
            Entity::Accessory
        };
        ModeStateSnapshot {
            carplay_connected: connected,
            screen: ScreenModeSnapshot {
                screen_owner,
                screen_permanent_owner: screen_owner,
                screen_borrowed: false,
            },
            main_audio: MainAudioModeSnapshot {
                main_audio_owner: audio_owner,
                main_audio_permanent_owner: audio_owner,
                main_audio_borrowed: false,
            },
            turn_by_turn: None,
            phone_call: None,
            speech: None,
            reverse_active: false,
        }
    }

    pub(super) fn idle_call() -> CarPlayCallState {
        CarPlayCallState {
            status: CallStatus::Idle,
            call_uuid: None,
            display_name: None,
            started_mono_ms: None,
            direction: None,
            muted: false,
        }
    }

    pub(super) fn empty_guidance(
        route_state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
    ) -> CarPlayRouteGuidance {
        CarPlayRouteGuidance {
            route_state,
            maneuver,
            distance_to_maneuver_m: None,
            distance_units: None,
            road_name: None,
            current_road_name: None,
            destination_name: None,
            speed_limit_kph: None,
            eta_seconds: None,
            distance_display: None,
            maneuver_state: None,
            driving_side_left: None,
            junction_type: None,
            junction_exit_angle_deg: None,
            maneuver_raw_code: None,
        }
    }

    pub(super) fn session_event(&self) -> ContinuityEvent {
        match &self.active_peer {
            Some(peer) => ContinuityEvent::SessionState {
                connected: true,
                device_name: Some(peer.device_name.clone()),
                wireless: true,
                peer_ip: Some(DEFAULT_PEER_IP.into()),
                bt_mac: Some(peer.bt_mac.clone()),
            },
            None => ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
                peer_ip: None,
                bt_mac: None,
            },
        }
    }

    pub(super) fn initial_control_events(&self) -> Vec<ContinuityEvent> {
        let mut evs = vec![
            ContinuityEvent::RadioPriority {
                wifi_priority: self.wifi_priority,
            },
            self.session_event(),
            ContinuityEvent::ModesChanged {
                snapshot: self.modes.clone(),
            },
        ];
        if self.is_connected() {
            if self.alt_audio_active {
                evs.push(ContinuityEvent::AltAudioState { active: true });
            }
            if self.call.status != CallStatus::Idle {
                evs.push(ContinuityEvent::CallState {
                    call: self.call.clone(),
                });
            }
            if let Some(ref g) = self.guidance {
                evs.push(ContinuityEvent::RouteGuidance {
                    guidance: g.clone(),
                });
            }
            if self.location.active {
                evs.push(SimLocationState::location_event(true, self.location.mask));
            }
        }
        evs
    }

    fn touch_carplay_incoming(&self) {
        let p = self.opts.run_dir.join("carplay-incoming");
        if fs::symlink_metadata(&p).is_ok() {
            return;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let _ = opts.open(&p);
    }

    pub(super) fn clear_carplay_incoming(&self) {
        let p = self.opts.run_dir.join("carplay-incoming");
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
            let _ = fs::remove_file(&p);
        }
    }

    pub(super) fn write_synthetic_vpu_keyframe(&mut self) {
        let Some(ref mut peer) = self.active_peer else {
            return;
        };
        if peer.vpu_stream.is_none()
            && let Ok(stream) = UnixStream::connect(&self.opts.vpu_sock_path)
        {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            peer.vpu_stream = Some(stream);
        }
        if let Some(ref mut stream) = peer.vpu_stream {
            let len = (SYNTHETIC_H264_IDR.len() as u32).to_le_bytes();
            if stream.write_all(&len).is_err()
                || stream.write_all(SYNTHETIC_H264_IDR).is_err()
                || stream.flush().is_err()
            {
                peer.vpu_stream = None;
            }
        }
    }

    pub(super) fn emit(&self, server: &mut ControlServer, evt: ContinuityEvent) {
        server.broadcast_event(log::mono_ms(), &evt);
    }

    pub(super) fn emit_modes(&self, server: &mut ControlServer) {
        self.emit(
            server,
            ContinuityEvent::ModesChanged {
                snapshot: self.modes.clone(),
            },
        );
    }

    fn clear_session_substates(&mut self, server: &mut ControlServer) {
        if self.alt_audio_active {
            self.alt_audio_active = false;
            self.emit(server, ContinuityEvent::AltAudioState { active: false });
        }
        if self.call.status != CallStatus::Idle {
            self.call = Self::idle_call();
            self.emit(
                server,
                ContinuityEvent::CallState {
                    call: self.call.clone(),
                },
            );
        }
        if self.guidance.take().is_some() {
            self.emit(
                server,
                ContinuityEvent::RouteGuidance {
                    guidance: Self::empty_guidance(
                        CarPlayRouteState::NotSet,
                        CarPlayManeuverType::NoTurn,
                    ),
                },
            );
        }
        if self.location.reset_and_was_active() {
            self.emit(
                server,
                SimLocationState::location_event(false, LocationMask::default()),
            );
        }
    }

    pub(super) fn attach(
        &mut self,
        server: &mut ControlServer,
        device_name: String,
        bt_mac: String,
    ) {
        if self.is_connected() {
            self.disconnect(server, "reattach");
        } else {
            self.clear_session_substates(server);
        }
        self.last_device_name = device_name.clone();
        self.last_bt_mac = bt_mac.clone();
        if !self
            .paired_macs
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&bt_mac))
        {
            self.paired_macs.push(bt_mac.clone());
        }
        self.active_peer = Some(SimActivePeer {
            device_name,
            bt_mac,
            vpu_stream: None,
        });
        self.wifi_priority = true;
        self.modes = Self::base_modes(true, self.audio_output_ready);
        log::inc_sessions_connected();
        self.touch_carplay_incoming();
        self.write_synthetic_vpu_keyframe();
        cprx_life!("SESSION_CONNECTED", "sim=true");
        self.emit(
            server,
            ContinuityEvent::RadioPriority {
                wifi_priority: true,
            },
        );
        self.emit(server, self.session_event());
        self.emit_modes(server);
    }

    pub(super) fn disconnect(&mut self, server: &mut ControlServer, reason: &str) {
        let was_connected = self.active_peer.take().is_some();
        self.clear_carplay_incoming();
        self.clear_session_substates(server);
        self.modes = Self::base_modes(false, self.audio_output_ready);
        self.wifi_priority = false;
        if was_connected {
            cprx_life!("SESSION_DISCONNECTED", "sim=true reason={reason}");
        }
        self.emit(server, self.session_event());
        self.emit_modes(server);
        self.emit(
            server,
            ContinuityEvent::RadioPriority {
                wifi_priority: false,
            },
        );
    }

    fn apply_resource_transfer(
        owner: &mut Entity,
        perm: &mut Entity,
        borrowed: &mut bool,
        tr: ResourceTransfer,
    ) {
        match tr.transfer {
            ModeTransferType::Take => {
                *owner = tr.entity;
                *perm = tr.entity;
                *borrowed = false;
            }
            ModeTransferType::Borrow => {
                *owner = tr.entity;
                *borrowed = *owner != *perm;
            }
            ModeTransferType::Unborrow => {
                *owner = *perm;
                *borrowed = false;
            }
        }
    }

    pub(super) fn apply_mode_change(&mut self, req: &ModeChangeRequest) {
        if let Some(tr) = req.screen {
            Self::apply_resource_transfer(
                &mut self.modes.screen.screen_owner,
                &mut self.modes.screen.screen_permanent_owner,
                &mut self.modes.screen.screen_borrowed,
                tr,
            );
            self.modes.reverse_active = tr.transfer == ModeTransferType::Borrow
                && tr.reason == Some(BorrowReason::ReverseCamera);
        }
        if let Some(tr) = req.main_audio {
            if !self.audio_output_ready {
                self.modes.main_audio = MainAudioModeSnapshot {
                    main_audio_owner: Entity::Accessory,
                    main_audio_permanent_owner: Entity::Accessory,
                    main_audio_borrowed: false,
                };
            } else {
                Self::apply_resource_transfer(
                    &mut self.modes.main_audio.main_audio_owner,
                    &mut self.modes.main_audio.main_audio_permanent_owner,
                    &mut self.modes.main_audio.main_audio_borrowed,
                    tr,
                );
            }
        }
        if let Some(tbt) = req.turn_by_turn {
            self.modes.turn_by_turn = tbt;
        }
        if let Some(call) = req.phone_call {
            self.modes.phone_call = call;
        }
        if let Some(sp) = req.speech {
            self.modes.speech = sp;
        }
    }

    pub(super) fn set_call(
        &mut self,
        server: &mut ControlServer,
        status: CallStatus,
        caller: Option<String>,
    ) {
        self.call = if status == CallStatus::Idle {
            Self::idle_call()
        } else {
            CarPlayCallState {
                status,
                call_uuid: Some(DEFAULT_CALL_UUID.into()),
                display_name: caller.or_else(|| self.call.display_name.clone()),
                started_mono_ms: if status == CallStatus::Active {
                    Some(self.call.started_mono_ms.unwrap_or_else(log::mono_ms))
                } else {
                    None
                },
                direction: Some(match status {
                    CallStatus::Dialing => CallDirection::Outgoing,
                    CallStatus::Incoming => CallDirection::Incoming,
                    CallStatus::Active
                    | CallStatus::Holding
                    | CallStatus::Disconnecting
                    | CallStatus::Idle => self.call.direction.unwrap_or(CallDirection::Incoming),
                }),
                muted: false,
            }
        };
        self.modes.phone_call = if status == CallStatus::Idle {
            None
        } else {
            Some(Entity::Controller)
        };
        self.emit(
            server,
            ContinuityEvent::CallState {
                call: self.call.clone(),
            },
        );
        self.emit_modes(server);
    }

    pub(super) fn finish_shutdown(mut self) -> SimRunStats {
        if let Some(ref mut peer) = self.active_peer {
            peer.vpu_stream = None;
        }
        self.clear_carplay_incoming();
        cprx_life!(
            "SIM_SHUTDOWN",
            "keyframes={} hid_touch={} hid_knob={} hid_err={} loc_batches={} loc_sentences={} loc_rejected={}",
            self.stats.keyframe_requests,
            self.stats.hid_touch_count,
            self.stats.hid_knob_count,
            self.stats.hid_parse_err_count,
            self.stats.location_tx_batches,
            self.stats.location_tx_sentences,
            self.stats.location_rejected
        );
        std::mem::take(&mut self.stats)
    }
}

impl Drop for SimState {
    fn drop(&mut self) {
        if let Some(ref mut peer) = self.active_peer {
            peer.vpu_stream = None;
        }
        self.clear_carplay_incoming();
    }
}
