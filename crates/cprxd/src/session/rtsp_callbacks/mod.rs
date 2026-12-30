// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprx-rtsp` server callbacks bridging RTSP lifecycle, Screen/Audio streams, Modes, and Wi-Fi iAP2.

mod iap2;
mod media;

#[cfg(any(feature = "sim", test))]
pub(crate) use iap2::map_iap2_maneuver;
#[cfg(test)]
pub(super) use iap2::map_iap2_route_state;

use super::SharedRuntimeState;
use super::telemetry::format_wire_modes_summary;
use crate::ipc::{
    ContinuityEvent, Entity, HidInputMode, MainAudioModeSnapshot, ModeStateSnapshot,
    NmeaSentenceMask, ScreenModeSnapshot, SpeechMode, SpeechState,
};
use crate::log;
use crate::{cprx_err, cprx_info, cprx_life};
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use cprx_rtsp::events::{EventTelemetryKind, ReverseEventSender};
use cprx_rtsp::info::AccessoryInfoConfig;
use cprx_rtsp::rtsp_wire::SessionLivenessSnapshot;
use cprx_rtsp::server::{
    AudioStreamPorts, AudioStreamSetup, RtspCallbacks, ScreenStreamSetup, WireModesState,
};
use cprx_rtsp::timesync::TimeSyncConfig;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub(super) fn snapshot_from_wire_modes(
    m: &WireModesState,
    screen_accessory_override: bool,
) -> ModeStateSnapshot {
    let map_e = |v: u8| {
        if v == 1 {
            Entity::Controller
        } else {
            Entity::Accessory
        }
    };
    let map_opt_e = |v: u8| match v {
        1 => Some(Entity::Controller),
        2 => Some(Entity::Accessory),
        _ => None,
    };
    let speech = match (map_opt_e(m.speech_entity), m.speech_mode) {
        (Some(entity), 1) => Some(SpeechState {
            entity,
            mode: SpeechMode::Speaking,
        }),
        (Some(entity), 2) => Some(SpeechState {
            entity,
            mode: SpeechMode::Recognizing,
        }),
        _ => None,
    };
    let screen = if screen_accessory_override {
        ScreenModeSnapshot {
            screen_owner: Entity::Accessory,
            screen_permanent_owner: Entity::Accessory,
            screen_borrowed: false,
        }
    } else {
        ScreenModeSnapshot {
            screen_owner: map_e(m.screen_entity),
            screen_permanent_owner: map_e(m.screen_permanent),
            screen_borrowed: m.screen_entity != m.screen_permanent,
        }
    };
    ModeStateSnapshot {
        carplay_connected: true,
        screen,
        main_audio: MainAudioModeSnapshot {
            main_audio_owner: map_e(m.main_audio_entity),
            main_audio_permanent_owner: map_e(m.main_audio_permanent),
            main_audio_borrowed: m.main_audio_entity != m.main_audio_permanent,
        },
        turn_by_turn: map_opt_e(m.turn_by_turn_entity),
        phone_call: map_opt_e(m.phone_call_entity),
        speech,
        reverse_active: false,
    }
}

/// Bridges `cprx-rtsp` server callbacks into `SharedRuntimeState`.
pub struct DaemonRtspCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl RtspCallbacks for DaemonRtspCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.state.build_info_config()
    }

    fn info_bplist_bytes(&self) -> Arc<[u8]> {
        if self.state.info.oem_icon_count() == 0 {
            let label = self.state.info.oem_label_or(&self.state.cfg.oem_icon_label);
            cprx_life!(
                "OEM_ICONS_EMPTY",
                "dir={:?} label={label:?} detail=\"sending /info without oemIcons\"",
                self.state.cfg.oem_icon_dir
            );
        }
        self.state.cached_info_bplist_bytes()
    }

    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        iap2::build_wifi_iap2_config(&self.state)
    }

    fn ev_ac_vo(&self) -> bool {
        self.state.cfg.options.ev_ac_vo
    }

    fn touch_drag_max_inflight(&self) -> usize {
        self.state.cfg.display.touch_drag_inflight
    }

    fn timesync_config(&self) -> TimeSyncConfig {
        self.state.cfg.timesync_cfg
    }

    fn oem_return_take_screen(&self) -> bool {
        self.state.cfg.options.oem_return_take_screen
    }

    fn should_suppress_incoming_session(&self) -> bool {
        self.state.is_mdns_autoconnect_suppressed() || self.state.is_call_hijack_deferred()
    }

    fn should_suppress_incoming_peer(&self, peer_ip: IpAddr) -> bool {
        self.state.is_peer_ip_suppressed(peer_ip)
    }

    fn allow_pair_setup(&self) -> bool {
        self.state.is_pair_setup_allowed()
    }

    fn on_pair_setup_denied(&self, peer: &str) {
        cprx_life!(
            "PAIR_SETUP_DENIED",
            "peer={peer} reason=no_bt_handoff paired_controllers={}",
            self.state
                .store
                .lock()
                .map(|s| s.paired_count())
                .unwrap_or(0)
        );
        if !self.state.session_ctl.is_active() {
            self.state.restore_bt_coex("pair_setup_denied");
            self.state.clear_bt_paging_pause();
        }
    }

    fn should_allow_verified_controller(&self, controller_id: &str, peer_ip: IpAddr) -> bool {
        self.state
            .should_allow_verified_controller(controller_id, peer_ip)
    }

    fn on_verified_session_peer(&self, controller_id: &str, peer_ip: IpAddr) {
        self.state
            .record_active_session_peer(controller_id, peer_ip);
    }

    fn on_rtsp_suppressed(&self, peer: &str) {
        self.state.log_reconnect_suppressed("rtsp", peer);
    }

    fn on_rtsp_accepted(&self, peer: &str) {
        log::emit_boot_stage("rtsp_accept", Some(peer));
        self.state.touch_carplay_incoming();
        self.state.try_persist_mfi_cert_cache();
        self.state.try_flush_pending_store();
        // Always pause outbound `/ctrl-int/1/connect` invites while an RTSP handshake is active
        // (even when `should_defer_preauth_rtsp_radio_switch()` defers BT coex/paging changes);
        // `on_rtsp_closed(false)` immediately clears the pause if a pre-auth probe closes.
        self.state.pause_ctrl_inviter(Duration::from_secs(4));
        if (self.state.has_eligible_paired_controllers() || self.state.is_pair_setup_allowed())
            && !self.state.should_defer_preauth_rtsp_radio_switch()
        {
            self.state.pause_bt_paging(Duration::from_secs(12));
            self.state.enter_wifi_coex_off("rtsp_accept");
        }
    }

    fn on_rtsp_closed(&self, session_installed: bool) {
        // Release any temporary handshake invite pause immediately when a pre-auth probe
        // (e.g. GET /info txtAirPlay) closes so CarPlayCtrlInviter never stalls for 4 s!
        if !session_installed && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
        }
    }

    fn on_pair_verify_ok(&self, controller_id: &str) {
        log::emit_boot_stage("pair_verify_ok", Some(controller_id));
        self.state.associate_verified_controller(controller_id);
        self.state.cancel_bt_post_creds_rfcomm_hold();
        self.state.pause_bt_paging(Duration::from_secs(10));
        self.state.enter_wifi_coex_off("pair_verify_ok");
        if self.state.cfg.options.bt_disable_on_iap2 && !self.state.is_bt_bootstrap_in_flight() {
            let bt_mac = self.state.lookup_mac_for_controller(controller_id);
            if bt_mac.is_some() || !self.state.has_suppressed_peers() {
                self.state.disconnect_bt_acl_keep_cache(bt_mac);
            }
        }
    }

    fn on_pair_verify_failed(&self, reason: &str) {
        cprx_life!("CARPLAY_PAIR_VERIFY_FAIL", "reason={reason}");
    }

    fn on_auth_setup_ok(&self) {
        log::emit_boot_stage("auth_setup_ok", None);
    }

    fn on_info_sent(&self, bytes: usize) {
        log::emit_boot_stage("info_sent", Some(&format!("{bytes}B")));
    }

    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        log::emit_boot_stage("rtsp_setup", device_name);
        self.state.reset_hid_session_flags();
        self.state.pause_bt_paging(Duration::from_secs(10));
        cprx_life!("RTSP_SETUP", "device={device_name:?}");
    }

    fn on_session_live(&self, device_name: Option<String>, _event_tx: ReverseEventSender) {
        log::inc_sessions_connected();
        let (peer_ip, bt_mac) = self.state.active_session_peer_meta();
        cprx_life!(
            "SESSION_CONNECTED",
            "device={device_name:?} wireless=true peer_ip={peer_ip:?} bt_mac={bt_mac:?}"
        );
        self.state.try_persist_mfi_cert_cache();
        self.state.try_flush_pending_store();
        if let Ok(mut g) = self.state.live_device_name.lock() {
            *g = device_name.clone();
        }
        self.state.clear_logged_modes();
        self.state.reset_route_guidance_log();
        self.state.mark_hid_session_reset();
        self.state.location.reset_for_new_session();
        let entered_live_coex = self.state.policy.on_session_live(&self.state.stop);
        self.state.cancel_coex_watchdog();
        if entered_live_coex {
            self.state.emit_radio_priority(true);
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.state.bt_ctl() {
            ctl.set_wifi_carplay_active(true);
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::SessionState {
                connected: true,
                device_name,
                wireless: true,
                peer_ip,
                bt_mac,
            });
        // Defer Wi-Fi iAP2 (`start_wifi_iap2`) until AFTER `SCREEN_FIRST_IDR` (with a 600 ms
        // deadline fallback serviced by `cprx-control`'s `poll(2)` loop if Screen stream doesn't
        // open) so MFi I2C never contends with `SETUP Screen` / first H.264 IDR frame.
        let sess_gen = self
            .state
            .session_gen
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if self.state.cfg.iap2.wifi_iap2 {
            self.state
                .arm_iap2_defer(sess_gen, Duration::from_millis(600));
        }
    }

    fn on_session_liveness_summary(&self, reason: &str, snap: SessionLivenessSnapshot) {
        cprx_life!(
            "SESSION_LIVENESS",
            "reason={reason} uptime_ms={} rtsp_idle_ms={} kplv_idle_ms={:?} ts_idle_ms={:?} screen_idle_ms={:?} ev_idle_ms={:?} rtsp_rx={} kplv_rx={} ts_rx={}",
            snap.uptime_ms,
            snap.rtsp_idle_ms,
            snap.kplv_idle_ms,
            snap.ts_idle_ms,
            snap.screen_idle_ms,
            snap.event_idle_ms,
            snap.rtsp_rx,
            snap.keepalive_rx,
            snap.timesync_rx
        );
    }

    fn on_session_ended(&self, reason: &str) {
        self.state.session_gen.fetch_add(1, Ordering::SeqCst);
        self.state.cancel_iap2_defer();
        let (trims, xruns, ring) = self
            .state
            .audio_mixer()
            .map(|m| (m.trim_count(), m.xrun_count(), m.ring_stats()))
            .unwrap_or((0, 0, Default::default()));
        cprx_life!(
            "SESSION_DISCONNECTED",
            "reason={reason} audio_trims={trims} alsa_xruns={xruns} media_underruns={} alt_underruns={} drift_ppm={} ring_ms={}",
            ring.media_underruns,
            ring.alt_underruns,
            ring.media_drift_ppm,
            ring.media_ring_ms
        );
        if let Ok(mut g) = self.state.live_device_name.lock() {
            *g = None;
        }
        self.state.clear_logged_modes();
        self.state.reset_route_guidance_log();
        self.state.clear_active_session_peer();
        let was_loc_active = self.state.location.take_active_and_reset();
        self.state.reset_hid_session_flags();
        self.state.mark_hid_session_reset();
        media::close_all_audio_streams(&self.state);
        self.state.media.clear_nav_split_hold();
        if let Some(m) = self.state.audio_mixer() {
            m.reset_session();
        }
        let from_disconnect_cmd = self.state.policy.take_disconnect_cmd_active();
        if !from_disconnect_cmd && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
            #[cfg(target_os = "linux")]
            self.state.boost_mdns_discovery();
        }
        self.state.restore_bt_coex("session_ended");
        self.state.clear_carplay_incoming();
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.state.bt_ctl() {
            ctl.set_wifi_carplay_active(false);
        }
        self.state.clear_phone_time_on_session_end();
        if was_loc_active {
            self.state
                .continuity_out
                .push(ContinuityEvent::LocationControl {
                    active: false,
                    mask: NmeaSentenceMask::default(),
                });
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
                peer_ip: None,
                bt_mac: None,
            });
    }

    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        media::setup_screen(&self.state, setup)
    }

    fn on_teardown_screen(&self) {
        media::teardown_screen(&self.state);
    }

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        media::setup_audio(&self.state, setup)
    }

    fn on_teardown_audio(&self, stream_type: u8) {
        media::teardown_audio(&self.state, stream_type);
    }

    fn on_flush_audio(&self) {
        if let Some(m) = self.state.audio_mixer() {
            m.flush();
        }
        cprx_info!("RTSP FLUSH audio");
    }

    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        let hw_split_bypass = self
            .state
            .audio_mixer()
            .map(|m| m.on_duck_audio(volume_db, duration_ms))
            .unwrap_or(false);
        cprx_life!(
            "CARPLAY_AUDIO_DUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0} hw_split_bypass={hw_split_bypass}"
        );
    }

    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Some(m) = self.state.audio_mixer() {
            m.on_unduck_audio(volume_db, duration_ms);
        }
        cprx_life!(
            "CARPLAY_AUDIO_UNDUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0}"
        );
    }

    fn on_modes_changed(&self, m: &WireModesState) {
        if self.state.record_modes_transition(m) {
            cprx_life!("MODES_CHANGED", "dir=ios {}", format_wire_modes_summary(m));
        }
        // Preempt AltAudioState and purge buffered Media whenever Siri speech or PhoneCall mode
        // is active (§11.2) so stale music cannot bleed onto the louder Voice/Call channel.
        let siri_or_call = m.speech_entity != 0 || m.phone_call_entity != 0;
        if let Some(mixer) = self.state.audio_mixer() {
            mixer.set_modes_preemption(siri_or_call);
        }
        let snapshot = snapshot_from_wire_modes(m, false);
        self.state
            .continuity_out
            .push(ContinuityEvent::ModesChanged { snapshot });
    }

    fn on_oem_return_icon(&self, m: &WireModesState) {
        // Hot-screen OEM Return Icon tap: override ONLY screen ownership to Accessory while
        // preserving active phone_call, turn_by_turn, speech, and main_audio state!
        self.state.mark_screen_expect_teardown();
        self.state.session_ctl.set_timesync_screen_active(false);
        let snapshot = snapshot_from_wire_modes(m, true);
        cprx_life!(
            "OEM_RETURN_ICON_TAP",
            "hot_screen={}",
            !self.state.cfg.options.oem_return_take_screen
        );
        self.state
            .continuity_out
            .push(ContinuityEvent::ModesChanged { snapshot });
    }

    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        let m = match mode {
            1 => HidInputMode::Character,
            2 => HidInputMode::Scrolling,
            3 => HidInputMode::ScrollingWithCharacters,
            4 => HidInputMode::DialPad,
            _ => HidInputMode::Default,
        };
        self.state
            .continuity_out
            .push(ContinuityEvent::HidSetInputMode {
                uuid: uuid.to_string(),
                mode: m,
            });
    }

    fn on_disable_bluetooth(&self, device_id: &str) {
        let disconnect_acl = self.state.cfg.options.bt_disable_on_iap2;
        let action = if disconnect_acl {
            "disconnect_acl_and_suppress_paging"
        } else {
            "suppress_paging_only"
        };
        let safe_id: String = device_id
            .chars()
            .take(64)
            .map(|c| if c.is_ascii_graphic() { c } else { '.' })
            .collect();
        cprx_life!("DISABLE_BLUETOOTH", "device_id={safe_id} action={action}");
        self.state.pause_bt_paging(Duration::from_secs(10));
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.state.bt_ctl() {
            let mac = if device_id.is_empty() {
                None
            } else {
                Some(device_id.to_string())
            };
            ctl.disable_bluetooth_for_session(mac, disconnect_acl);
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::DisableBluetooth {
                device_id: device_id.to_string(),
            });
    }

    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        iap2::handle_wifi_iap2_event(&self.state, event);
    }

    fn on_log_info(&self, msg: &str) {
        cprx_info!("{msg}");
    }

    fn on_log_warn(&self, msg: &str) {
        cprx_err!("{msg}");
    }

    fn on_event_telemetry(&self, kind: EventTelemetryKind, detail: &str) {
        cprx_life!(kind.as_tag(), "{detail}");
    }
}
