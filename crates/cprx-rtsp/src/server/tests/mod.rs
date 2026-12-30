// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for RTSP server modes, `RtspSessionPhase`, `ActiveSessionControl`, `SETUP`, and `/command`.

mod main_audio_hold;
mod modes_and_phase;
mod setup_and_command;

use super::callbacks::{
    AudioStreamPorts, AudioStreamSetup, DisableBluetoothAction, RtspCallbacks, ScreenStreamSetup,
};
use super::modes::WireModesState;
use crate::events::ReverseEventSender;
use crate::info::AccessoryInfoConfig;
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;

pub(super) struct MockRtspCallbacks {
    pub(super) captured_screen: Mutex<Option<ScreenStreamSetup>>,
    pub(super) captured_audio: Mutex<Option<AudioStreamSetup>>,
    pub(super) infos: Mutex<Vec<String>>,
    pub(super) warns: Mutex<Vec<String>>,
    pub(super) hold_logs: Mutex<Vec<String>>,
    pub(super) modes_history: Mutex<Vec<WireModesState>>,
    pub(super) fail_setup: bool,
    pub(super) ev_ac_vo_enabled: bool,
}

impl MockRtspCallbacks {
    pub(super) fn new(fail_setup: bool) -> Self {
        Self {
            captured_screen: Mutex::new(None),
            captured_audio: Mutex::new(None),
            infos: Mutex::new(Vec::new()),
            warns: Mutex::new(Vec::new()),
            hold_logs: Mutex::new(Vec::new()),
            modes_history: Mutex::new(Vec::new()),
            fail_setup,
            ev_ac_vo_enabled: false,
        }
    }
}

impl RtspCallbacks for MockRtspCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        unreachable!()
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        None
    }
    fn ev_ac_vo(&self) -> bool {
        self.ev_ac_vo_enabled
    }
    fn oem_return_take_screen(&self) -> bool {
        false
    }
    fn on_pair_verify_failed(&self, _reason: &str) {}
    fn on_rtsp_setup_start(&self, _device_name: Option<&str>) {}
    fn on_session_live(
        &self,
        _session_id: u64,
        _device_name: Option<String>,
        _tx: ReverseEventSender,
    ) {
    }
    fn on_session_ended(&self, _session_id: u64, _reason: &str) {}
    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        if self.fail_setup {
            return Err(io::Error::other("vpu busy"));
        }
        *self.captured_screen.lock().unwrap() = Some(setup);
        Ok(50000)
    }
    fn on_teardown_screen(&self) {}
    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        if self.fail_setup {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported audioFormat bitmask 0x{:x}", setup.audio_format),
            ));
        }
        let want_ctrl = setup.stream_type == 102 || setup.peer_control_port.is_some();
        *self.captured_audio.lock().unwrap() = Some(setup);
        Ok(AudioStreamPorts {
            data_port: 50102,
            control_port: want_ctrl.then_some(50103),
        })
    }
    fn on_teardown_audio(&self, _stream_type: u8) {}
    fn on_flush_audio(&self) {}
    fn on_duck_audio(&self, _v: f64, _d: f64) {}
    fn on_unduck_audio(&self, _v: f64, _d: f64) {}
    fn on_modes_changed(&self, m: &WireModesState) {
        self.modes_history.lock().unwrap().push(m.clone());
    }
    fn on_oem_return_icon(&self, _m: &WireModesState) {}
    fn on_hid_set_input_mode(&self, _uuid: &str, _mode: u8) {}
    fn on_disable_bluetooth(
        &self,
        _session_id: u64,
        _controller_id: Option<&str>,
        _peer_ip: IpAddr,
        _id: &str,
    ) -> DisableBluetoothAction {
        DisableBluetoothAction::Continue
    }
    fn on_wifi_iap2_event(&self, _ev: Iap2Event) {}
    fn on_log_info(&self, msg: &str) {
        self.infos.lock().unwrap().push(msg.to_string());
    }
    fn on_log_warn(&self, msg: &str) {
        self.warns.lock().unwrap().push(msg.to_string());
    }
    fn on_main_audio_hold(&self, detail: &str) {
        self.hold_logs.lock().unwrap().push(detail.to_string());
    }
}
