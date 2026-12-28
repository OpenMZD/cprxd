// SPDX-License-Identifier: GPL-3.0-or-later
//! Inbound `POST /command` dispatcher (`modesChanged`, `changeModes`, `requestUI`, audio ducking,
//! `disableBluetooth`, and in-session Wi-Fi iAP2 `iAPSendMessage`).

use super::callbacks::RtspCallbacks;
use super::modes::WireModesState;
use crate::bplist::{self, Plist};
use crate::events::{EventPriority, ReverseEventSender};
use crate::rtsp_wire::RtspRequest;
use crate::timesync::TimeSyncBoostHandle;
use cprx_iap2::control::Iap2ControlSession;
use cprx_iap2::link::{Iap2Link, LinkStreamParser};
use cprx_mfi::MfiProvider;
use std::sync::{Arc, Mutex};

/// Encapsulated in-session Wi-Fi iAP2 link/parser/control channel state.
pub(super) struct WifiIap2Channel {
    link: Arc<Mutex<Option<Iap2Link>>>,
    parser: LinkStreamParser,
    ctrl: Option<Iap2ControlSession>,
}

impl WifiIap2Channel {
    pub(super) fn new(ctrl: Option<Iap2ControlSession>) -> Self {
        Self {
            link: Arc::new(Mutex::new(None)),
            parser: LinkStreamParser::default(),
            ctrl,
        }
    }

    pub(super) fn shared_link(&self) -> &Arc<Mutex<Option<Iap2Link>>> {
        &self.link
    }

    fn handle_message(
        &mut self,
        data: &[u8],
        tx: &ReverseEventSender,
        mfi: &dyn MfiProvider,
        cb: &dyn RtspCallbacks,
    ) {
        let Some(ctrl) = self.ctrl.as_mut() else {
            return;
        };
        let mut link_guard = self.link.lock().unwrap_or_else(|p| p.into_inner());
        let link = link_guard.get_or_insert_with(|| Iap2Link::new(0x01));

        // Never echo IAP2_DETECT back in a loop; LinkStreamParser + link.on_item(Detect)
        // transitions cleanly from Detecting -> SynSent (sending Link SYN once).
        self.parser.push(data);
        while let Some(item) = self.parser.next_item() {
            let (link_tx, csm_opt) = link.on_item(item);
            for raw in link_tx {
                if !tx.send_iap2_message(&raw) {
                    cb.on_log_warn("WIFI_IAP2_TX_DROP: reverse event channel closed (link)");
                }
            }
            if let Some(csm_bytes) = csm_opt {
                match ctrl.handle_message(&csm_bytes, mfi) {
                    Ok((replies, events)) => {
                        for r in replies {
                            let framed = link.send_control_payload(&r);
                            if !tx.send_iap2_message(&framed) {
                                cb.on_log_warn(
                                    "WIFI_IAP2_TX_DROP: reverse event channel closed (csm)",
                                );
                            }
                        }
                        for ev in events {
                            cb.on_wifi_iap2_event(ev);
                        }
                    }
                    Err(e) => {
                        cb.on_log_warn(&format!("WIFI_IAP2_CSM_ERR: {e}"));
                    }
                }
            }
        }
    }
}

pub(super) struct CommandContext<'a> {
    pub(super) modes: &'a mut WireModesState,
    pub(super) event_tx: &'a Option<ReverseEventSender>,
    pub(super) timesync_boost: Option<&'a TimeSyncBoostHandle>,
    pub(super) wifi_iap2: &'a mut WifiIap2Channel,
    pub(super) mfi: Option<&'a dyn MfiProvider>,
    pub(super) cb: &'a dyn RtspCallbacks,
}

fn status_ok() -> Plist {
    Plist::dict(vec![("status", Plist::Int(0))])
}

fn params_updates_screen_resource(params: &Plist) -> bool {
    params
        .get("resources")
        .and_then(Plist::as_array)
        .is_some_and(|resources| {
            resources
                .iter()
                .any(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(1))
        })
}

fn apply_modes_update(
    modes: &mut WireModesState,
    params: Option<&Plist>,
    timesync_boost: Option<&TimeSyncBoostHandle>,
    cb: &dyn RtspCallbacks,
) {
    if let Some(p) = params {
        let prev_speech = modes.speech_entity != 0;
        let updates_screen = params_updates_screen_resource(p);
        modes.update_from_plist(p);
        let cur_speech = modes.speech_entity != 0;
        let cur_screen = modes.screen_entity == 1;
        if let Some(boost) = timesync_boost {
            let was_screen = boost.is_screen_active();
            boost.set_speech_active(cur_speech);
            if updates_screen {
                boost.set_screen_active(cur_screen);
            }
            if (!prev_speech && cur_speech) || (updates_screen && !was_screen && cur_screen) {
                boost.boost_for(cb.timesync_config().sanitized().boost_duration());
            }
        }
        cb.on_modes_changed(modes);
    }
}

fn parse_duck_duration_ms(params: Option<&Plist>) -> f64 {
    params
        .and_then(|p| {
            p.get("durationMs").and_then(Plist::as_f64).or_else(|| {
                p.get("durationSecs")
                    .and_then(Plist::as_f64)
                    .map(|s| s * 1000.0)
            })
        })
        .unwrap_or(500.0)
}

fn handle_request_ui(ctx: &CommandContext<'_>) {
    // Peer -> Accessory: user tapped the OEM Return Icon inside CarPlay.
    if ctx.cb.oem_return_take_screen()
        && let Some(tx) = ctx.event_tx
    {
        let take_screen = Plist::dict(vec![(
            "resources",
            Plist::Array(vec![Plist::dict(vec![
                ("resourceID", Plist::UInt(1)),
                ("transferType", Plist::UInt(1)),       // Take
                ("transferPriority", Plist::UInt(500)), // UserInitiated
                ("takeConstraint", Plist::UInt(100)),   // Anytime
                ("borrowConstraint", Plist::UInt(100)),
            ])]),
        )]);
        if !tx.send_command("changeModes", take_screen, EventPriority::Control) {
            ctx.cb
                .on_log_warn("OEM_RETURN_TAKE_SCREEN_DROP: reverse event channel closed");
        }
    }
    ctx.cb.on_oem_return_icon(ctx.modes);
}

fn handle_wifi_iap2_message(params: Option<&Plist>, ctx: &mut CommandContext<'_>) {
    if let (Some(data), Some(tx), Some(mfi_prov)) = (
        params.and_then(|p| p.get("data")).and_then(Plist::as_data),
        ctx.event_tx.as_ref(),
        ctx.mfi,
    ) {
        ctx.wifi_iap2.handle_message(data, tx, mfi_prov, ctx.cb);
    }
}

pub(super) fn handle_command(req: &RtspRequest, ctx: &mut CommandContext<'_>) -> Plist {
    let Ok(pl) = bplist::decode(&req.body) else {
        return status_ok();
    };
    let cmd_type = pl.get("type").and_then(Plist::as_str).unwrap_or("");
    let params = pl.get("params");

    match cmd_type {
        "modesChanged" => {
            apply_modes_update(ctx.modes, params, ctx.timesync_boost, ctx.cb);
            status_ok()
        }
        "changeModes" => {
            apply_modes_update(ctx.modes, params, ctx.timesync_boost, ctx.cb);
            Plist::dict(vec![
                ("status", Plist::Int(0)),
                ("params", ctx.modes.to_plist()),
            ])
        }
        "requestUI" => {
            handle_request_ui(ctx);
            status_ok()
        }
        "hidSetInputMode" => {
            if let Some(p) = params {
                let uuid = p.get("uuid").and_then(Plist::as_str).unwrap_or("");
                let mode = p.get("hidInputMode").and_then(Plist::as_u64).unwrap_or(0) as u8;
                ctx.cb.on_hid_set_input_mode(uuid, mode);
            }
            status_ok()
        }
        "duckAudio" => {
            // AirPlay `duckAudio` sends `volume` in dB attenuation (-144..0 dB, default -14 dB).
            let vol_db = params
                .and_then(|p| p.get("volume"))
                .and_then(Plist::as_f64)
                .unwrap_or(-14.0);
            ctx.cb.on_duck_audio(vol_db, parse_duck_duration_ms(params));
            status_ok()
        }
        "unduckAudio" => {
            let vol_db = params
                .and_then(|p| p.get("volume"))
                .and_then(Plist::as_f64)
                .unwrap_or(0.0);
            ctx.cb
                .on_unduck_audio(vol_db, parse_duck_duration_ms(params));
            status_ok()
        }
        "flushAudio" => {
            ctx.cb.on_flush_audio();
            status_ok()
        }
        "disableBluetooth" => {
            let dev_id = params
                .and_then(|p| p.get("deviceID"))
                .and_then(Plist::as_str)
                .unwrap_or("");
            ctx.cb.on_disable_bluetooth(dev_id);
            status_ok()
        }
        "iAPSendMessage" => {
            handle_wifi_iap2_message(params, ctx);
            status_ok()
        }
        _ => status_ok(),
    }
}
