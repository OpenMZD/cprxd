// SPDX-License-Identifier: GPL-3.0-or-later
//! Pre-session RTSP handshake & discovery handlers (`OPTIONS`, `/pair-setup`, `/pair-verify`,
//! `/auth-setup`, and `/info`).

use super::callbacks::RtspCallbacks;
use super::connection::DispatchAction;
use super::control::ActiveSessionControl;
use super::modes::WireModesState;
use super::phase::RtspSessionPhase;
use crate::bplist::{self, Plist};
use crate::info::encode_airplay_txt_record;
use crate::rtsp_wire::{RtspConn, RtspRequest, RtspResponse, SessionLiveness, SessionStopSignal};
use cprx_hap::auth_setup::handle_auth_setup as run_mfi_auth_setup;
use cprx_hap::hkdf::derive_control_keys;
use cprx_hap::pair_setup::PairSetupSession;
use cprx_hap::pair_verify::PairVerifySession;
use cprx_hap::store::PairingStore;
use cprx_hap::stream::HapStreamCipher;
use cprx_hap::tlv8;
use cprx_iap2::link::Iap2Link;
use cprx_mfi::MfiProvider;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

pub(super) struct AuthContext<'a> {
    pub(super) conn: &'a mut RtspConn,
    pub(super) peer_addr: SocketAddr,
    pub(super) peer_ip: IpAddr,
    pub(super) store: &'a Arc<Mutex<PairingStore>>,
    pub(super) mfi: Option<&'a dyn MfiProvider>,
    pub(super) cb: &'a dyn RtspCallbacks,
    pub(super) session_ctl: &'a ActiveSessionControl,
    pub(super) wifi_iap2_link: &'a Arc<Mutex<Option<Iap2Link>>>,
    pub(super) modes: &'a Arc<Mutex<WireModesState>>,
    pub(super) sess_stop: &'a Arc<SessionStopSignal>,
    pub(super) pair_setup: &'a mut PairSetupSession,
    pub(super) pair_verify: &'a mut PairVerifySession,
    pub(super) phase: &'a mut RtspSessionPhase,
    pub(super) info_advertised_audio_unready: &'a mut bool,
    pub(super) liveness: &'a Arc<SessionLiveness>,
}

fn write_rtsp_bytes(conn: &mut RtspConn, bytes: &[u8]) -> DispatchAction {
    if conn.write_all_rtsp(bytes).is_err() {
        DispatchAction::Break(Some("write_error"))
    } else {
        DispatchAction::Continue
    }
}

pub(super) fn handle_options(conn: &mut RtspConn, cseq: &str) -> DispatchAction {
    let mut resp = RtspResponse::ok(cseq, None, Vec::new());
    resp.headers.push((
        "Public".into(),
        "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT, GET_PARAMETER, SET_PARAMETER".into(),
    ));
    write_rtsp_bytes(conn, &resp.encode())
}

pub(super) fn handle_pair_setup(
    ctx: &mut AuthContext<'_>,
    req: &RtspRequest,
    cseq: &str,
) -> DispatchAction {
    if ctx.cb.should_suppress_incoming_session()
        || ctx.cb.should_suppress_incoming_peer(ctx.peer_ip)
    {
        ctx.cb.on_rtsp_suppressed(&ctx.peer_addr.to_string());
        let resp = RtspResponse::status(503, "Service Unavailable", cseq);
        let _ = ctx.conn.write_all_rtsp(&resp.encode());
        return DispatchAction::Break(Some("reconnect_suppressed"));
    }
    if !ctx.cb.allow_pair_setup() {
        ctx.cb.on_pair_setup_denied(&ctx.peer_addr.to_string());
        let resp = RtspResponse::status(503, "Service Unavailable", cseq);
        let _ = ctx.conn.write_all_rtsp(&resp.encode());
        return DispatchAction::Break(Some("pair_setup_unauthorized"));
    }
    let mut st = ctx.store.lock().unwrap_or_else(|p| p.into_inner());
    st.sync_from_disk();
    let body = match ctx.pair_setup.handle(&req.body, &mut st) {
        Ok((resp_tlv, completed)) => {
            if completed {
                ctx.cb
                    .on_log_info("HAP Pair-Setup M6 completed & persisted");
            }
            resp_tlv
        }
        Err(e) => {
            ctx.cb.on_log_info(&format!("Pair-Setup error: {e}"));
            tlv8::encode_error(2, tlv8::ERR_UNKNOWN)
        }
    };
    drop(st);
    let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
    write_rtsp_bytes(ctx.conn, &resp.encode())
}

pub(super) fn handle_pair_verify(
    ctx: &mut AuthContext<'_>,
    req: &RtspRequest,
    cseq: &str,
) -> DispatchAction {
    if ctx.cb.should_suppress_incoming_session()
        || ctx.cb.should_suppress_incoming_peer(ctx.peer_ip)
    {
        ctx.cb.on_rtsp_suppressed(&ctx.peer_addr.to_string());
        let resp = RtspResponse::status(503, "Service Unavailable", cseq);
        let _ = ctx.conn.write_all_rtsp(&resp.encode());
        return DispatchAction::Break(Some("reconnect_suppressed"));
    }
    let mut st = ctx.store.lock().unwrap_or_else(|p| p.into_inner());
    st.sync_from_disk();
    let (body, verified) = match ctx.pair_verify.handle(&req.body, &st) {
        Ok((resp_tlv, res)) => {
            if res.is_none()
                && let Ok(items) = tlv8::decode(&resp_tlv)
                && tlv8::find(&items, tlv8::TAG_ERROR).is_some()
            {
                ctx.cb.on_pair_verify_failed("controller auth rejected");
            }
            (resp_tlv, res)
        }
        Err(e) => {
            ctx.cb.on_pair_verify_failed(&format!("{e}"));
            (tlv8::encode_error(4, tlv8::ERR_AUTHENTICATION), None)
        }
    };
    drop(st);

    // Re-check suppression & per-controller access right before sending M4 +
    // installing session (closes TOCTOU and blocks multi-phone Wi-Fi hijack).
    if let Some(ref res) = verified
        && (ctx.cb.should_suppress_incoming_session()
            || ctx.cb.should_suppress_incoming_peer(ctx.peer_ip)
            || !ctx
                .cb
                .should_allow_verified_controller(&res.controller_id, ctx.peer_ip))
    {
        ctx.cb.on_rtsp_suppressed(&ctx.peer_addr.to_string());
        let resp = RtspResponse::status(503, "Service Unavailable", cseq);
        let _ = ctx.conn.write_all_rtsp(&resp.encode());
        return DispatchAction::Break(Some("reconnect_suppressed"));
    }

    // M4 MUST be sent in plaintext, THEN immediately upgrade socket to HAP Control keys.
    let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
    if ctx.conn.write_all_rtsp(&resp.encode()).is_err() {
        return DispatchAction::Break(Some("write_error"));
    }
    if let Some(res) = verified {
        ctx.cb
            .on_verified_session_peer(&res.controller_id, ctx.peer_ip);
        ctx.cb.on_pair_verify_ok(&res.controller_id);
        ctx.cb.on_log_info(&format!(
            "HAP Pair-Verify succeeded for controller {}",
            res.controller_id
        ));
        ctx.conn
            .upgrade_hap(HapStreamCipher::new(derive_control_keys(
                &res.shared_secret,
            )));
        let replaced = ctx.session_ctl.install(
            Arc::clone(ctx.sess_stop),
            Arc::clone(ctx.liveness),
            Arc::clone(ctx.wifi_iap2_link),
            Arc::clone(ctx.modes),
        );
        if replaced {
            ctx.cb.on_teardown_screen();
            ctx.cb.on_teardown_audio(100);
            ctx.cb.on_teardown_audio(101);
            ctx.cb.on_teardown_audio(102);
        }
        ctx.phase.on_pair_verified(res.shared_secret);
    }
    DispatchAction::Continue
}

pub(super) fn handle_auth_setup(
    ctx: &mut AuthContext<'_>,
    req: &RtspRequest,
    cseq: &str,
) -> DispatchAction {
    let mut auth_ok = false;
    let resp = if let Some(m) = ctx.mfi {
        match run_mfi_auth_setup(&req.body, m) {
            Ok(out) => {
                auth_ok = true;
                RtspResponse::ok(cseq, Some("application/octet-stream"), out)
            }
            Err(e) => {
                ctx.cb.on_log_info(&format!("auth-setup error: {e}"));
                RtspResponse::status(470, "Connection Authorization Required", cseq)
            }
        }
    } else {
        RtspResponse::status(503, "Service Unavailable", cseq)
    };
    if ctx.conn.write_all_rtsp(&resp.encode()).is_err() {
        return DispatchAction::Break(Some("write_error"));
    }
    if auth_ok {
        ctx.cb.on_auth_setup_ok();
    }
    DispatchAction::Continue
}

pub(super) fn handle_info(
    ctx: &mut AuthContext<'_>,
    req: &RtspRequest,
    cseq: &str,
) -> DispatchAction {
    let wants_txt_airplay = !req.body.is_empty()
        && bplist::decode(&req.body).ok().is_some_and(|pl| {
            pl.get("qualifier")
                .and_then(Plist::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("txtAirPlay")))
        });
    let (body_len, resp_bytes) = if wants_txt_airplay {
        let txt = encode_airplay_txt_record(&ctx.cb.info_config());
        let body = bplist::encode(&Plist::dict(vec![("txtAirPlay", Plist::Data(txt))]))
            .unwrap_or_default();
        let len = body.len();
        let bytes =
            RtspResponse::encode_ok_slice(cseq, Some("application/x-apple-binary-plist"), &body);
        (len, bytes)
    } else {
        // Sample strictly before (and after) encoding `/info` so a concurrent
        // `SetAudioOutputReady(true)` cannot race past an `AccessoryNever` response
        // and leave the peer stranded in `Never/Never` at `RECORD`.
        let pre_unready = !ctx.session_ctl.is_audio_output_ready();
        let body = ctx.cb.info_bplist_bytes();
        let post_unready = !ctx.session_ctl.is_audio_output_ready();
        if pre_unready || post_unready {
            *ctx.info_advertised_audio_unready = true;
        }
        let len = body.len();
        let bytes =
            RtspResponse::encode_ok_slice(cseq, Some("application/x-apple-binary-plist"), &body);
        (len, bytes)
    };
    if ctx.conn.write_all_rtsp(&resp_bytes).is_err() {
        return DispatchAction::Break(Some("write_error"));
    }
    ctx.cb.on_info_sent(body_len);
    DispatchAction::Continue
}
