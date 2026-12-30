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
use cprx_hap::pair_setup::{PairSetupAction, PairSetupSession};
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
    pub(super) session_id: &'a mut Option<u64>,
    pub(super) verified_controller_id: &'a mut Option<String>,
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
    let (action, existing_mapped_mac, previous_ltpk) = {
        let mut st = ctx.store.lock().unwrap_or_else(|p| p.into_inner());
        st.sync_from_disk();
        match ctx.pair_setup.prepare_step(&req.body, &st) {
            Ok(PairSetupAction::Respond(body)) => (Ok(PairSetupAction::Respond(body)), None, None),
            Ok(PairSetupAction::VerifyReady(pending)) => {
                let mapped_mac = st
                    .mac_for_controller(pending.controller_id())
                    .map(ToOwned::to_owned);
                let prev_ltpk = st
                    .find_controller(pending.controller_id())
                    .map(|k| k.to_bytes());
                (
                    Ok(PairSetupAction::VerifyReady(pending)),
                    mapped_mac,
                    prev_ltpk,
                )
            }
            Err(e) => (Err(e), None, None),
        }
    };
    let pending = match action {
        Ok(PairSetupAction::Respond(body)) => {
            let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
            return write_rtsp_bytes(ctx.conn, &resp.encode());
        }
        Ok(PairSetupAction::VerifyReady(pending)) => pending,
        Err(e) => {
            ctx.cb.on_log_info(&format!("Pair-Setup error: {e}"));
            let body = tlv8::encode_error(2, tlv8::ERR_UNKNOWN);
            let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
            return write_rtsp_bytes(ctx.conn, &resp.encode());
        }
    };
    let cid = pending.controller_id().to_string();
    if !ctx.cb.on_pair_setup_authorize(
        &cid,
        existing_mapped_mac.as_deref(),
        previous_ltpk,
        ctx.peer_ip,
    ) {
        drop(pending);
        ctx.cb.on_pair_setup_denied(&ctx.peer_addr.to_string());
        let resp = RtspResponse::status(503, "Service Unavailable", cseq);
        let _ = ctx.conn.write_all_rtsp(&resp.encode());
        return DispatchAction::Break(Some("pair_setup_unauthorized"));
    }
    let committed = {
        let mut st = ctx.store.lock().unwrap_or_else(|p| p.into_inner());
        PairSetupSession::commit_m6(pending, &mut st)
    };
    let (body, done) = match committed {
        Ok(ok) => {
            ctx.cb
                .on_log_info("HAP Pair-Setup M6 completed & persisted");
            ok
        }
        Err(e) => {
            ctx.cb.on_log_info(&format!("Pair-Setup commit error: {e}"));
            ctx.cb.on_pair_setup_aborted(&cid, previous_ltpk);
            let body = tlv8::encode_error(6, tlv8::ERR_UNKNOWN);
            let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
            return write_rtsp_bytes(ctx.conn, &resp.encode());
        }
    };
    let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
    if ctx.conn.write_all_rtsp(&resp.encode()).is_err() {
        ctx.cb
            .on_pair_setup_aborted(&done.controller_id, done.previous_ltpk);
        return DispatchAction::Break(Some("write_error"));
    }
    DispatchAction::Continue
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
        ctx.conn
            .upgrade_hap(HapStreamCipher::new(derive_control_keys(
                &res.shared_secret,
            )));
        // Atomically allocate a strictly monotonic session ID and install under ONE lock so an
        // older concurrent Pair-Verify thread can never evict a newer session or invert IDs.
        let (session_id, replaced) = ctx.session_ctl.install_new_session(
            Arc::clone(ctx.sess_stop),
            Arc::clone(ctx.liveness),
            Arc::clone(ctx.wifi_iap2_link),
            Arc::clone(ctx.modes),
        );
        *ctx.session_id = Some(session_id);
        *ctx.verified_controller_id = Some(res.controller_id.clone());
        ctx.phase.on_pair_verified(res.shared_secret);
        if ctx.sess_stop.is_stopped() {
            return DispatchAction::Break(None);
        }
        if replaced {
            ctx.cb.on_teardown_screen();
            ctx.cb.on_teardown_audio(100);
            ctx.cb.on_teardown_audio(101);
            ctx.cb.on_teardown_audio(102);
        }
        if ctx.sess_stop.is_stopped() {
            return DispatchAction::Break(None);
        }
        ctx.cb
            .on_verified_session_peer(session_id, &res.controller_id, ctx.peer_ip);
        ctx.cb
            .on_pair_verify_ok(session_id, &res.controller_id, ctx.peer_ip);
        ctx.cb.on_log_info(&format!(
            "HAP Pair-Verify succeeded for controller {}",
            res.controller_id
        ));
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
