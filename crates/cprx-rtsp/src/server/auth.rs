// SPDX-License-Identifier: GPL-3.0-or-later
//! Pre-session RTSP handshake & discovery handlers (`OPTIONS`, `/pair-setup`, `/pair-verify`,
//! `/auth-setup`, and `/info`).

use super::connection::{DispatchAction, RtspConnection};
use crate::bplist::{self, Plist};
use crate::info::encode_airplay_txt_record;
use crate::rtsp_wire::{RtspRequest, RtspResponse};
use cprx_hap::auth_setup::handle_auth_setup;
use cprx_hap::hkdf::derive_control_keys;
use cprx_hap::stream::HapStreamCipher;
use cprx_hap::tlv8;
use std::sync::Arc;

impl RtspConnection {
    pub(super) fn handle_options(&mut self, cseq: &str) -> DispatchAction {
        let mut resp = RtspResponse::ok(cseq, None, Vec::new());
        resp.headers.push((
            "Public".into(),
            "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT, GET_PARAMETER, SET_PARAMETER".into(),
        ));
        self.write_bytes(&resp.encode())
    }

    pub(super) fn handle_pair_setup(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        if self.cb.should_suppress_incoming_session()
            || self.cb.should_suppress_incoming_peer(self.peer_ip)
        {
            self.cb.on_rtsp_suppressed(&self.peer_addr.to_string());
            let resp = RtspResponse::status(503, "Service Unavailable", cseq);
            let _ = self.conn.write_all_rtsp(&resp.encode());
            return DispatchAction::Break(Some("reconnect_suppressed"));
        }
        if !self.cb.allow_pair_setup() {
            self.cb.on_pair_setup_denied(&self.peer_addr.to_string());
            let resp = RtspResponse::status(503, "Service Unavailable", cseq);
            let _ = self.conn.write_all_rtsp(&resp.encode());
            return DispatchAction::Break(Some("pair_setup_unauthorized"));
        }
        let mut st = self.store.lock().unwrap_or_else(|p| p.into_inner());
        st.sync_from_disk();
        let body = match self.pair_setup.handle(&req.body, &mut st) {
            Ok((resp_tlv, completed)) => {
                if completed {
                    self.cb
                        .on_log_info("HAP Pair-Setup M6 completed & persisted");
                }
                resp_tlv
            }
            Err(e) => {
                self.cb.on_log_info(&format!("Pair-Setup error: {e}"));
                tlv8::encode_error(2, tlv8::ERR_UNKNOWN)
            }
        };
        drop(st);
        let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
        self.write_bytes(&resp.encode())
    }

    pub(super) fn handle_pair_verify(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        if self.cb.should_suppress_incoming_session()
            || self.cb.should_suppress_incoming_peer(self.peer_ip)
        {
            self.cb.on_rtsp_suppressed(&self.peer_addr.to_string());
            let resp = RtspResponse::status(503, "Service Unavailable", cseq);
            let _ = self.conn.write_all_rtsp(&resp.encode());
            return DispatchAction::Break(Some("reconnect_suppressed"));
        }
        let mut st = self.store.lock().unwrap_or_else(|p| p.into_inner());
        st.sync_from_disk();
        let (body, verified) = match self.pair_verify.handle(&req.body, &st) {
            Ok((resp_tlv, res)) => {
                if res.is_none()
                    && let Ok(items) = tlv8::decode(&resp_tlv)
                    && tlv8::find(&items, tlv8::TAG_ERROR).is_some()
                {
                    self.cb.on_pair_verify_failed("controller auth rejected");
                }
                (resp_tlv, res)
            }
            Err(e) => {
                self.cb.on_pair_verify_failed(&format!("{e}"));
                (tlv8::encode_error(4, tlv8::ERR_AUTHENTICATION), None)
            }
        };
        drop(st);

        // Re-check suppression & per-controller access right before sending M4 +
        // installing session (closes TOCTOU and blocks multi-phone Wi-Fi hijack).
        if let Some(ref res) = verified
            && (self.cb.should_suppress_incoming_session()
                || self.cb.should_suppress_incoming_peer(self.peer_ip)
                || !self
                    .cb
                    .should_allow_verified_controller(&res.controller_id, self.peer_ip))
        {
            self.cb.on_rtsp_suppressed(&self.peer_addr.to_string());
            let resp = RtspResponse::status(503, "Service Unavailable", cseq);
            let _ = self.conn.write_all_rtsp(&resp.encode());
            return DispatchAction::Break(Some("reconnect_suppressed"));
        }

        // M4 MUST be sent in plaintext, THEN immediately upgrade socket to HAP Control keys.
        let resp = RtspResponse::ok(cseq, Some("application/octet-stream"), body);
        if self.conn.write_all_rtsp(&resp.encode()).is_err() {
            return DispatchAction::Break(Some("write_error"));
        }
        if let Some(res) = verified {
            self.cb
                .on_verified_session_peer(&res.controller_id, self.peer_ip);
            self.cb.on_pair_verify_ok(&res.controller_id);
            self.cb.on_log_info(&format!(
                "HAP Pair-Verify succeeded for controller {}",
                res.controller_id
            ));
            self.conn
                .upgrade_hap(HapStreamCipher::new(derive_control_keys(
                    &res.shared_secret,
                )));
            let replaced = self.session_ctl.install(
                Arc::clone(&self.sess_stop),
                Arc::clone(&self.liveness),
                Arc::clone(&self.wifi_iap2_link),
            );
            if replaced {
                self.cb.on_teardown_screen();
                self.cb.on_teardown_audio(100);
                self.cb.on_teardown_audio(101);
                self.cb.on_teardown_audio(102);
            }
            self.phase.on_pair_verified(res.shared_secret);
        }
        DispatchAction::Continue
    }

    pub(super) fn handle_auth_setup(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        let mut auth_ok = false;
        let resp = if let Some(ref m) = self.mfi {
            match handle_auth_setup(&req.body, m.as_ref()) {
                Ok(out) => {
                    auth_ok = true;
                    RtspResponse::ok(cseq, Some("application/octet-stream"), out)
                }
                Err(e) => {
                    self.cb.on_log_info(&format!("auth-setup error: {e}"));
                    RtspResponse::status(470, "Connection Authorization Required", cseq)
                }
            }
        } else {
            RtspResponse::status(503, "Service Unavailable", cseq)
        };
        if self.conn.write_all_rtsp(&resp.encode()).is_err() {
            return DispatchAction::Break(Some("write_error"));
        }
        if auth_ok {
            self.cb.on_auth_setup_ok();
        }
        DispatchAction::Continue
    }

    pub(super) fn handle_info(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        let wants_txt_airplay = !req.body.is_empty()
            && bplist::decode(&req.body).ok().is_some_and(|pl| {
                pl.get("qualifier")
                    .and_then(Plist::as_array)
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("txtAirPlay")))
            });
        let (body_len, resp_bytes) = if wants_txt_airplay {
            let txt = encode_airplay_txt_record(&self.cb.info_config());
            let body = bplist::encode(&Plist::dict(vec![("txtAirPlay", Plist::Data(txt))]))
                .unwrap_or_default();
            let len = body.len();
            let bytes = RtspResponse::encode_ok_slice(
                cseq,
                Some("application/x-apple-binary-plist"),
                &body,
            );
            (len, bytes)
        } else {
            let body = self.cb.info_bplist_bytes();
            let len = body.len();
            let bytes = RtspResponse::encode_ok_slice(
                cseq,
                Some("application/x-apple-binary-plist"),
                &body,
            );
            (len, bytes)
        };
        if self.conn.write_all_rtsp(&resp_bytes).is_err() {
            return DispatchAction::Break(Some("write_error"));
        }
        self.cb.on_info_sent(body_len);
        DispatchAction::Continue
    }
}
