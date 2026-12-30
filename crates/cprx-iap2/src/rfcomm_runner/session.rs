// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocking poll-loop state machine driving a Bluetooth RFCOMM iAP2 bootstrap session.

use super::{
    PostWifiClosePolicy, RfcommCloseReason, RfcommSessionOutcome, UNPAIRED_HOLD_POLL_MS,
    detect_retry_interval, post_wifi_creds_close_reason_with_policy, write_all_fd,
};
use crate::control::{
    CsmMessage, Iap2ControlSession, Iap2Event, Iap2SessionConfig, MSG_WIFI_CONFIG_INFO,
};
use crate::link::{Iap2Link, LinkPhase, LinkStreamParser};
use cprx_mfi::MfiProvider;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

struct FdGuard(RawFd);

impl Drop for FdGuard {
    fn drop(&mut self) {
        // SAFETY: `FdGuard` takes exclusive ownership of `self.0` and closes it once on drop.
        unsafe {
            libc::close(self.0);
        }
    }
}

enum StepAction {
    Continue,
    Close(RfcommCloseReason),
}

/// Options configuring readiness gating and post-`WifiCredentialsSent` RFCOMM close behavior.
pub struct RfcommSessionOptions<P, C> {
    pub audio_output_ready: Arc<AtomicBool>,
    /// Evaluated synchronously on `Iap2Event::WifiCredentialsSent` (strictly after `on_event`
    /// runs) so the close policy reflects the live handoff decision rather than a stale
    /// worker-spawn snapshot.
    pub resolve_post_wifi_policy: P,
    pub should_cancel_hold: C,
}

struct RfcommRunner<F, P, C> {
    fd: RawFd,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    audio_output_ready: Arc<AtomicBool>,
    close_policy: PostWifiClosePolicy,
    resolve_post_wifi_policy: P,
    should_cancel_hold: C,
    on_event: F,
    link: Iap2Link,
    parser: LinkStreamParser,
    ctrl: Iap2ControlSession,
    buf: [u8; 4096],
    detect_started_at: Instant,
    last_detect: Instant,
    first_wifi_sent_at: Option<Instant>,
    last_wifi_sent_at: Option<Instant>,
    wifi_creds_tx_seq: Option<u8>,
}

impl<F: FnMut(Iap2Event), P: FnMut() -> PostWifiClosePolicy, C: FnMut() -> bool>
    RfcommRunner<F, P, C>
{
    fn make_outcome(&self, reason: RfcommCloseReason) -> RfcommSessionOutcome {
        RfcommSessionOutcome {
            close_reason: reason,
            elapsed_ms: self
                .first_wifi_sent_at
                .map_or(0, |t| t.elapsed().as_millis() as u64),
            unacked: self.link.unacked_count(),
        }
    }

    fn err_outcome(&self, msg: String) -> (RfcommSessionOutcome, String) {
        (self.make_outcome(RfcommCloseReason::Error), msg)
    }

    fn post_creds_disconnect_reason(&mut self) -> RfcommCloseReason {
        if self.first_wifi_sent_at.is_some()
            && matches!(
                self.close_policy,
                PostWifiClosePolicy::HoldUntilPeerOrCancel { .. }
            )
            && (self.should_cancel_hold)()
        {
            RfcommCloseReason::Cancelled
        } else {
            RfcommCloseReason::PeerEof
        }
    }

    fn dispatch_csm(
        &mut self,
        replies: Vec<Vec<u8>>,
        events: Vec<Iap2Event>,
    ) -> Result<(), (RfcommSessionOutcome, String)> {
        for reply in replies {
            let is_wifi_cfg =
                CsmMessage::decode(&reply).is_some_and(|m| m.msg_id == MSG_WIFI_CONFIG_INFO);
            let framed = self.link.send_control_payload(&reply);
            if is_wifi_cfg {
                self.wifi_creds_tx_seq = Some(self.link.last_tx_seq());
            }
            if let Err(e) = write_all_fd(self.fd, &framed, &self.stop) {
                return Err(self.err_outcome(format!("RFCOMM csm tx: {e}")));
            }
        }
        for ev in events {
            let is_wifi_sent = ev == Iap2Event::WifiCredentialsSent;
            if is_wifi_sent {
                let now = Instant::now();
                self.first_wifi_sent_at.get_or_insert(now);
                self.last_wifi_sent_at = Some(now);
            }
            let fatal = matches!(
                ev,
                Iap2Event::AuthFailed | Iap2Event::IdentificationRejected
            );
            (self.on_event)(ev);
            if is_wifi_sent {
                self.close_policy = (self.resolve_post_wifi_policy)();
            }
            if fatal {
                return Err(self.err_outcome("iAP2 auth/identification rejected by peer".into()));
            }
        }
        Ok(())
    }

    fn handle_readable(&mut self) -> Result<StepAction, (RfcommSessionOutcome, String)> {
        // SAFETY: `self.fd` is an open non-blocking RFCOMM fd and `self.buf` is a writable 4 KiB array.
        let n = unsafe {
            libc::read(
                self.fd,
                self.buf.as_mut_ptr().cast::<libc::c_void>(),
                self.buf.len(),
            )
        };
        if n == 0 {
            return Ok(StepAction::Close(self.post_creds_disconnect_reason()));
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                return Ok(StepAction::Continue);
            }
            if self.first_wifi_sent_at.is_some()
                && matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::BrokenPipe
                )
            {
                return Ok(StepAction::Close(self.post_creds_disconnect_reason()));
            }
            return Err(self.err_outcome(format!("RFCOMM read: {err}")));
        }

        self.parser.push(&self.buf[..n as usize]);
        while let Some(item) = self.parser.next_item() {
            let (link_tx, csm_opt) = self.link.on_item(item);
            if let Some(seq) = self.wifi_creds_tx_seq
                && !self.link.is_seq_unacked(seq)
            {
                self.wifi_creds_tx_seq = None;
            }
            for raw in link_tx {
                if let Err(e) = write_all_fd(self.fd, &raw, &self.stop) {
                    return Err(self.err_outcome(format!("RFCOMM link tx: {e}")));
                }
            }
            if self.link.phase() == LinkPhase::Closed {
                return Ok(StepAction::Close(RfcommCloseReason::PeerEof));
            }
            if let Some(csm_bytes) = csm_opt {
                let wifi_creds_in_flight = self.wifi_creds_tx_seq.is_some();
                let (csm_replies, events) = self
                    .ctrl
                    .handle_message_with_link_state(
                        &csm_bytes,
                        self.mfi.as_ref(),
                        self.audio_output_ready.load(Ordering::Acquire),
                        wifi_creds_in_flight,
                        self.link.unacked_count(),
                        Instant::now(),
                    )
                    .map_err(|e| self.err_outcome(e))?;
                self.dispatch_csm(csm_replies, events)?;
            }
        }
        Ok(StepAction::Continue)
    }

    fn tick_maintenance(&mut self) -> Result<StepAction, (RfcommSessionOutcome, String)> {
        if self.ctrl.has_deferred_wifi_handoff() {
            let (deferred_replies, deferred_events) = self.ctrl.poll_deferred_handoff(
                self.audio_output_ready.load(Ordering::Acquire),
                Instant::now(),
            );
            self.dispatch_csm(deferred_replies, deferred_events)?;
        }

        // Retry iAP2 detect calmly (180 ms for first 500 ms, then 200 ms) so we never flood the
        // peer's RFCOMM RX queue while waiting for `IAP2_DETECT` echo.
        if self.link.phase() == LinkPhase::Detecting
            && self.last_detect.elapsed() >= detect_retry_interval(self.detect_started_at.elapsed())
        {
            let det = self.link.start_detect();
            if let Err(e) = write_all_fd(self.fd, &det, &self.stop) {
                return Err(self.err_outcome(format!("retry iAP2 detect: {e}")));
            }
            self.last_detect = Instant::now();
        }

        for resend in self.link.poll_retransmits() {
            if let Err(e) = write_all_fd(self.fd, &resend, &self.stop) {
                return Err(self.err_outcome(format!("RFCOMM resend: {e}")));
            }
        }
        if self.link.phase() == LinkPhase::Closed {
            return Ok(StepAction::Close(RfcommCloseReason::Timeout));
        }

        // Apply post-`WifiCredentialsSent` close policy: paired fast-path closes promptly once
        // `0x5703` is ACKed (15 ms / 450 ms cap); first-time unpaired holds passively until
        // `PeerEof`, Wi-Fi arrival / control cancel, or `max_hold`.
        if let Some(first_t) = self.first_wifi_sent_at {
            let elapsed = match self.close_policy {
                PostWifiClosePolicy::FastClose => {
                    self.last_wifi_sent_at.unwrap_or(first_t).elapsed()
                }
                PostWifiClosePolicy::HoldUntilPeerOrCancel { .. } => first_t.elapsed(),
            };
            let cancelled = matches!(
                self.close_policy,
                PostWifiClosePolicy::HoldUntilPeerOrCancel { .. }
            ) && (self.should_cancel_hold)();
            if let Some(reason) = post_wifi_creds_close_reason_with_policy(
                elapsed,
                self.link.unacked_count(),
                self.close_policy,
                cancelled,
            ) {
                return Ok(StepAction::Close(reason));
            }
        }

        Ok(StepAction::Continue)
    }

    fn run(mut self) -> Result<RfcommSessionOutcome, (RfcommSessionOutcome, String)> {
        let detect = self.link.start_detect();
        if let Err(e) = write_all_fd(self.fd, &detect, &self.stop) {
            let reason = if self.stop.load(Ordering::Relaxed) {
                RfcommCloseReason::Stop
            } else {
                RfcommCloseReason::Error
            };
            let out = self.make_outcome(reason);
            return if reason == RfcommCloseReason::Stop {
                Ok(out)
            } else {
                Err((out, format!("send iAP2 detect: {e}")))
            };
        }

        let mut close_reason = RfcommCloseReason::Stop;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                close_reason = RfcommCloseReason::Stop;
                break;
            }
            if self.link.phase() == LinkPhase::Closed {
                break;
            }
            let poll_ms = if self.first_wifi_sent_at.is_some() {
                match self.close_policy {
                    PostWifiClosePolicy::FastClose => 5,
                    PostWifiClosePolicy::HoldUntilPeerOrCancel { .. } => UNPAIRED_HOLD_POLL_MS,
                }
            } else if self.link.phase() == LinkPhase::Detecting
                || self.ctrl.has_deferred_wifi_handoff()
            {
                20
            } else {
                200
            };
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `&mut pfd` points to one valid `pollfd` for the open RFCOMM socket.
            let rc = unsafe { libc::poll(&mut pfd, 1, poll_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(self.err_outcome(format!("RFCOMM poll: {err}")));
            }
            if rc > 0 {
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                    && (pfd.revents & libc::POLLIN) == 0
                {
                    close_reason = self.post_creds_disconnect_reason();
                    break;
                }
                if (pfd.revents & libc::POLLIN) != 0
                    && let StepAction::Close(reason) = self.handle_readable()?
                {
                    close_reason = reason;
                    break;
                }
            }
            if let StepAction::Close(reason) = self.tick_maintenance()? {
                close_reason = reason;
                break;
            }
        }

        Ok(self.make_outcome(close_reason))
    }
}

/// Runs a complete Bluetooth RFCOMM iAP2 bootstrap session on `fd` (takes ownership and closes
/// `fd` on return), assuming host audio output is ready (`0 ms` fast path).
pub fn run_rfcomm_session<F>(
    fd: RawFd,
    cfg: Iap2SessionConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    on_event: F,
) -> Result<RfcommSessionOutcome, (RfcommSessionOutcome, String)>
where
    F: FnMut(Iap2Event),
{
    run_rfcomm_session_with_readiness(
        fd,
        cfg,
        mfi,
        stop,
        Arc::new(AtomicBool::new(true)),
        on_event,
    )
}

/// Runs a complete Bluetooth RFCOMM iAP2 bootstrap session on `fd` (takes ownership and closes
/// `fd` on return) with live `audio_output_ready` gating so active phone calls during pre-wake
/// defer `0x5703` until either `audio_output_ready` becomes `true` or `0x4155` transitions to
/// `Disconnected`.
pub fn run_rfcomm_session_with_readiness<F>(
    fd: RawFd,
    cfg: Iap2SessionConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    audio_output_ready: Arc<AtomicBool>,
    on_event: F,
) -> Result<RfcommSessionOutcome, (RfcommSessionOutcome, String)>
where
    F: FnMut(Iap2Event),
{
    run_rfcomm_session_with_options(
        fd,
        cfg,
        mfi,
        stop,
        RfcommSessionOptions {
            audio_output_ready,
            resolve_post_wifi_policy: || PostWifiClosePolicy::FastClose,
            should_cancel_hold: || false,
        },
        on_event,
    )
}

/// Runs a complete Bluetooth RFCOMM iAP2 bootstrap session on `fd` (takes ownership and closes
/// `fd` on return) with explicit readiness gating and post-`WifiCredentialsSent` close policy.
pub fn run_rfcomm_session_with_options<F, P, C>(
    fd: RawFd,
    cfg: Iap2SessionConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    opts: RfcommSessionOptions<P, C>,
    on_event: F,
) -> Result<RfcommSessionOutcome, (RfcommSessionOutcome, String)>
where
    F: FnMut(Iap2Event),
    P: FnMut() -> PostWifiClosePolicy,
    C: FnMut() -> bool,
{
    let _guard = FdGuard(fd);

    // SAFETY: `fd` is exclusively owned by `_guard` for the duration of this function;
    // enabling `O_NONBLOCK` ensures the poll-driven I/O loop never blocks indefinitely.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let now = Instant::now();
    RfcommRunner {
        fd,
        mfi,
        stop,
        audio_output_ready: opts.audio_output_ready,
        close_policy: PostWifiClosePolicy::FastClose,
        resolve_post_wifi_policy: opts.resolve_post_wifi_policy,
        should_cancel_hold: opts.should_cancel_hold,
        on_event,
        link: Iap2Link::new(0x01),
        parser: LinkStreamParser::default(),
        ctrl: Iap2ControlSession::new(cfg),
        buf: [0u8; 4096],
        detect_started_at: now,
        last_detect: now,
        first_wifi_sent_at: None,
        last_wifi_sent_at: None,
        wifi_creds_tx_seq: None,
    }
    .run()
}
