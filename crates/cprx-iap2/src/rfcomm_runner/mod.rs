// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocking poll-driven iAP2 RFCOMM session runner (zero busy-spin).

#[cfg(test)]
mod causal_ack_tests;
mod session;
#[cfg(test)]
mod tests;

pub use session::{
    RfcommSessionOptions, run_rfcomm_session, run_rfcomm_session_with_options,
    run_rfcomm_session_with_readiness,
};

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const RFCOMM_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Grace after `WifiCredentialsSent` once the peer has explicitly ACKed `0x5703` at the iAP2
/// link layer (`unacked_count == 0`), allowing iOS `carkitd` local handoff before RFCOMM close
/// and immediate `MGMT_OP_DISCONNECT`.
pub const POST_WIFI_CREDS_ACKED_CLOSE_DELAY: Duration = Duration::from_millis(15);
/// Hard upper bound to close RFCOMM after `WifiCredentialsSent` even if the final link ACK is lost.
pub const POST_WIFI_CREDS_MAX_CLOSE_DELAY: Duration = Duration::from_millis(450);
/// Safety cap for the post-`WifiCredentialsSent` handoff thread awaiting RFCOMM close before
/// calling `MGMT_OP_DISCONNECT` / BlueZ `Device1.Disconnect()` (slightly above `POST_WIFI_CREDS_MAX_CLOSE_DELAY`).
pub const POST_WIFI_CREDS_CLOSE_WAIT_CAP: Duration = Duration::from_millis(550);
/// Maximum passive hold duration for an unpaired peer's Bluetooth RFCOMM iAP2 channel after
/// `WifiCredentialsSent`, keeping the iAP2 session and BR/EDR ACL alive while the user completes
/// first-time iOS CarPlay consent prompts.
pub const UNPAIRED_RFCOMM_MAX_HOLD: Duration = Duration::from_secs(30);
/// Poll interval during an unpaired post-`WifiCredentialsSent` RFCOMM hold so Wi-Fi arrival or
/// user control preemption releases `active_rfcomm` within `<= 50 ms`.
pub(super) const UNPAIRED_HOLD_POLL_MS: libc::c_int = 50;
/// Initial cadence for re-sending the 6-byte `IAP2_DETECT` probe during the first 500 ms.
/// Spaced to `180 ms` (only ~4 probes across a 750 ms peer wakeup window) so we never queue a
/// 15-frame Detect backlog in the peer's RFCOMM RX buffer that delays `iAP2_LINK SYNC+ACK`.
pub const IAP2_DETECT_FAST_RETRY_INTERVAL: Duration = Duration::from_millis(180);
/// Window during which [`IAP2_DETECT_FAST_RETRY_INTERVAL`] applies before relaxing to 200 ms.
pub const IAP2_DETECT_FAST_WINDOW: Duration = Duration::from_millis(500);
/// Steady cadence for re-sending `IAP2_DETECT` after [`IAP2_DETECT_FAST_WINDOW`].
pub const IAP2_DETECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// Returns the active `IAP2_DETECT` retry interval for `elapsed_since_detect_start`.
#[inline]
pub fn detect_retry_interval(elapsed_since_detect_start: Duration) -> Duration {
    if elapsed_since_detect_start < IAP2_DETECT_FAST_WINDOW {
        IAP2_DETECT_FAST_RETRY_INTERVAL
    } else {
        IAP2_DETECT_RETRY_INTERVAL
    }
}

/// Terminal reason why [`run_rfcomm_session`] closed the Bluetooth RFCOMM iAP2 channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfcommCloseReason {
    Acked,
    Timeout,
    Cancelled,
    PeerEof,
    Stop,
    Error,
}

impl RfcommCloseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acked => "acked",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::PeerEof => "peer_eof",
            Self::Stop => "stop",
            Self::Error => "error",
        }
    }
}

/// Controls how the Bluetooth RFCOMM iAP2 channel behaves once `0x5703 WiFiConfigurationInformation`
/// (`Iap2Event::WifiCredentialsSent`) has been sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostWifiClosePolicy {
    /// Already-HAP-paired fast reconnect path: close RFCOMM promptly once `0x5703` is ACKed
    /// (`15 ms`, or `450 ms` hard cap) so synchronous `MGMT_OP_DISCONNECT` clears 2.4 GHz right away.
    FastClose,
    /// First-time unpaired setup: keep RFCOMM (and therefore the BR/EDR ACL) passively open until
    /// `PeerEof`, Wi-Fi arrival / control preemption (`Cancelled`), or `max_hold` elapses.
    HoldUntilPeerOrCancel { max_hold: Duration },
}

/// Summary reported when an RFCOMM iAP2 bootstrap session exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfcommSessionOutcome {
    pub close_reason: RfcommCloseReason,
    /// Milliseconds elapsed since `WifiCredentialsSent` (`0` if credentials were never sent).
    pub elapsed_ms: u64,
    /// Number of unacknowledged outbound iAP2 link frames remaining at close.
    pub unacked: usize,
}

/// Classifies whether the bootstrap RFCOMM channel should close cleanly after `WifiCredentialsSent`.
pub fn post_wifi_creds_close_reason(
    elapsed: Duration,
    unacked_count: usize,
) -> Option<RfcommCloseReason> {
    if unacked_count == 0 && elapsed >= POST_WIFI_CREDS_ACKED_CLOSE_DELAY {
        Some(RfcommCloseReason::Acked)
    } else if elapsed >= POST_WIFI_CREDS_MAX_CLOSE_DELAY {
        Some(RfcommCloseReason::Timeout)
    } else {
        None
    }
}

/// Classifies whether the bootstrap RFCOMM channel should close cleanly after `WifiCredentialsSent`
/// under `policy`.
pub fn post_wifi_creds_close_reason_with_policy(
    elapsed: Duration,
    unacked_count: usize,
    policy: PostWifiClosePolicy,
    cancelled: bool,
) -> Option<RfcommCloseReason> {
    match policy {
        PostWifiClosePolicy::FastClose => post_wifi_creds_close_reason(elapsed, unacked_count),
        PostWifiClosePolicy::HoldUntilPeerOrCancel { max_hold } => {
            if cancelled {
                Some(RfcommCloseReason::Cancelled)
            } else if elapsed >= max_hold {
                Some(RfcommCloseReason::Timeout)
            } else {
                None
            }
        }
    }
}

/// Returns `true` when the bootstrap RFCOMM channel should close cleanly after `WifiCredentialsSent`.
pub fn should_close_after_wifi_creds(elapsed: Duration, unacked_count: usize) -> bool {
    post_wifi_creds_close_reason(elapsed, unacked_count).is_some()
}

pub(super) fn write_all_fd(fd: RawFd, mut data: &[u8], stop: &AtomicBool) -> io::Result<()> {
    let deadline = Instant::now() + RFCOMM_WRITE_TIMEOUT;
    while !data.is_empty() {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "RFCOMM write stopped",
            ));
        }
        // SAFETY: `fd` is an open RFCOMM descriptor owned by the caller and `data` is a valid slice.
        let n = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "RFCOMM write deadline exceeded",
                    ));
                }
                let rem_ms =
                    deadline.saturating_duration_since(now).as_millis().min(250) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: `&mut pfd` points to one valid `pollfd` for the open RFCOMM socket.
                let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
                if prc < 0 {
                    let perr = io::Error::last_os_error();
                    if perr.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(perr);
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "RFCOMM peer disconnected during write",
                    ));
                }
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "RFCOMM write 0"));
        }
        data = &data[n as usize..];
    }
    Ok(())
}
