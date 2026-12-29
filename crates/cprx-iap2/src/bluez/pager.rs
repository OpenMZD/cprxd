// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded exponential-backoff Bluetooth pager, candidate selection, and refused RFCOMM cache.

use super::{
    CONNECTED_SETTLE_DELAY, PAGE_IN_PROGRESS_MAX_BURST, PAGER_BACKOFF_SECS, PAGER_MAX_ATTEMPTS,
    SELF_CONNECTED_ECHO_WINDOW,
};
use crate::bt_cache::parse_mac;
use std::time::{Duration, Instant};

/// Classification of one outbound `Device1.ConnectProfile(IAP2_PHONE_UUID)` or direct RFCOMM attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageAttemptOutcome {
    Ok,
    InProgress,
    AuthFailed,
    ConnectionRefusedOrUnsupported,
    UnknownObject,
    OtherError,
}

/// Classifies a BlueZ `ConnectProfile` D-Bus error string into a backoff category.
pub fn classify_page_error(msg: &str) -> PageAttemptOutcome {
    if msg.contains("InProgress") || msg.contains("busy") || msg.contains("Busy") {
        PageAttemptOutcome::InProgress
    } else if msg.contains("Authentication")
        || msg.contains("Permission denied")
        || msg.contains("Operation not permitted")
        || msg.contains("Invalid exchange")
        || msg.contains("EBADE")
        || msg.contains("NotPermitted")
        || msg.contains("NotAuthorized")
        || msg.contains("Key rejected")
        || msg.contains("br-connection-key-missing")
    {
        PageAttemptOutcome::AuthFailed
    } else if msg.contains("DoesNotExist")
        || msg.contains("NotSupported")
        || msg.contains("Connection refused")
        || msg.contains("refused")
        || msg.contains("Protocol not available")
        || msg.contains("br-connection-profile-unavailable")
        || msg.contains("Cannot allocate memory")
        || msg.contains("ENOMEM")
    {
        PageAttemptOutcome::ConnectionRefusedOrUnsupported
    } else if msg.contains("UnknownObject") {
        PageAttemptOutcome::UnknownObject
    } else {
        PageAttemptOutcome::OtherError
    }
}

/// Classifies a BlueZ `ConnectProfile` D-Bus error using both the D-Bus error name
/// (e.g. `org.bluez.Error.NotPermitted`) and the message body, since `dbus::Error`'s
/// `Display` implementation prints only `message()` and omits `name()`.
pub fn classify_dbus_page_error(name: Option<&str>, message: Option<&str>) -> PageAttemptOutcome {
    match (name, message) {
        (Some(n), Some(m)) => classify_page_error(&format!("{n}: {m}")),
        (Some(n), None) => classify_page_error(n),
        (None, Some(m)) => classify_page_error(m),
        (None, None) => PageAttemptOutcome::OtherError,
    }
}

#[derive(Debug, Clone)]
struct OutboundPageTrack {
    peer_mac: String,
    gen_id: u32,
    in_flight: bool,
    finished_at: Option<Instant>,
}

/// Bounded exponential-backoff state machine for outbound Bluetooth iAP2 paging.
///
/// Attempt 1 fires immediately on boot/wake (preserving fast ~6 s cold-boot bring-up); failures
/// step through `1 s -> 2 s -> 4 s -> 8 s -> 15 s` (and `10-30 s` on `Authentication` /
/// `Connection refused` / `DoesNotExist` / `Cannot allocate memory`), stopping after
/// `PAGER_MAX_ATTEMPTS` (`6`) in calm passive listen so unbonded, out-of-range, or
/// mismatched-LinkKey phones never trigger infinite self-retriggering page storms.
#[derive(Debug, Clone)]
pub struct BtPagerState {
    attempts: u8,
    in_progress_streak: u8,
    rr_index: usize,
    next_page_at: Instant,
    gen_id: u32,
    event_triggered: bool,
    last_page: Option<OutboundPageTrack>,
}

impl BtPagerState {
    pub fn new(now: Instant) -> Self {
        Self {
            attempts: 0,
            in_progress_streak: 0,
            rr_index: 1,
            next_page_at: now,
            gen_id: 0,
            event_triggered: false,
            last_page: None,
        }
    }

    pub fn gen_id(&self) -> u32 {
        self.gen_id
    }

    pub fn attempts(&self) -> u8 {
        self.attempts
    }

    pub fn is_event_triggered(&self) -> bool {
        self.event_triggered
    }

    pub fn is_exhausted(&self) -> bool {
        self.attempts >= PAGER_MAX_ATTEMPTS
    }

    pub fn is_due(&self, now: Instant) -> bool {
        !self.is_exhausted() && now >= self.next_page_at
    }

    pub fn next_page_at(&self) -> Instant {
        self.next_page_at
    }

    /// Resets attempt budget for background paging and arms the next outbound page after `delay`.
    ///
    /// Clears any completed outbound-page echo tracker while preserving an actively in-flight
    /// outbound page tracker until its worker completes so a concurrent ACL echo from an older
    /// page cannot clobber the fresh wake.
    pub fn reset_and_arm(&mut self, now: Instant, delay: Duration) {
        self.attempts = 0;
        self.in_progress_streak = 0;
        self.rr_index = 1;
        self.next_page_at = now + delay;
        self.gen_id = self.gen_id.wrapping_add(1);
        self.event_triggered = false;
        if self.last_page.as_ref().is_some_and(|lp| !lp.in_flight) {
            self.last_page = None;
        }
    }

    /// Resets attempt budget for an explicit or event-driven wake (`ConnectSession` or a newly
    /// connected/resolved peer) so it can fire even if the adapter is still in a Discoverable window.
    pub fn reset_and_arm_triggered(&mut self, now: Instant, delay: Duration) {
        self.reset_and_arm(now, delay);
        self.event_triggered = true;
    }

    /// Clears pre-pairing outbound page echo tracking and advances `gen_id` when a new pairing
    /// window opens (adapter `Discoverable` edge or explicit `SetPairingMode(true)`).
    ///
    /// This guarantees a pre-pairing failed or still-in-flight outbound page can neither suppress
    /// a fresh re-pair nor clobber the fresh pairing window with a stale `record_outcome()`, while
    /// any outbound page launched *after* pairing starts still gets full self-induced echo
    /// suppression (preventing 300 ms storms during long `explicit_pairing_until` or
    /// `PostSspGrace` windows once `HoldMode` opens).
    pub fn on_pairing_started(&mut self) {
        self.last_page = None;
        self.gen_id = self.gen_id.wrapping_add(1);
    }

    /// Returns `true` if a `Device1.PropertiesChanged(Connected=true / ServicesResolved=true)`
    /// signal for `peer_mac` is a self-induced ACL echo from our own active or recently completed
    /// outbound page attempt to that same peer (and therefore must NOT reset `attempts = 0` or
    /// invalidate the in-flight page's `gen_id`).
    ///
    /// Returns `false` for different peers, genuine inbound reconnects arriving after
    /// [`SELF_CONNECTED_ECHO_WINDOW`] (`5 s`) of calm settlement, and fresh pairing connections
    /// after [`Self::on_pairing_started`] cleared pre-pairing page tracking.
    pub fn is_self_induced_connected_signal(&self, now: Instant, peer_mac: Option<&str>) -> bool {
        let Some(ref lp) = self.last_page else {
            return false;
        };
        let same_peer = peer_mac.is_some_and(|m| m.eq_ignore_ascii_case(&lp.peer_mac));
        if !same_peer {
            return false;
        }
        lp.in_flight
            || lp
                .finished_at
                .is_some_and(|t| now.saturating_duration_since(t) < SELF_CONNECTED_ECHO_WINDOW)
    }

    /// Arms an outbound page on `Device1.PropertiesChanged`:
    /// - `services_resolved == true`: SDP finished -> fire immediately (`0 ms`).
    /// - `Connected == true` only: settle for `300 ms` so SSP & inbound RFCOMM ch 19 win without glare.
    pub fn on_device_connected_signal(&mut self, now: Instant, services_resolved: bool) {
        let delay = if services_resolved {
            Duration::ZERO
        } else {
            CONNECTED_SETTLE_DELAY
        };
        self.reset_and_arm_triggered(now, delay);
    }

    /// Peer-aware variant of [`Self::on_device_connected_signal`] that ignores self-induced
    /// `Connected=true` / `ServicesResolved=true` echoes from our own active or recently
    /// completed outbound page attempt to `peer_mac`. Returns `true` iff the pager was woken.
    pub fn on_device_connected_signal_for_peer(
        &mut self,
        now: Instant,
        peer_mac: Option<&str>,
        services_resolved: bool,
    ) -> bool {
        if self.is_self_induced_connected_signal(now, peer_mac) {
            return false;
        }
        self.on_device_connected_signal(now, services_resolved);
        true
    }

    /// Marks the start of an outbound page attempt without peer-echo tracking (unit tests and
    /// callers without a target MAC), returning the generation ID to match against `record_outcome`.
    pub fn begin_attempt(&mut self) -> u32 {
        self.event_triggered = false;
        self.gen_id
    }

    /// Marks the start of an outbound page attempt targeting `peer_mac`, recording `peer_mac` as
    /// in-flight so ACL `Connected=true` echoes from this attempt cannot reset the attempt budget
    /// or invalidate `launched_gen`.
    pub fn begin_attempt_for(&mut self, peer_mac: &str) -> u32 {
        self.event_triggered = false;
        self.last_page = Some(OutboundPageTrack {
            peer_mac: peer_mac.to_ascii_uppercase(),
            gen_id: self.gen_id,
            in_flight: true,
            finished_at: None,
        });
        self.gen_id
    }

    /// Marks an in-flight outbound attempt complete without consuming attempt budget or advancing
    /// backoff (used when cold-boot direct RFCOMM hands off cleanly to BlueZ `ConnectProfile` on
    /// channel rotation, timeout, or connection success).
    pub fn finish_attempt_without_backoff(&mut self, launched_gen: u32, now: Instant) {
        if let Some(ref mut lp) = self.last_page
            && lp.gen_id == launched_gen
        {
            lp.in_flight = false;
            lp.finished_at = Some(now);
        }
    }

    /// Aborts a started attempt whose worker thread failed to spawn, clearing its echo tracker
    /// (since no Bluetooth page hit the wire) and deferring the next page by at least `delay`.
    pub fn abort_attempt(&mut self, launched_gen: u32, now: Instant, delay: Duration) {
        if self
            .last_page
            .as_ref()
            .is_some_and(|lp| lp.gen_id == launched_gen)
        {
            self.last_page = None;
        }
        self.defer_at_least(now, delay);
    }

    /// Delays the next outbound page to at least `now + delay` without resetting attempt budget.
    pub fn defer_at_least(&mut self, now: Instant, delay: Duration) {
        let target = now + delay;
        if target > self.next_page_at {
            self.next_page_at = target;
        }
    }

    /// Picks the next target MAC (primary for first 2 attempts, then round-robin across bonded peers).
    pub fn pick_candidate<'a>(&mut self, candidates: &'a [String]) -> Option<&'a str> {
        if candidates.is_empty() || self.is_exhausted() {
            return None;
        }
        if self.attempts < 2 || candidates.len() == 1 {
            Some(candidates[0].as_str())
        } else {
            let pick = candidates[self.rr_index % candidates.len()].as_str();
            self.rr_index = self.rr_index.wrapping_add(1);
            Some(pick)
        }
    }

    /// Applies the outcome of an outbound page launched at `launched_gen`.
    /// Stale completions (when `launched_gen != self.gen_id`, e.g. a fresh `ConnectSession` or
    /// different-peer wake arrived mid-flight) still release `in_flight` on their matching tracker
    /// while ignoring the stale backoff so fresh wakes are never clobbered.
    pub fn record_outcome(
        &mut self,
        launched_gen: u32,
        now: Instant,
        outcome: PageAttemptOutcome,
    ) -> Option<Duration> {
        if let Some(ref mut lp) = self.last_page
            && lp.gen_id == launched_gen
        {
            lp.in_flight = false;
            lp.finished_at = Some(now);
        }
        if launched_gen != self.gen_id {
            return None;
        }
        let step_idx = usize::from(self.attempts).min(PAGER_BACKOFF_SECS.len() - 1);
        let step_delay = Duration::from_secs(PAGER_BACKOFF_SECS[step_idx]);
        let delay = match outcome {
            PageAttemptOutcome::Ok => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                step_delay.max(Duration::from_secs(2))
            }
            PageAttemptOutcome::InProgress => {
                if self.in_progress_streak < PAGE_IN_PROGRESS_MAX_BURST {
                    self.in_progress_streak += 1;
                    Duration::from_millis(500)
                } else {
                    self.in_progress_streak = 0;
                    self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                    step_delay
                }
            }
            PageAttemptOutcome::AuthFailed => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                if self.attempts <= 1 {
                    Duration::from_secs(15)
                } else {
                    Duration::from_secs(30)
                }
            }
            PageAttemptOutcome::ConnectionRefusedOrUnsupported => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                match self.attempts {
                    1 => Duration::from_secs(10),
                    2 => Duration::from_secs(20),
                    _ => Duration::from_secs(30),
                }
            }
            PageAttemptOutcome::UnknownObject => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                step_delay.max(Duration::from_secs(5))
            }
            PageAttemptOutcome::OtherError => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                step_delay
            }
        };
        self.next_page_at = now + delay;
        Some(delay)
    }
}

/// Builds the ordered, deduplicated Bluetooth peer paging candidate list while strictly rejecting
/// malformed MACs and our own local `hci0` adapter MAC (e.g., when a supervisor exports `CPRX_BT_MAC`
/// with the local adapter address for `GET /info` `bluetoothIDs`).
pub fn collect_paging_candidates(
    adapter_mac: &str,
    last_connected: Option<&str>,
    bt_last: Option<&str>,
    explicit_bt_mac: Option<&str>,
    bonded_peers: &[String],
) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    let adapter_upper = adapter_mac.to_ascii_uppercase();
    let mut push_unique = |mac: &str| {
        let up = mac.to_ascii_uppercase();
        if parse_mac(&up).is_some() && up != adapter_upper && !candidates.iter().any(|m| m == &up) {
            candidates.push(up);
        }
    };
    if let Some(m) = last_connected {
        push_unique(m);
    }
    if let Some(m) = bt_last {
        push_unique(m);
    }
    if let Some(m) = explicit_bt_mac {
        push_unique(m);
    }
    for m in bonded_peers {
        push_unique(m);
    }
    candidates
}

/// Bounded in-memory guard recording `(peer_mac, rfcomm_channel)` pairs that returned
/// `ECONNREFUSED` (`ChannelRefused`) during direct `BTPROTO_RFCOMM` dial.
/// Prevents re-dialing a stale cached channel if `bt-rfcomm-channels.txt` could not be pruned
/// on disk yet (e.g., early read-only boot `EROFS`); cleared for `peer_mac` as soon as BlueZ
/// `Profile1.NewConnection` learns a fresh channel or on `ClearPairings` / `ForgetDevice`.
#[derive(Debug, Default)]
pub struct RefusedRfcommCache {
    entries: Vec<(String, u8)>,
}

impl RefusedRfcommCache {
    const MAX_ENTRIES: usize = 16;

    pub fn record_refused(&mut self, peer_mac: &str, channel: u8) {
        let up = peer_mac.to_ascii_uppercase();
        if self.entries.iter().any(|(m, c)| m == &up && *c == channel) {
            return;
        }
        if self.entries.len() >= Self::MAX_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push((up, channel));
    }

    pub fn is_refused(&self, peer_mac: &str, channel: u8) -> bool {
        let up = peer_mac.to_ascii_uppercase();
        self.entries.iter().any(|(m, c)| m == &up && *c == channel)
    }

    pub fn clear_peer(&mut self, peer_mac: &str) {
        let up = peer_mac.to_ascii_uppercase();
        self.entries.retain(|(m, _)| m != &up);
    }

    pub fn clear_all(&mut self) {
        self.entries.clear();
    }
}
