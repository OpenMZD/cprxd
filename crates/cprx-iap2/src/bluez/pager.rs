// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded exponential-backoff Bluetooth pager, candidate selection, and refused RFCOMM cache.

use super::{
    CONNECTED_SETTLE_DELAY, PAGE_IN_PROGRESS_MAX_BURST, PAGER_BACKOFF_SECS, PAGER_MAX_ATTEMPTS,
};
use crate::bt_cache::parse_mac;
use std::time::{Duration, Instant};

#[cfg(feature = "bluez-dbus")]
use super::dbus_ops::{IAP2_PHONE_UUID, mac_to_device_path};
#[cfg(feature = "bluez-dbus")]
use super::policy::AdapterPairingTracker;
#[cfg(all(feature = "bluez-dbus", target_os = "linux"))]
use super::rfcomm::try_direct_rfcomm_page;
#[cfg(feature = "bluez-dbus")]
use super::shared::{BluezShared, BtStatusEvent, PageInFlightGuard};
#[cfg(feature = "bluez-dbus")]
use crate::bt_cache::{list_bonded_peers, read_bt_last};
#[cfg(feature = "bluez-dbus")]
use dbus::blocking::Connection;
#[cfg(feature = "bluez-dbus")]
use std::sync::atomic::Ordering;
#[cfg(feature = "bluez-dbus")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "bluez-dbus")]
use std::thread;

/// Classification of one outbound `Device1.ConnectProfile(IAP2_PHONE_UUID)` attempt.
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
    } else if msg.contains("Authentication") {
        PageAttemptOutcome::AuthFailed
    } else if msg.contains("DoesNotExist")
        || msg.contains("NotSupported")
        || msg.contains("Connection refused")
        || msg.contains("refused")
        || msg.contains("Protocol not available")
    {
        PageAttemptOutcome::ConnectionRefusedOrUnsupported
    } else if msg.contains("UnknownObject") {
        PageAttemptOutcome::UnknownObject
    } else {
        PageAttemptOutcome::OtherError
    }
}

/// Bounded exponential-backoff state machine for outbound Bluetooth iAP2 paging.
///
/// Attempt 1 fires immediately on boot/wake (preserving fast ~6 s cold-boot bring-up); failures
/// step through `1 s -> 2 s -> 4 s -> 8 s -> 15 s` (and `10–30 s` on `Authentication` /
/// `Connection refused` / `DoesNotExist`), stopping after `PAGER_MAX_ATTEMPTS` (`6`) in calm
/// passive listen so unbonded or out-of-range phones never trigger infinite `Paired`/`Connecting`
/// flip-flops.
#[derive(Debug, Clone)]
pub struct BtPagerState {
    attempts: u8,
    in_progress_streak: u8,
    rr_index: usize,
    next_page_at: Instant,
    gen_id: u32,
    event_triggered: bool,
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
    pub fn reset_and_arm(&mut self, now: Instant, delay: Duration) {
        self.attempts = 0;
        self.in_progress_streak = 0;
        self.rr_index = 1;
        self.next_page_at = now + delay;
        self.gen_id = self.gen_id.wrapping_add(1);
        self.event_triggered = false;
    }

    /// Resets attempt budget for an explicit or event-driven wake (`ConnectSession` or a newly
    /// connected/resolved peer) so it can fire even if the adapter is still in a Discoverable window.
    pub fn reset_and_arm_triggered(&mut self, now: Instant, delay: Duration) {
        self.reset_and_arm(now, delay);
        self.event_triggered = true;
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

    /// Marks the start of an outbound page attempt, clearing any one-shot event trigger and
    /// returning the generation ID to match against `record_outcome`.
    pub fn begin_attempt(&mut self) -> u32 {
        self.event_triggered = false;
        self.gen_id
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
    /// `ServicesResolved` arrived mid-flight) are ignored so fresh wakes are never clobbered.
    pub fn record_outcome(
        &mut self,
        launched_gen: u32,
        now: Instant,
        outcome: PageAttemptOutcome,
    ) -> Option<Duration> {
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

/// Evaluates paging gates and spawns one bounded outbound page worker (`cprx-bt-page`) when due.
#[cfg(feature = "bluez-dbus")]
pub(super) fn maybe_launch_page_attempt(
    shared: &Arc<BluezShared>,
    pairing_tracker: &Mutex<AdapterPairingTracker>,
    bluez_ready: bool,
    pairing_now: bool,
) {
    let wifi_now = shared.wifi_carplay_active.load(Ordering::Relaxed);
    let now = Instant::now();
    let (ready_to_page, pager_event_triggered) = shared
        .pager
        .lock()
        .map(|pg| (pg.is_due(now), pg.is_event_triggered()))
        .unwrap_or((false, false));
    let paging_paused = shared
        .pause_paging
        .lock()
        .map(|p| p.is_paused(now))
        .unwrap_or(false);
    let hold_active = shared
        .hold
        .lock()
        .map(|h| h.policy.is_paging_suppressed(now))
        .unwrap_or(false);
    let disc_suppress = pairing_now
        || (!shared.cfg.manage_discoverable
            && pairing_tracker
                .lock()
                .map(|t| t.is_discoverable())
                .unwrap_or(false));
    let allow_page = !paging_paused && !hold_active && (pager_event_triggered || !disc_suppress);

    if !(bluez_ready
        && !wifi_now
        && allow_page
        && !shared.active_rfcomm.load(Ordering::Relaxed)
        && !shared.page_in_flight.load(Ordering::Relaxed)
        && ready_to_page)
    {
        return;
    }

    let adapter_mac = shared
        .adapter_mac_state
        .lock()
        .map(|g| g.0.clone())
        .unwrap_or_default();
    let last_conn_opt = shared
        .last_connected_mac
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let bt_last_opt = read_bt_last(&shared.cfg.bt_cache_path);
    let bonded = list_bonded_peers(&shared.cfg.bt_lib_dir, &adapter_mac);
    let raw_candidates = collect_paging_candidates(
        &adapter_mac,
        last_conn_opt.as_deref(),
        bt_last_opt.as_deref(),
        shared.cfg.explicit_bt_mac.as_deref(),
        &bonded,
    );
    let candidates = shared
        .hold
        .lock()
        .map(|h| h.policy.filter_paging_candidates(raw_candidates, now))
        .unwrap_or_default();

    let target_and_gen = shared.pager.lock().ok().and_then(|mut pg| {
        if let Some(mac) = pg.pick_candidate(&candidates).map(str::to_string) {
            Some((mac, pg.begin_attempt()))
        } else {
            // Zero bonded candidates -> re-check calmly without consuming budget.
            pg.defer_at_least(now, Duration::from_millis(500));
            None
        }
    });
    let Some((peer_mac, launched_gen)) = target_and_gen else {
        return;
    };
    let Some(page_guard) = shared.try_claim_page_in_flight() else {
        return;
    };
    shared.emit(BtStatusEvent::PageSent {
        peer_mac: peer_mac.clone(),
    });

    let shared_w = Arc::clone(shared);
    if let Err(e) = thread::Builder::new()
        .name("cprx-bt-page".into())
        .spawn(move || run_bt_page_worker(shared_w, peer_mac, launched_gen, page_guard))
    {
        if let Ok(mut pg) = shared.pager.lock() {
            pg.defer_at_least(Instant::now(), Duration::from_secs(2));
        }
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-bt-page thread failed: {e}"
        )));
    }
}

#[cfg(feature = "bluez-dbus")]
fn run_bt_page_worker(
    shared: Arc<BluezShared>,
    peer_mac: String,
    launched_gen: u32,
    _page_guard: PageInFlightGuard,
) {
    // Prefer direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` when a cached channel exists, falling
    // straight through to BlueZ `Device1.ConnectProfile` on channel rotation.
    #[cfg(target_os = "linux")]
    let direct_outcome = try_direct_rfcomm_page(&shared, &peer_mac);
    #[cfg(not(target_os = "linux"))]
    let direct_outcome: Option<PageAttemptOutcome> = None;

    let final_outcome = direct_outcome.unwrap_or_else(|| {
        let dev_path = mac_to_device_path(&shared.cfg.hci, &peer_mac);
        match Connection::new_system() {
            Ok(c) => {
                let dev_proxy = c.with_proxy("org.bluez", &dev_path, Duration::from_millis(2500));
                let res: Result<(), dbus::Error> = dev_proxy.method_call(
                    "org.bluez.Device1",
                    "ConnectProfile",
                    (IAP2_PHONE_UUID,),
                );
                match res {
                    Ok(()) => PageAttemptOutcome::Ok,
                    Err(err) => classify_page_error(&err.to_string()),
                }
            }
            Err(err) => {
                shared.emit(BtStatusEvent::Error(format!(
                    "cprx-bt-page dbus connect failed: {err}"
                )));
                PageAttemptOutcome::OtherError
            }
        }
    });
    if let Ok(mut pg) = shared.pager.lock() {
        pg.record_outcome(launched_gen, Instant::now(), final_outcome);
    }
}
