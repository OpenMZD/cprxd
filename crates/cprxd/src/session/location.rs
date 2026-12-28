// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-kind (`GGA`/`RMC`/`HDT`) rate-limiting, coalescing, and fail-loudly log throttling for
//! CarPlay Wi-Fi iAP2 `LocationInformation` (`0xFFFB`) forwarding.

use super::SharedRuntimeState;
use crate::ipc::{ContinuityEvent, NmeaSentenceMask};
use crate::{cprx_err, cprx_life};
use cprx_iap2::control::LocationMask;
use cprx_iap2::nmea::{NmeaSentenceKind, NormalizedNmea};
#[cfg(test)]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
pub(super) type LocationTxHook = Arc<dyn Fn(&[u8]) -> Result<(), &'static str> + Send + Sync>;

/// Minimum interval between forwarded `0xFFFB` sentences of the SAME NMEA kind (`<= 2 Hz`).
/// Independent per-kind slots (`GGA`, `RMC`, `HDT`) ensure line-by-line feeders sending `$GPGGA`
/// followed milliseconds later by `$GPRMC` deliver both sentences in the same 1 Hz GPS epoch
/// while still strictly bounding bursts to `<= 2 Hz` per kind.
pub const LOCATION_MIN_TX_INTERVAL: Duration = Duration::from_millis(500);

/// Rate-limit interval for `LOCATION_TX_ERR` logs so persistent invalid input or link pressure
/// fails loudly without flooding stderr or the 64 KiB flight recorder.
pub const LOCATION_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct LocationForwarder {
    last_sent: [Option<Instant>; 3],
    first_tx_logged: bool,
    last_tx_err_log: Option<Instant>,
    suppressed_tx_errs: u32,
    last_parse_err_log: Option<Instant>,
    suppressed_parse_errs: u32,
}

impl LocationForwarder {
    pub fn reset_session(&mut self) {
        self.last_sent = [None; 3];
        self.first_tx_logged = false;
        self.last_tx_err_log = None;
        self.suppressed_tx_errs = 0;
        self.last_parse_err_log = None;
        self.suppressed_parse_errs = 0;
    }

    /// Selects sentences whose per-kind `500 ms` (`<= 2 Hz`) TX window is open at `now`.
    /// Does NOT advance `last_sent` until `mark_sent` confirms the iAP2 CSM actually queued,
    /// so transient `iap2_window_full` rejections never waste a 500 ms slot.
    pub fn select_due(&self, now: Instant, items: Vec<NormalizedNmea>) -> Vec<NormalizedNmea> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(slot) = item.kind.iap2_slot() else {
                continue;
            };
            let due = self.last_sent[slot]
                .is_none_or(|prev| now.saturating_duration_since(prev) >= LOCATION_MIN_TX_INTERVAL);
            if due {
                out.push(item);
            }
        }
        out
    }

    /// Records a successful `0xFFFB` TX at `now`. Returns `true` iff this is the first successful
    /// location transmission of the current CarPlay session (to emit one-shot `LOCATION_TX_ACTIVE`).
    pub fn mark_sent(&mut self, now: Instant, items: &[NormalizedNmea]) -> bool {
        for item in items {
            if let Some(slot) = item.kind.iap2_slot() {
                self.last_sent[slot] = Some(now);
            }
        }
        !std::mem::replace(&mut self.first_tx_logged, true)
    }

    pub fn take_tx_err_log(&mut self, now: Instant) -> Option<u32> {
        if self
            .last_tx_err_log
            .is_some_and(|t| now.saturating_duration_since(t) < LOCATION_ERR_LOG_INTERVAL)
        {
            self.suppressed_tx_errs = self.suppressed_tx_errs.saturating_add(1);
            return None;
        }
        self.last_tx_err_log = Some(now);
        Some(std::mem::take(&mut self.suppressed_tx_errs))
    }

    pub fn take_parse_err_log(&mut self, now: Instant) -> Option<u32> {
        if self
            .last_parse_err_log
            .is_some_and(|t| now.saturating_duration_since(t) < LOCATION_ERR_LOG_INTERVAL)
        {
            self.suppressed_parse_errs = self.suppressed_parse_errs.saturating_add(1);
            return None;
        }
        self.last_parse_err_log = Some(now);
        Some(std::mem::take(&mut self.suppressed_parse_errs))
    }
}

pub(crate) fn format_nmea_kinds(items: &[NormalizedNmea]) -> String {
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let name = match item.kind {
            NmeaSentenceKind::Gpgga => "GPGGA",
            NmeaSentenceKind::Gprmc => "GPRMC",
            NmeaSentenceKind::Gphdt => "GPHDT",
            NmeaSentenceKind::Gpvtg => "GPVTG",
        };
        parts.push(name);
    }
    parts.join(",")
}

/// Encapsulates active location state, NMEA sentence mask, and per-kind TX forwarder.
#[derive(Default)]
pub(super) struct LocationRuntimeState {
    active: AtomicBool,
    mask: Mutex<LocationMask>,
    fwd: Mutex<LocationForwarder>,
    #[cfg(test)]
    tx_hook: Mutex<Option<LocationTxHook>>,
}

impl LocationRuntimeState {
    pub(super) fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub(super) fn mask(&self) -> LocationMask {
        self.mask.lock().map(|g| *g).unwrap_or_default()
    }

    pub(super) fn reset_forwarder(&self) {
        if let Ok(mut g) = self.fwd.lock() {
            g.reset_session();
        }
    }

    pub(super) fn set_control(&self, active: bool, mask: LocationMask) {
        self.active.store(active, Ordering::SeqCst);
        if let Ok(mut g) = self.mask.lock() {
            *g = mask;
        }
        if !active {
            self.reset_forwarder();
        }
    }

    pub(super) fn reset_for_new_session(&self) {
        self.active.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.mask.lock() {
            *g = LocationMask::default();
        }
        self.reset_forwarder();
    }

    pub(super) fn take_active_and_reset(&self) -> bool {
        let was_active = self.active.swap(false, Ordering::SeqCst);
        if let Ok(mut g) = self.mask.lock() {
            *g = LocationMask::default();
        }
        self.reset_forwarder();
        was_active
    }

    pub(super) fn active_replay_event(&self) -> Option<ContinuityEvent> {
        if !self.is_active() {
            return None;
        }
        Some(ContinuityEvent::LocationControl {
            active: true,
            mask: NmeaSentenceMask::from_iap2_mask(self.mask()),
        })
    }

    #[cfg(test)]
    pub(super) fn set_tx_hook(&self, hook: Option<LocationTxHook>) {
        if let Ok(mut g) = self.tx_hook.lock() {
            *g = hook;
        }
    }
}

impl SharedRuntimeState {
    fn dispatch_location_csm(&self, csm_bytes: &[u8]) -> Result<(), &'static str> {
        #[cfg(test)]
        if let Ok(g) = self.location.tx_hook.lock()
            && let Some(ref hook) = *g
        {
            return hook(csm_bytes);
        }
        self.session_ctl.send_wifi_iap2_csm(csm_bytes)
    }

    fn forward_nmea_batch(&self, source: &str, batch: cprx_iap2::nmea::NmeaBatchResult) {
        let now = Instant::now();
        if batch.rejected > 0 {
            let log_suppressed = self
                .location
                .fwd
                .lock()
                .ok()
                .and_then(|mut g| g.take_parse_err_log(now));
            if let Some(suppressed) = log_suppressed {
                cprx_err!(
                    "LOCATION_TX_ERR: source={source} reason=invalid_nmea rejected={} suppressed={suppressed}",
                    batch.rejected
                );
            }
        }
        if batch.forward.is_empty() {
            return;
        }
        let due = match self.location.fwd.lock() {
            Ok(g) => g.select_due(now, batch.forward),
            Err(_) => return,
        };
        if due.is_empty() {
            return;
        }
        let wire_sentences: Vec<String> = due.iter().map(|n| n.wire.clone()).collect();
        let csm =
            cprx_iap2::control::Iap2ControlSession::encode_location_information(&wire_sentences);
        match self.dispatch_location_csm(&csm) {
            Ok(()) => {
                let first = self
                    .location
                    .fwd
                    .lock()
                    .map(|mut g| g.mark_sent(now, &due))
                    .unwrap_or(false);
                if first {
                    let kinds = format_nmea_kinds(&due);
                    cprx_life!(
                        "LOCATION_TX_ACTIVE",
                        "source={source} sentences={} kinds={kinds}",
                        due.len()
                    );
                }
            }
            Err(reason) => {
                let log_suppressed = self
                    .location
                    .fwd
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take_tx_err_log(now));
                if let Some(suppressed) = log_suppressed {
                    cprx_err!(
                        "LOCATION_TX_ERR: source={source} reason={reason} suppressed={suppressed}"
                    );
                }
            }
        }
    }

    /// Validates, `$GN -> $GP`-normalizes, mask-filters, rate-limits (`<= 2 Hz` per kind), and
    /// forwards NMEA-0183 sentences from `ContinuityCommand::SendLocation` onto Wi-Fi iAP2
    /// `LocationInformation` (`0xFFFB`). Fails closed silently when `!location_active`.
    pub fn forward_nmea_sentences(&self, source: &str, sentences: &[String]) {
        if !self.location.is_active() {
            return;
        }
        let mask = self.location.mask();
        let batch = cprx_iap2::nmea::parse_and_filter_nmea_batch(
            sentences.iter().map(String::as_str),
            mask,
        );
        self.forward_nmea_batch(source, batch);
    }

    /// Validates, `$GN -> $GP`-normalizes, mask-filters, rate-limits (`<= 2 Hz` per kind), and
    /// forwards a raw `/run/cprxd/gps.sock` NMEA-0183 datagram onto Wi-Fi iAP2
    /// `LocationInformation` (`0xFFFB`). Fails closed silently when `!location_active`.
    pub fn handle_gps_datagram(&self, raw: &[u8]) {
        if !self.location.is_active() {
            return;
        }
        let mask = self.location.mask();
        let batch = cprx_iap2::nmea::parse_nmea_datagram(raw, mask).unwrap_or(
            cprx_iap2::nmea::NmeaBatchResult {
                forward: Vec::new(),
                ignored_valid: 0,
                rejected: 1,
            },
        );
        self.forward_nmea_batch("gps_sock", batch);
    }
}
