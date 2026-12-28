// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator NMEA location forwarding and HID datagram ingress handlers.

use super::state::SimState;
use crate::ipc::{ContinuityEvent, NmeaSentenceMask};
use crate::session::{LocationForwarder, format_nmea_kinds};
use crate::{cprx_err, cprx_life};
use cprx_hid::hid_bridge::{HidDatagram, MAX_HID_DATAGRAM_BYTES, parse_hid_datagram_bounds};
use cprx_iap2::control::LocationMask;
use cprx_iap2::nmea::{NmeaBatchResult, parse_and_filter_nmea_batch, parse_nmea_datagram};
use std::io;
use std::os::unix::net::UnixDatagram;
use std::time::Instant;

#[derive(Default)]
pub(super) struct SimLocationState {
    pub(super) active: bool,
    pub(super) mask: LocationMask,
    pub(super) forwarder: LocationForwarder,
}

impl SimLocationState {
    pub(super) fn location_event(active: bool, mask: LocationMask) -> ContinuityEvent {
        let mask = if active {
            mask
        } else {
            LocationMask::default()
        };
        ContinuityEvent::LocationControl {
            active,
            mask: NmeaSentenceMask::from_iap2_mask(mask),
        }
    }

    pub(super) fn set_state(&mut self, active: bool, mask: LocationMask) -> LocationMask {
        let eff_mask = if active {
            mask
        } else {
            LocationMask::default()
        };
        self.active = active;
        self.mask = eff_mask;
        if !active {
            self.forwarder.reset_session();
        }
        eff_mask
    }

    pub(super) fn reset_and_was_active(&mut self) -> bool {
        let was_active = self.active;
        self.active = false;
        self.mask = LocationMask::default();
        self.forwarder.reset_session();
        was_active
    }
}

impl SimState {
    pub(super) fn handle_location_batch(
        &mut self,
        source: &str,
        batch: NmeaBatchResult,
        now: Instant,
    ) {
        if batch.rejected > 0 {
            self.stats.location_rejected = self
                .stats
                .location_rejected
                .saturating_add(batch.rejected.min(u32::MAX as usize) as u32);
            if let Some(suppressed) = self.location.forwarder.take_parse_err_log(now) {
                cprx_err!(
                    "LOCATION_TX_ERR: sim=true source={source} reason=invalid_nmea rejected={} suppressed={suppressed}",
                    batch.rejected
                );
            }
        }
        if batch.forward.is_empty() {
            return;
        }
        let due = self.location.forwarder.select_due(now, batch.forward);
        if due.is_empty() {
            return;
        }
        let first = self.location.forwarder.mark_sent(now, &due);
        let kinds = format_nmea_kinds(&due);
        self.stats.location_tx_batches = self.stats.location_tx_batches.saturating_add(1);
        self.stats.location_tx_sentences = self
            .stats
            .location_tx_sentences
            .saturating_add(due.len().min(u32::MAX as usize) as u32);
        if first {
            cprx_life!(
                "LOCATION_TX_ACTIVE",
                "sim=true source={source} sentences={} kinds={kinds}",
                due.len()
            );
        }
        cprx_life!(
            "SIM_LOCATION_TX",
            "source={source} sentences={} kinds={kinds} total_batches={} total_sentences={}",
            due.len(),
            self.stats.location_tx_batches,
            self.stats.location_tx_sentences
        );
    }

    pub(super) fn handle_ipc_location(&mut self, sentences: &[String], now: Instant) {
        if !self.location.active {
            return;
        }
        let batch =
            parse_and_filter_nmea_batch(sentences.iter().map(String::as_str), self.location.mask);
        self.handle_location_batch("ipc", batch, now);
    }

    pub(super) fn handle_gps_datagram(&mut self, raw: &[u8], now: Instant) {
        if !self.location.active {
            return;
        }
        let batch = parse_nmea_datagram(raw, self.location.mask).unwrap_or(NmeaBatchResult {
            forward: Vec::new(),
            ignored_valid: 0,
            rejected: 1,
        });
        self.handle_location_batch("gps_sock", batch, now);
    }

    pub(super) fn drain_hid_datagrams(&mut self, hid: &UnixDatagram) {
        let mut buf = [0u8; MAX_HID_DATAGRAM_BYTES + 1];
        for _ in 0..64 {
            match hid.recv(&mut buf) {
                Ok(0) => continue,
                Ok(n) => {
                    let raw = &buf[..n];
                    match std::str::from_utf8(raw).ok().and_then(|s| {
                        parse_hid_datagram_bounds(
                            s,
                            self.opts.display_width,
                            self.opts.display_height,
                        )
                    }) {
                        Some(HidDatagram::Touch(_)) => {
                            self.stats.hid_touch_count =
                                self.stats.hid_touch_count.saturating_add(1);
                            if self.stats.hid_touch_count == 1 {
                                cprx_life!("HID_FIRST_TOUCH", "sim=true");
                            }
                        }
                        Some(HidDatagram::Knob { .. }) => {
                            self.stats.hid_knob_count = self.stats.hid_knob_count.saturating_add(1);
                            if self.stats.hid_knob_count == 1 {
                                cprx_life!("HID_FIRST_KNOB", "sim=true");
                            }
                        }
                        None => {
                            self.stats.hid_parse_err_count =
                                self.stats.hid_parse_err_count.saturating_add(1);
                            cprx_life!("HID_PARSE_ERR", "sim=true len={n}");
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}
