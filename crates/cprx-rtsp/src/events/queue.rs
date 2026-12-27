// SPDX-License-Identifier: GPL-3.0-or-later
//! 3-tier priority outbound command queue (`Hid > Control > Iap2`) with in-place touch coalescing.

use super::{EventCommandKind, EventPriority, OutboundCommand};
use crate::bplist::Plist;
use crate::rtsp_wire::SessionStopSignal;
use cprx_hid::wake::WakeNotifier;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct EventQueueState {
    hid: VecDeque<OutboundCommand>,
    control: VecDeque<OutboundCommand>,
    iap2: VecDeque<OutboundCommand>,
    closed: bool,
    connected: bool,
}

/// Thread-safe handle for enqueuing `POST /command` messages onto the Reverse Event TCP channel.
#[derive(Clone)]
pub struct ReverseEventSender {
    inner: Arc<(Mutex<EventQueueState>, Condvar)>,
    hid_acks: Arc<AtomicU32>,
    knob_acks: Arc<AtomicU32>,
    coalesced_touch: Arc<AtomicU32>,
    queued_count: Arc<AtomicU32>,
    hid_ack_wake: Option<Arc<WakeNotifier>>,
}

impl ReverseEventSender {
    pub fn new() -> Self {
        Self::new_with_wake(None)
    }

    pub fn new_with_wake(hid_ack_wake: Option<Arc<WakeNotifier>>) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(EventQueueState {
                    hid: VecDeque::new(),
                    control: VecDeque::new(),
                    iap2: VecDeque::new(),
                    closed: false,
                    connected: false,
                }),
                Condvar::new(),
            )),
            hid_acks: Arc::new(AtomicU32::new(0)),
            knob_acks: Arc::new(AtomicU32::new(0)),
            coalesced_touch: Arc::new(AtomicU32::new(0)),
            queued_count: Arc::new(AtomicU32::new(0)),
            hid_ack_wake,
        }
    }

    pub(super) fn set_connected(&self, connected: bool) {
        if let Ok(mut st) = self.inner.0.lock() {
            st.connected = connected;
        }
    }

    pub(super) fn take_coalesced_touch(&self) -> u32 {
        self.coalesced_touch.swap(0, Ordering::AcqRel)
    }

    pub(super) fn queued_count(&self) -> u32 {
        self.queued_count.load(Ordering::Acquire)
    }

    pub(super) fn record_ack(&self, kind: EventCommandKind, ev_stop_wait: bool) {
        match kind {
            EventCommandKind::Knob => {
                self.hid_acks.fetch_add(1, Ordering::Release);
                self.knob_acks.fetch_add(1, Ordering::Release);
                if ev_stop_wait && let Some(ref w) = self.hid_ack_wake {
                    w.signal();
                }
            }
            EventCommandKind::Touch => {
                self.hid_acks.fetch_add(1, Ordering::Release);
            }
            EventCommandKind::OtherHid => {
                self.hid_acks.fetch_add(1, Ordering::Release);
                if let Some(ref w) = self.hid_ack_wake {
                    w.signal();
                }
            }
            EventCommandKind::ControlOrIap2 => {}
        }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.0.lock().map(|g| g.connected).unwrap_or(false)
    }

    pub fn hid_ack_count(&self) -> u32 {
        self.hid_acks.load(Ordering::Acquire)
    }

    /// Returns monotonic count of acknowledged outbound rotary **knob** HID reports strictly
    /// isolated from touch ACKs (used when `CPRX_EV_STOP_WAIT=1` stop-and-wait fallback is active).
    pub fn knob_ack_count(&self) -> u32 {
        self.knob_acks.load(Ordering::Acquire)
    }

    /// Queues a reverse-event `POST /command` onto the open channel. Returns `false` if closed.
    #[must_use]
    pub fn send_command(&self, cmd_type: &str, params: Plist, priority: EventPriority) -> bool {
        let kind = if priority == EventPriority::Hid {
            EventCommandKind::OtherHid
        } else {
            EventCommandKind::ControlOrIap2
        };
        self.send_command_inner(cmd_type, params, priority, None, kind)
    }

    fn send_command_inner(
        &self,
        cmd_type: &str,
        params: Plist,
        priority: EventPriority,
        touch_tip_mask: Option<u8>,
        kind: EventCommandKind,
    ) -> bool {
        let Ok(mut st) = self.inner.0.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let item = OutboundCommand {
            cmd_type: cmd_type.to_string(),
            params,
            priority,
            touch_tip_mask,
            enqueued_at: Instant::now(),
            kind,
        };
        match priority {
            EventPriority::Hid => {
                if let Some(mask) = touch_tip_mask
                    && let Some(back) = st.hid.back_mut()
                    && back.touch_tip_mask == Some(mask)
                {
                    // Coalesce stale mid-drag touch frame in-place without dropping press/release edges.
                    *back = item;
                    self.coalesced_touch.fetch_add(1, Ordering::Relaxed);
                    self.inner.1.notify_one();
                    return true;
                }
                if st.hid.len() >= 64 {
                    st.hid.pop_front();
                }
                st.hid.push_back(item);
            }
            EventPriority::Control => {
                if st.control.len() >= 64 {
                    st.control.pop_front();
                }
                st.control.push_back(item);
            }
            EventPriority::Iap2 => {
                if st.iap2.len() >= 32 {
                    st.iap2.pop_front();
                }
                st.iap2.push_back(item);
            }
        }
        self.queued_count.store(
            (st.hid.len() + st.control.len() + st.iap2.len()) as u32,
            Ordering::Release,
        );
        self.inner.1.notify_one();
        true
    }

    /// Queues a generic `hidSendReport` onto the open reverse event channel. Returns `false` if closed.
    #[must_use]
    pub fn send_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            None,
            EventCommandKind::OtherHid,
        )
    }

    /// Queues a rotary Commander knob `hidSendReport` onto the open reverse event channel,
    /// tracking its `200 OK` ACK separately in [`Self::knob_ack_count`] so touch ACKs never
    /// prematurely complete a knob report in stop-and-wait mode.
    #[must_use]
    pub fn send_knob_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            None,
            EventCommandKind::Knob,
        )
    }

    /// Sends a touch HID report (5B single-touch or 24B 4-slot multi-touch), optionally coalescing
    /// back-to-back moves that preserve the exact same tip-switch contact bitmask.
    /// Returns `false` if the reverse event channel is closed.
    #[must_use]
    pub fn send_touch_hid_report(&self, uuid: &str, report: &[u8], coalesce: bool) -> bool {
        let tip_mask = if coalesce {
            touch_tip_bitmask(report)
        } else {
            None
        };
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            tip_mask,
            EventCommandKind::Touch,
        )
    }

    #[must_use]
    pub fn send_force_keyframe(&self, display_uuid: &str) -> bool {
        self.send_command(
            "forceKeyFrame",
            Plist::dict(vec![("uuid", Plist::String(display_uuid.to_string()))]),
            EventPriority::Control,
        )
    }

    #[must_use]
    pub fn send_night_mode(&self, enabled: bool) -> bool {
        self.send_command(
            "setNightMode",
            Plist::dict(vec![("nightMode", Plist::Bool(enabled))]),
            EventPriority::Control,
        )
    }

    #[must_use]
    pub fn send_request_ui(&self, url: &str) -> bool {
        let params = if url.is_empty() {
            Plist::dict(vec![])
        } else {
            Plist::dict(vec![("url", Plist::String(url.to_string()))])
        };
        self.send_command("requestUI", params, EventPriority::Control)
    }

    #[must_use]
    pub fn send_request_siri(&self, action: u8) -> bool {
        self.send_command(
            "requestSiri",
            Plist::dict(vec![("siriAction", Plist::UInt(u64::from(action)))]),
            EventPriority::Control,
        )
    }

    /// Returns `true` when the reverse event channel is open and the iAP2 queue has ample
    /// headroom (`< 16` pending items, well below the 32-item cap) so sequenced iAP2 link packets
    /// can be enqueued without risking queue-overflow drops and `tx_seq` gaps.
    pub fn can_queue_iap2(&self) -> bool {
        self.inner
            .0
            .lock()
            .map(|st| !st.closed && st.iap2.len() < 16)
            .unwrap_or(false)
    }

    #[must_use]
    pub fn send_iap2_message(&self, data: &[u8]) -> bool {
        self.send_command_inner(
            "iAPSendMessage",
            Plist::dict(vec![("data", Plist::Data(data.to_vec()))]),
            EventPriority::Iap2,
            None,
            EventCommandKind::ControlOrIap2,
        )
    }

    pub fn close(&self) {
        if let Ok(mut st) = self.inner.0.lock() {
            st.closed = true;
            st.connected = false;
            self.inner.1.notify_all();
        }
    }

    pub(super) fn pop_next(&self, stop: &SessionStopSignal) -> Option<OutboundCommand> {
        let mut st = self.inner.0.lock().ok()?;
        loop {
            if st.closed || stop.is_stopped() {
                return None;
            }
            let popped = st
                .hid
                .pop_front()
                .or_else(|| st.control.pop_front())
                .or_else(|| st.iap2.pop_front());
            if let Some(cmd) = popped {
                self.queued_count.store(
                    (st.hid.len() + st.control.len() + st.iap2.len()) as u32,
                    Ordering::Release,
                );
                return Some(cmd);
            }
            let (guard, _) = self
                .inner
                .1
                .wait_timeout(st, Duration::from_millis(100))
                .ok()?;
            st = guard;
        }
    }
}

impl Default for ReverseEventSender {
    fn default() -> Self {
        Self::new()
    }
}

fn touch_tip_bitmask(report: &[u8]) -> Option<u8> {
    match report.len() {
        5 => Some(report[0] & 0x01),
        24 => {
            // 4-slot Multi-Touch layout: [slot_id, tip_switch, x_lo, x_hi, y_lo, y_hi] * 4
            let mut m = 0u8;
            for i in 0..4 {
                if (report[i * 6 + 1] & 0x01) != 0 {
                    m |= 1 << i;
                }
            }
            Some(m)
        }
        _ => None,
    }
}
