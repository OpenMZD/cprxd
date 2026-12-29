// SPDX-License-Identifier: GPL-3.0-or-later
//! Priority outbound command queue (`HidOther > Touch > Control > Iap2`) with mid-drag in-flight
//! pacing, edge priority bypass, and in-place touch drag coalescing.

use super::{
    EVENT_PIPELINE_MAX_INFLIGHT, EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT, EventCommandKind,
    EventPriority, OutboundCommand, OutboundPayload,
};
use crate::bplist::Plist;
use crate::rtsp_wire::SessionStopSignal;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct EventQueueState {
    hid_other: VecDeque<OutboundCommand>,
    hid_touch: VecDeque<OutboundCommand>,
    control: VecDeque<OutboundCommand>,
    iap2: VecDeque<OutboundCommand>,
    inflight_total: usize,
    inflight_touch_drags: usize,
    touch_drag_max_inflight: usize,
    backpressure_waits: u32,
    last_touch_tip_mask: Option<u8>,
    closed: bool,
    connected: bool,
}

impl EventQueueState {
    fn new(touch_drag_max_inflight: usize) -> Self {
        Self {
            hid_other: VecDeque::with_capacity(16),
            hid_touch: VecDeque::with_capacity(8),
            control: VecDeque::with_capacity(16),
            iap2: VecDeque::with_capacity(16),
            inflight_total: 0,
            inflight_touch_drags: 0,
            touch_drag_max_inflight: touch_drag_max_inflight.clamp(1, EVENT_PIPELINE_MAX_INFLIGHT),
            backpressure_waits: 0,
            last_touch_tip_mask: None,
            closed: false,
            connected: false,
        }
    }

    fn total_queued(&self) -> usize {
        self.hid_other.len() + self.hid_touch.len() + self.control.len() + self.iap2.len()
    }

    /// Returns `true` when the head of `hid_touch` is ready to transmit.
    ///
    /// A lone coalesceable mid-drag move waits while `inflight_touch_drags >= touch_drag_max_inflight`
    /// so fresher finger positions overwrite it in-place rather than queuing stale coordinates behind
    /// wireless jitter. The instant any edge (`Up`, multi-finger change, `pre_up_move`) queues behind
    /// it (`hid_touch.len() > 1`), the front unlocks immediately so strict FIFO touch ordering is
    /// preserved with zero drag-cap delay on finger release.
    fn can_pop_touch(&self) -> bool {
        let Some(front) = self.hid_touch.front() else {
            return false;
        };
        !front.is_mid_drag
            || self.hid_touch.len() > 1
            || self.inflight_touch_drags < self.touch_drag_max_inflight
    }

    fn pop_next_eligible(&mut self) -> Option<OutboundCommand> {
        if let Some(cmd) = self.hid_other.pop_front() {
            return Some(cmd);
        }
        if self.can_pop_touch()
            && let Some(cmd) = self.hid_touch.pop_front()
        {
            return Some(cmd);
        }
        self.control.pop_front().or_else(|| self.iap2.pop_front())
    }
}

struct ReverseEventShared {
    queue: Mutex<EventQueueState>,
    cv: Condvar,
    hid_acks: AtomicU32,
    knob_acks: AtomicU32,
    coalesced_touch: AtomicU32,
}

/// Thread-safe handle for enqueuing `POST /command` messages onto the Reverse Event TCP channel.
#[derive(Clone)]
pub struct ReverseEventSender {
    shared: Arc<ReverseEventShared>,
}

impl ReverseEventSender {
    pub fn new() -> Self {
        Self::with_touch_drag_max_inflight(EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT)
    }

    pub fn with_touch_drag_max_inflight(touch_drag_max_inflight: usize) -> Self {
        Self {
            shared: Arc::new(ReverseEventShared {
                queue: Mutex::new(EventQueueState::new(touch_drag_max_inflight)),
                cv: Condvar::new(),
                hid_acks: AtomicU32::new(0),
                knob_acks: AtomicU32::new(0),
                coalesced_touch: AtomicU32::new(0),
            }),
        }
    }

    pub(super) fn set_connected(&self, connected: bool) {
        if let Ok(mut st) = self.shared.queue.lock() {
            st.connected = connected;
        }
    }

    pub(super) fn take_coalesced_touch(&self) -> u32 {
        self.shared.coalesced_touch.swap(0, Ordering::AcqRel)
    }

    pub(super) fn take_backpressure_waits(&self) -> u32 {
        self.shared
            .queue
            .lock()
            .map(|mut st| std::mem::take(&mut st.backpressure_waits))
            .unwrap_or(0)
    }

    pub(super) fn on_inflight_acked(&self, is_touch_drag: bool) {
        if let Ok(mut st) = self.shared.queue.lock() {
            st.inflight_total = st.inflight_total.saturating_sub(1);
            if is_touch_drag {
                st.inflight_touch_drags = st.inflight_touch_drags.saturating_sub(1);
            }
            self.shared.cv.notify_one();
        }
    }

    pub(super) fn record_ack(&self, kind: EventCommandKind) {
        match kind {
            EventCommandKind::Knob => {
                self.shared.hid_acks.fetch_add(1, Ordering::Release);
                self.shared.knob_acks.fetch_add(1, Ordering::Release);
            }
            EventCommandKind::Touch | EventCommandKind::OtherHid => {
                self.shared.hid_acks.fetch_add(1, Ordering::Release);
            }
            EventCommandKind::ControlOrIap2 => {}
        }
    }

    pub fn is_connected(&self) -> bool {
        self.shared
            .queue
            .lock()
            .map(|g| g.connected)
            .unwrap_or(false)
    }

    pub fn hid_ack_count(&self) -> u32 {
        self.shared.hid_acks.load(Ordering::Acquire)
    }

    /// Returns monotonic count of acknowledged outbound rotary knob HID reports.
    pub fn knob_ack_count(&self) -> u32 {
        self.shared.knob_acks.load(Ordering::Acquire)
    }

    /// Queues a reverse-event `POST /command` onto the open channel. Returns `false` if closed.
    #[must_use]
    pub fn send_command(&self, cmd_type: &str, params: Plist, priority: EventPriority) -> bool {
        let kind = if priority == EventPriority::Hid {
            EventCommandKind::OtherHid
        } else {
            EventCommandKind::ControlOrIap2
        };
        self.enqueue_non_touch(
            OutboundPayload::Command {
                cmd_type: Cow::Owned(cmd_type.to_string()),
                params,
            },
            priority,
            kind,
        )
    }

    fn enqueue_non_touch(
        &self,
        payload: OutboundPayload,
        priority: EventPriority,
        kind: EventCommandKind,
    ) -> bool {
        let Ok(mut st) = self.shared.queue.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let item = OutboundCommand {
            payload,
            touch_tip_mask: None,
            is_mid_drag: false,
            enqueued_at: Instant::now(),
            kind,
        };
        match priority {
            EventPriority::Hid => {
                if st.hid_other.len() >= 64 {
                    st.hid_other.pop_front();
                }
                st.hid_other.push_back(item);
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
        self.shared.cv.notify_one();
        true
    }

    fn enqueue_touch(
        &self,
        uuid: Cow<'static, str>,
        report: &[u8],
        coalesce: bool,
        force_edge: bool,
    ) -> bool {
        let raw_tip_mask = touch_tip_bitmask(report);
        let tip_mask = if coalesce { raw_tip_mask } else { None };
        let payload = OutboundPayload::from_hid_report(uuid, report);

        let Ok(mut st) = self.shared.queue.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let is_mid_drag = coalesce
            && !force_edge
            && raw_tip_mask.is_some_and(|m| m != 0 && st.last_touch_tip_mask == Some(m));
        st.last_touch_tip_mask = raw_tip_mask;

        let now = Instant::now();
        if let Some(mask) = tip_mask
            && let Some(back) = st.hid_touch.back_mut()
            && back.is_mid_drag
            && back.touch_tip_mask == Some(mask)
        {
            // Coalesce stale mid-drag touch frame in-place without ever overwriting an unsent
            // press/multi-finger edge (`back.is_mid_drag == false`). If the incoming report is an
            // explicit same-tip edge (e.g. a `pre_up_move` flush), promote `back.is_mid_drag` to
            // `false` so it unlocks immediately ahead of the following `Up`.
            back.payload = payload;
            back.is_mid_drag = is_mid_drag;
            back.enqueued_at = now;
            self.shared.coalesced_touch.fetch_add(1, Ordering::Relaxed);
            self.shared.cv.notify_one();
            return true;
        }
        if st.hid_touch.len() >= 64 {
            st.hid_touch.pop_front();
        }
        st.hid_touch.push_back(OutboundCommand {
            payload,
            touch_tip_mask: tip_mask,
            is_mid_drag,
            enqueued_at: now,
            kind: EventCommandKind::Touch,
        });
        self.shared.cv.notify_one();
        true
    }

    /// Queues a generic `hidSendReport` onto the open reverse event channel. Returns `false` if closed.
    #[must_use]
    pub fn send_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::from_hid_report(Cow::Owned(uuid.to_string()), report),
            EventPriority::Hid,
            EventCommandKind::OtherHid,
        )
    }

    /// Zero-allocation variant of [`Self::send_hid_report`] for static HID device UUID constants.
    #[must_use]
    pub fn send_hid_report_static(&self, uuid: &'static str, report: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::from_hid_report(Cow::Borrowed(uuid), report),
            EventPriority::Hid,
            EventCommandKind::OtherHid,
        )
    }

    /// Queues a rotary Commander knob `hidSendReport` onto the open reverse event channel.
    #[must_use]
    pub fn send_knob_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::from_hid_report(Cow::Owned(uuid.to_string()), report),
            EventPriority::Hid,
            EventCommandKind::Knob,
        )
    }

    /// Zero-allocation variant of [`Self::send_knob_hid_report`] for static HID UUID constants.
    #[must_use]
    pub fn send_knob_hid_report_static(&self, uuid: &'static str, report: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::from_hid_report(Cow::Borrowed(uuid), report),
            EventPriority::Hid,
            EventCommandKind::Knob,
        )
    }

    /// Sends a touch HID report (5B single-touch or 24B 4-slot multi-touch), optionally coalescing
    /// back-to-back moves that preserve the exact same tip-switch contact bitmask.
    /// Returns `false` if the reverse event channel is closed.
    #[must_use]
    pub fn send_touch_hid_report(&self, uuid: &str, report: &[u8], coalesce: bool) -> bool {
        self.enqueue_touch(Cow::Owned(uuid.to_string()), report, coalesce, false)
    }

    /// Zero-allocation touch HID report enqueue with explicit edge override (e.g. `force_edge = true`
    /// for `Touch Down`, `Touch Up`, multi-finger count changes, and mandatory `pre_up_move` flushes).
    #[must_use]
    pub fn send_touch_hid_report_classified(
        &self,
        uuid: &'static str,
        report: &[u8],
        coalesce: bool,
        force_edge: bool,
    ) -> bool {
        self.enqueue_touch(Cow::Borrowed(uuid), report, coalesce, force_edge)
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
        self.shared
            .queue
            .lock()
            .map(|st| !st.closed && st.iap2.len() < 16)
            .unwrap_or(false)
    }

    #[must_use]
    pub fn send_iap2_message(&self, data: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::Command {
                cmd_type: Cow::Borrowed("iAPSendMessage"),
                params: Plist::dict(vec![("data", Plist::Data(data.to_vec()))]),
            },
            EventPriority::Iap2,
            EventCommandKind::ControlOrIap2,
        )
    }

    pub fn close(&self) {
        if let Ok(mut st) = self.shared.queue.lock() {
            st.closed = true;
            st.connected = false;
            self.shared.cv.notify_all();
        }
    }

    /// Blocks until the pipeline has an open slot (`inflight_total < EVENT_PIPELINE_MAX_INFLIGHT`)
    /// and an eligible command is ready, reserving its in-flight slot(s) atomically before return.
    ///
    /// Callers MUST pair every returned command with [`Self::on_inflight_acked`] once acknowledged
    /// (or immediately if encoding/registration fails before transmission).
    pub(super) fn pop_ready(&self, stop: &SessionStopSignal) -> Option<OutboundCommand> {
        let mut st = self.shared.queue.lock().ok()?;
        let mut hit_full_window = false;
        loop {
            if st.closed || stop.is_stopped() {
                return None;
            }
            if st.inflight_total < EVENT_PIPELINE_MAX_INFLIGHT {
                if let Some(cmd) = st.pop_next_eligible() {
                    if hit_full_window {
                        st.backpressure_waits = st.backpressure_waits.saturating_add(1);
                    }
                    st.inflight_total = st.inflight_total.saturating_add(1);
                    if cmd.is_mid_drag {
                        st.inflight_touch_drags = st.inflight_touch_drags.saturating_add(1);
                    }
                    return Some(cmd);
                }
            } else if st.total_queued() > 0 {
                hit_full_window = true;
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(st, Duration::from_millis(100))
                .ok()?;
            st = guard;
        }
    }

    #[cfg(test)]
    pub(super) fn pop_next(&self, stop: &SessionStopSignal) -> Option<OutboundCommand> {
        let mut st = self.shared.queue.lock().ok()?;
        loop {
            if st.closed || stop.is_stopped() {
                return None;
            }
            let popped = st
                .hid_other
                .pop_front()
                .or_else(|| st.hid_touch.pop_front())
                .or_else(|| st.control.pop_front())
                .or_else(|| st.iap2.pop_front());
            if let Some(cmd) = popped {
                return Some(cmd);
            }
            let (guard, _) = self
                .shared
                .cv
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
