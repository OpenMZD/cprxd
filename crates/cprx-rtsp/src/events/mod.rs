// SPDX-License-Identifier: GPL-3.0-or-later
//! Pipelined Reverse Event TCP Channel (`docs/WIRE_SPEC.md` §8.6).
//!
//! Dispatches `POST /command` requests on the encrypted Event TCP channel with priority ordering
//! (`HidOther > Knob > Touch > Control > Iap2`), `AC_BE` (`0x00`) by default (opt-in `AC_VO`
//! `0xC0` via `CPRX_EV_AC_VO=1`), one-shot `TCP_QUICKACK`, and Linux `nice -10` scheduling.
//! Pipelines up to [`EVENT_PIPELINE_MAX_INFLIGHT`] non-coalesceable requests in strict FIFO TCP
//! byte order while pacing coalesceable touch drags and pure rotary knob turns to prevent serial
//! peer-handler queue buildup.

mod channel;
mod coalesce;
mod commands;
mod queue;
mod reply;
mod telemetry;
#[cfg(test)]
mod tests;
mod wire;

use crate::bplist::Plist;
use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use channel::{spawn_reverse_event_channel, spawn_reverse_event_channel_with_drag_cap};
pub use queue::ReverseEventSender;

pub const EVENT_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const EVENT_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
/// Bounded in-flight `POST /command` pipeline depth preserving strict FIFO wire order while
/// letting fast rotary spins and touch edges stream at full hardware rate.
pub const EVENT_PIPELINE_MAX_INFLIGHT: usize = 6;
/// Default cap on simultaneously unacknowledged coalesceable mid-drag touch reports (`1` uses
/// stop-and-wait with in-place coalescing so each 200 OK immediately dispatches the freshest
/// coordinate instead of queuing multiple stale drag moves behind a serial peer handler).
pub const EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT: usize = 1;
/// Maximum simultaneously unacknowledged pure rotary knob turn reports (`1` paces rotary spins
/// stop-and-wait with signed in-place delta coalescing while button/D-pad edges bypass in FIFO).
pub const EVENT_KNOB_ROTARY_MAX_INFLIGHT: usize = 1;
/// Maximum HID report payload stored inline on the stack (`24` bytes covers 4-slot multi-touch).
pub(super) const MAX_INLINE_HID_REPORT: usize = 24;
/// Periodic `HID_EVENT_CADENCE` summary interval (emitted only when `>= 1` command ACKed).
pub const EVENT_CADENCE_WINDOW: Duration = Duration::from_secs(30);
/// Per-window cap on stored queue/wire RTT latency samples (reused without hot-path realloc churn).
pub const EVENT_TELEMETRY_MAX_SAMPLES: usize = 2048;
/// Total latency (`acked_at - enqueued_at`) threshold for rate-limited `HID_SLOW_ACK` alerts (`80 ms`).
pub const EVENT_SLOW_ACK_THRESHOLD_US: u32 = 80_000;
/// Minimum interval between `HID_SLOW_ACK` alerts (`500 ms`).
pub const EVENT_SLOW_ACK_MIN_INTERVAL: Duration = Duration::from_millis(500);

/// Structured telemetry category emitted by the Reverse Event TCP and TimeSync subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventTelemetryKind {
    HidEventCadence,
    HidSlowAck,
    TimeSyncCadence,
    ReverseCmdReply,
    ReverseCmdError,
}

impl EventTelemetryKind {
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::HidEventCadence => "HID_EVENT_CADENCE",
            Self::HidSlowAck => "HID_SLOW_ACK",
            Self::TimeSyncCadence => "TIMESYNC_CADENCE",
            Self::ReverseCmdReply => "REVERSE_CMD_REPLY",
            Self::ReverseCmdError => "REVERSE_CMD_ERR",
        }
    }
}

/// Optional structured telemetry sink for Reverse Event cadence/slow-ACK and TimeSync summaries.
pub type EventTelemetryCallback = Arc<dyn Fn(EventTelemetryKind, &str) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EventCommandKind {
    Knob,
    Touch,
    OtherHid,
    ControlOrIap2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventPriority {
    Hid,
    Control,
    Iap2,
}

#[derive(Debug, Clone)]
pub(super) enum OutboundPayload {
    HidReport {
        uuid: Cow<'static, str>,
        report: [u8; MAX_INLINE_HID_REPORT],
        len: u8,
    },
    Command {
        cmd_type: Cow<'static, str>,
        params: Plist,
    },
}

impl OutboundPayload {
    pub(super) fn from_hid_report(uuid: Cow<'static, str>, report: &[u8]) -> Self {
        if report.len() <= MAX_INLINE_HID_REPORT && uuid.is_ascii() {
            let mut buf = [0u8; MAX_INLINE_HID_REPORT];
            buf[..report.len()].copy_from_slice(report);
            Self::HidReport {
                uuid,
                report: buf,
                len: report.len() as u8,
            }
        } else {
            Self::Command {
                cmd_type: Cow::Borrowed("hidSendReport"),
                params: Plist::dict(vec![
                    ("uuid", Plist::String(uuid.into_owned())),
                    ("hidReport", Plist::Data(report.to_vec())),
                ]),
            }
        }
    }

    #[cfg(test)]
    pub(super) fn hid_report_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::HidReport { report, len, .. } => Some(&report[..usize::from(*len)]),
            Self::Command { params, .. } => params.get("hidReport").and_then(Plist::as_data),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PacingClass {
    Immediate,
    TouchDrag,
    KnobRotary,
}

#[derive(Debug, Clone)]
pub(super) struct OutboundCommand {
    pub(super) payload: OutboundPayload,
    /// Optional touch tip-switch bitmask for in-place coalescing of identical-tip drag frames.
    pub(super) touch_tip_mask: Option<u8>,
    /// Pacing lane governing in-flight gating and in-place coalescing.
    pub(super) pacing: PacingClass,
    pub(super) enqueued_at: Instant,
    pub(super) kind: EventCommandKind,
}
