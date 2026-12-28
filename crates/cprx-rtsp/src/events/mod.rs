// SPDX-License-Identifier: GPL-3.0-or-later
//! Pipelined `AC_VO` Reverse Event TCP Channel (`docs/WIRE_SPEC.md` §8.6).
//!
//! Dispatches `POST /command` requests on the encrypted Event TCP channel with 3-tier priority
//! ordering (`Hid > Control > Iap2`), `IP_TOS/IPV6_TCLASS=0xC0` (`AC_VO`), one-shot `TCP_QUICKACK`,
//! and Linux `nice -10` scheduling. Pipelines up to [`EVENT_PIPELINE_MAX_INFLIGHT`] requests in
//! strict FIFO TCP byte order so rapid rotary detents stream at hardware rate with zero RTT stall.

mod channel;
mod queue;
mod telemetry;
#[cfg(test)]
mod tests;

use crate::bplist::Plist;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use channel::spawn_reverse_event_channel;
pub use queue::ReverseEventSender;

pub const EVENT_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const EVENT_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
/// Bounded in-flight `POST /command` pipeline depth preserving strict FIFO wire order while
/// letting fast rotary spins stream at full hardware rate.
pub const EVENT_PIPELINE_MAX_INFLIGHT: usize = 6;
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
}

impl EventTelemetryKind {
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::HidEventCadence => "HID_EVENT_CADENCE",
            Self::HidSlowAck => "HID_SLOW_ACK",
            Self::TimeSyncCadence => "TIMESYNC_CADENCE",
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
pub struct OutboundCommand {
    pub cmd_type: String,
    pub params: Plist,
    pub priority: EventPriority,
    /// Optional touch tip-switch bitmask for in-place coalescing of identical-tip drag frames.
    pub touch_tip_mask: Option<u8>,
    pub(super) enqueued_at: Instant,
    pub(super) kind: EventCommandKind,
}
