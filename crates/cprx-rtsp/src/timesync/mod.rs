// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple RTCP TimeSync / NTP UDP client & responder (`docs/WIRE_SPEC.md` §12 & Vector 8).

mod cadence;
mod protocol;
#[cfg(test)]
mod tests;
mod worker;

pub use cadence::{
    TIMESYNC_DEFAULT_ACTIVE_SCREEN_MS, TIMESYNC_DEFAULT_BOOST_DURATION_MS,
    TIMESYNC_DEFAULT_BOOST_MS, TIMESYNC_DEFAULT_LOCK_BURST_MS, TIMESYNC_DEFAULT_LOCK_BURST_PROBES,
    TIMESYNC_DEFAULT_SPEECH_MS, TIMESYNC_DEFAULT_STALLED_MS, TIMESYNC_DEFAULT_STARTUP_MS,
    TIMESYNC_DEFAULT_STARTUP_WINDOW_MS, TIMESYNC_DEFAULT_STEADY_MS,
    TIMESYNC_OTHER_CHANNEL_FRESH_MS, TIMESYNC_STALL_WARN_MS, TIMESYNC_TIMEOUT_MS,
    TIMESYNC_UNACKED_BACKOFF_1_MS, TIMESYNC_UNACKED_BACKOFF_MAX_MS, TimeSyncAction,
    TimeSyncBoostHandle, TimeSyncCadence, TimeSyncConfig, TimeSyncKeepAwake, TimeSyncWatchdog,
};
pub use protocol::{
    PT_TIMESYNC_REQ, PT_TIMESYNC_RESP, TIMESYNC_PKT_LEN, TimeSyncSample, encode_timesync_request,
    encode_timesync_response, mono_ns_to_ntp, now_mono_ns, ntp_to_ns, parse_timesync_response,
};
pub use worker::{TimeSyncPeer, spawn_keepalive_sink, spawn_timesync, spawn_timesync_with_config};
