// SPDX-License-Identifier: GPL-3.0-or-later
//! Screen H.264 inter-frame cadence, PTS NTP delta, and `SCREEN_CADENCE` / `SCREEN_ACCEPTED`
//! telemetry accumulation and formatting.

use super::socket::ScreenTcpMetrics;
use super::{
    SCREEN_ACTIVE_MAX_DT_US, SCREEN_CLUMP_US, SCREEN_EARLY_CADENCE_MIN_FRAMES,
    SCREEN_EARLY_CADENCE_WINDOW_US, SCREEN_HDR_LEN, SCREEN_STEADY_CADENCE_WINDOW_US,
};

/// Extracts the raw 32.32 fixed-point NTP presentation timestamp (`params[0]`, `u64 LE`) from a
/// 128-byte Screen `OPCODE_VIDEO_FRAME` header (`docs/WIRE_SPEC.md` §10.1).
#[inline]
pub fn screen_hdr_pts_ntp(hdr: &[u8; SCREEN_HDR_LEN]) -> u64 {
    u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ])
}

/// Computes the monotonic presentation-timestamp delta in microseconds between two consecutive
/// Screen `OPCODE_VIDEO_FRAME` 32.32 fixed-point NTP timestamps (`hdr[8..16]`).
///
/// Wrapping-safe across 32-bit NTP second rollovers, overflow-free in 64-bit arithmetic, and
/// returns `None` if either timestamp is `0`, non-monotonic/duplicate, or exceeds
/// `SCREEN_ACTIVE_MAX_DT_US` (`250 ms`) so idle pauses or zero-PTS peers never skew cadence stats.
#[inline]
pub fn ntp_pts_delta_us(prev_ntp: u64, cur_ntp: u64) -> Option<u32> {
    if prev_ntp == 0 || cur_ntp == 0 {
        return None;
    }
    let diff_ntp = cur_ntp.wrapping_sub(prev_ntp);
    if (diff_ntp as i64) <= 0 || (diff_ntp >> 32) > 0 {
        return None;
    }
    // `diff_ntp <= 0xFFFF_FFFF` -> `diff_ntp * 1_000_000 + 2^31 < 4.3e15 << u64::MAX`.
    let dt_us = ((diff_ntp * 1_000_000 + (1u64 << 31)) >> 32) as u32;
    (1..=(SCREEN_ACTIVE_MAX_DT_US as u32))
        .contains(&dt_us)
        .then_some(dt_us)
}

/// Compact in-place shellsort (~80 B codegen vs ~8 KiB driftsort; <0.1 ms once/30s).
fn shellsort_u32(vals: &mut [u32]) {
    let n = vals.len();
    let mut gap = n / 2;
    while gap > 0 {
        for i in gap..n {
            let v = vals[i];
            let mut j = i;
            while j >= gap && vals[j - gap] > v {
                vals[j] = vals[j - gap];
                j -= gap;
            }
            vals[j] = v;
        }
        gap /= 2;
    }
}

#[inline]
fn percentile_tenths_ms(sorted: &[u32], pct: usize) -> (u32, u32) {
    let n = sorted.len();
    let idx = ((n - 1) * pct / 100).min(n - 1);
    let tenths = sorted[idx] / 100;
    (tenths / 10, tenths % 10)
}

/// Aggregated per-window cadence, bitrate, VPU handoff, and Linux `TCP_INFO` metrics for
/// [`format_cadence_summary`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CadenceWindowMetrics {
    pub gt25: u32,
    pub gt35: u32,
    pub gt50: u32,
    pub clump_lt4: u32,
    pub active_us: u64,
    pub active_bytes: u64,
    pub max_bytes: u32,
    pub vpu_max_us: u32,
    pub tcp: Option<ScreenTcpMetrics>,
}

/// Formats one 30 s `SCREEN_CADENCE` summary line including inter-frame arrival percentiles,
/// stall & burst-clump counts (`gt25`, `gt35`, `gt50`, `clump4`), optional encoder presentation
/// timestamp cadence (`pts_p50_ms`, `pts_p95_ms` when peer sends valid NTP 32.32 PTS),
/// active-motion H.264 payload bitrate/size telemetry (`kbps`, `avg_bytes`, `max_bytes`), max VPU
/// Unix-socket handoff write time (`vpu_max_ms`), and optional Linux `TCP_INFO` socket health
/// (`rtt_ms`, `rttvar_ms`, `rcv_rtt_ms`, `rcv_space`, `retrans`, optional `ooo`).
pub fn format_cadence_summary(
    dts: &mut [u32],
    pts_dts: &mut [u32],
    metrics: &CadenceWindowMetrics,
) -> String {
    use std::fmt::Write as _;

    let n = dts.len();
    debug_assert!(n > 0);
    shellsort_u32(dts);
    let (p50_i, p50_f) = percentile_tenths_ms(dts, 50);
    let (p95_i, p95_f) = percentile_tenths_ms(dts, 95);
    let (p99_i, p99_f) = percentile_tenths_ms(dts, 99);
    let max_t = dts[n - 1] / 100;
    let avg_bytes = metrics.active_bytes / (n as u64);
    // Clamp sub-frame burst durations (>= 1 frame @ 60 fps = 16,667 us) so tiny 2-frame TCP clumps
    // never report artificially inflated burst drain rates or effective FPS.
    let denom_us = metrics.active_us.max(16_667);
    let eff_fps_t = (n as u64).saturating_mul(10_000_000) / denom_us;
    let st25_t = u64::from(metrics.gt25).min(n as u64).saturating_mul(1_000) / (n as u64);
    let st50_t = u64::from(metrics.gt50).min(n as u64).saturating_mul(1_000) / (n as u64);
    let kbps = metrics.active_bytes.saturating_mul(8_000) / denom_us;
    let vpu_t = metrics.vpu_max_us / 100;
    let mut line = format!(
        "frames={n} effective_fps={}.{} stutter25_pct={}.{} stutter50_pct={}.{} dt_p50_ms={p50_i}.{p50_f} dt_p95_ms={p95_i}.{p95_f} dt_p99_ms={p99_i}.{p99_f} dt_max_ms={}.{} gt25={} gt35={} gt50={} clump4={}",
        eff_fps_t / 10,
        eff_fps_t % 10,
        st25_t / 10,
        st25_t % 10,
        st50_t / 10,
        st50_t % 10,
        max_t / 10,
        max_t % 10,
        metrics.gt25,
        metrics.gt35,
        metrics.gt50,
        metrics.clump_lt4,
    );
    if !pts_dts.is_empty() {
        shellsort_u32(pts_dts);
        let (pp50_i, pp50_f) = percentile_tenths_ms(pts_dts, 50);
        let (pp95_i, pp95_f) = percentile_tenths_ms(pts_dts, 95);
        let _ = write!(
            line,
            " pts_p50_ms={pp50_i}.{pp50_f} pts_p95_ms={pp95_i}.{pp95_f}"
        );
    }
    let _ = write!(
        line,
        " kbps={kbps} avg_bytes={avg_bytes} max_bytes={} vpu_max_ms={}.{}",
        metrics.max_bytes,
        vpu_t / 10,
        vpu_t % 10
    );
    if let Some(m) = metrics.tcp {
        let rtt_t = m.rtt_us / 100;
        let var_t = m.rttvar_us / 100;
        let rcv_rtt_t = m.rcv_rtt_us / 100;
        let _ = write!(
            line,
            " rtt_ms={}.{} rttvar_ms={}.{} rcv_rtt_ms={}.{} rcv_space={} retrans={}",
            rtt_t / 10,
            rtt_t % 10,
            var_t / 10,
            var_t % 10,
            rcv_rtt_t / 10,
            rcv_rtt_t % 10,
            m.rcv_space,
            m.retrans
        );
        if let Some(ooo) = m.rcv_ooopack {
            let _ = write!(line, " ooo={ooo}");
        }
    }
    line
}

/// Formats one `SCREEN_ACCEPTED` Frame-1 TCP handshake diagnostic line (`accept_ms` + initial
/// Linux `TCP_INFO` `rtt_ms`/`rttvar_ms`/`rcv_space`).
pub fn format_screen_accepted(accept_ms: u32, tcp: Option<ScreenTcpMetrics>) -> String {
    if let Some(m) = tcp {
        let rtt_t = m.rtt_us / 100;
        let var_t = m.rttvar_us / 100;
        format!(
            "accept_ms={accept_ms} rtt_ms={}.{} rttvar_ms={}.{} rcv_space={}",
            rtt_t / 10,
            rtt_t % 10,
            var_t / 10,
            var_t % 10,
            m.rcv_space
        )
    } else {
        format!("accept_ms={accept_ms}")
    }
}

/// Decides whether the active cadence window should flush now:
/// - `Some(true)` -> 1-shot `SCREEN_CADENCE_EARLY` (`>= 5 s` after `SCREEN_FIRST_IDR` with `>= 10` frames)
/// - `Some(false)` -> steady `30 s` `SCREEN_CADENCE` window
/// - `None` -> keep accumulating
pub fn should_flush_cadence_window(
    now_us: u64,
    win_start_us: u64,
    first_idr_us: Option<u64>,
    early_emitted: bool,
    sample_count: usize,
) -> Option<bool> {
    if !early_emitted
        && let Some(idr_us) = first_idr_us
        && now_us.saturating_sub(idr_us) >= SCREEN_EARLY_CADENCE_WINDOW_US
        && sample_count >= SCREEN_EARLY_CADENCE_MIN_FRAMES
    {
        return Some(true);
    }
    if now_us.saturating_sub(win_start_us) >= SCREEN_STEADY_CADENCE_WINDOW_US {
        return Some(false);
    }
    None
}

/// Reusable zero-alloc accumulator for per-window Screen cadence and bitrate telemetry.
pub(super) struct ScreenCadenceTracker {
    dts: Vec<u32>,
    pts_dts: Vec<u32>,
    win_start_us: u64,
    prev_frame_us: u64,
    prev_pts_ntp: u64,
    first_idr_us: Option<u64>,
    early_emitted: bool,
    metrics: CadenceWindowMetrics,
}

impl ScreenCadenceTracker {
    pub(super) fn new(start_us: u64) -> Self {
        Self {
            dts: Vec::with_capacity(2048),
            pts_dts: Vec::with_capacity(2048),
            win_start_us: start_us,
            prev_frame_us: 0,
            prev_pts_ntp: 0,
            first_idr_us: None,
            early_emitted: false,
            metrics: CadenceWindowMetrics::default(),
        }
    }

    pub(super) fn note_first_idr(&mut self, now_us: u64) {
        self.first_idr_us = Some(now_us);
    }

    pub(super) fn record_vpu_write_us(&mut self, vpu_us: u64) {
        self.metrics.vpu_max_us = self
            .metrics
            .vpu_max_us
            .max(vpu_us.min(u32::MAX as u64) as u32);
    }

    pub(super) fn observe_frame(&mut self, now_us: u64, cur_pts_ntp: u64, ct_len: usize) {
        if self.prev_frame_us > 0 {
            let dt_us = now_us.saturating_sub(self.prev_frame_us);
            // Track active-motion inter-frame cadence & bitrate (ignore idle gaps > 250 ms)
            if dt_us <= SCREEN_ACTIVE_MAX_DT_US && self.dts.len() < 2048 {
                self.dts.push(dt_us as u32);
                self.metrics.active_us = self.metrics.active_us.saturating_add(dt_us);
                self.metrics.active_bytes = self.metrics.active_bytes.saturating_add(ct_len as u64);
                self.metrics.max_bytes = self
                    .metrics
                    .max_bytes
                    .max(ct_len.min(u32::MAX as usize) as u32);
                if dt_us < SCREEN_CLUMP_US {
                    self.metrics.clump_lt4 += 1;
                }
                if dt_us > 25_000 {
                    self.metrics.gt25 += 1;
                }
                if dt_us > 35_000 {
                    self.metrics.gt35 += 1;
                }
                if dt_us > 50_000 {
                    self.metrics.gt50 += 1;
                }
                if self.pts_dts.len() < 2048
                    && let Some(pts_dt) = ntp_pts_delta_us(self.prev_pts_ntp, cur_pts_ntp)
                {
                    self.pts_dts.push(pts_dt);
                }
            }
        }
        self.prev_frame_us = now_us;
        self.prev_pts_ntp = cur_pts_ntp;
    }

    pub(super) fn maybe_flush<F>(&mut self, now_us: u64, query_tcp: F) -> Option<(bool, String)>
    where
        F: FnOnce() -> Option<ScreenTcpMetrics>,
    {
        let is_early = should_flush_cadence_window(
            now_us,
            self.win_start_us,
            self.first_idr_us,
            self.early_emitted,
            self.dts.len(),
        )?;
        self.early_emitted = true;
        let out = if !self.dts.is_empty() {
            let mut m = self.metrics;
            m.tcp = query_tcp();
            let summary = format_cadence_summary(&mut self.dts, &mut self.pts_dts, &m);
            self.dts.clear();
            self.pts_dts.clear();
            self.metrics = CadenceWindowMetrics::default();
            Some((is_early, summary))
        } else {
            None
        };
        self.win_start_us = now_us;
        out
    }
}
