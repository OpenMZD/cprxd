// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-alloc ARMv7 NEON Screen H.264 TCP receiver (`docs/WIRE_SPEC.md` §10)
//! streaming `[u32_le len][Annex-B]` straight to `--vpu-sock` (`docs/IPC_V1.md` §2).

mod avcc;
mod cadence;
mod receiver;
mod socket;

#[cfg(test)]
mod tests;

pub use avcc::{AvccConfig, encode_avcc_to_vpu_frame, parse_avcc_config};
pub use cadence::{
    CadenceWindowMetrics, format_cadence_summary, format_screen_accepted, ntp_pts_delta_us,
    screen_hdr_pts_ntp, should_flush_cadence_window,
};
pub use receiver::{
    ScreenCallbacks, ScreenStreamConfig, ScreenStreamHandle, spawn_screen_receiver,
};
pub use socket::ScreenTcpMetrics;

pub const SCREEN_HDR_LEN: usize = 128;
pub const MAX_VPU_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const VPU_SOCK_SNDBUF: libc::c_int = 1_048_576;
/// Active-motion inter-frame interval ceiling (`250 ms`); longer gaps are idle screen pauses.
pub const SCREEN_ACTIVE_MAX_DT_US: u64 = 250_000;
/// Multi-frame TCP burst clump threshold (`4 ms`): consecutive frames arriving `< 4 ms` apart
/// indicate transport/radio batching rather than smooth 60 fps pacing.
pub const SCREEN_CLUMP_US: u64 = 4_000;
/// Early 1-shot `SCREEN_CADENCE_EARLY` measurement window after `SCREEN_FIRST_IDR` (`5 s`).
pub const SCREEN_EARLY_CADENCE_WINDOW_US: u64 = 5_000_000;
/// Minimum active frames before emitting `SCREEN_CADENCE_EARLY`.
pub const SCREEN_EARLY_CADENCE_MIN_FRAMES: usize = 10;
/// Steady periodic `SCREEN_CADENCE` window (`30 s`).
pub const SCREEN_STEADY_CADENCE_WINDOW_US: u64 = 30_000_000;

pub const OPCODE_VIDEO_FRAME: u8 = 0;
pub const OPCODE_VIDEO_CONFIG: u8 = 1;
pub const OPCODE_KEEPALIVE: u8 = 2;
pub const OPCODE_FORCE_KEYFRAME: u8 = 3;
pub const OPCODE_IGNORE: u8 = 4;
pub const OPCODE_KEEPALIVE_BODY: u8 = 5;
