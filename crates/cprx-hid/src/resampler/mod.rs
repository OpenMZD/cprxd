// SPDX-License-Identifier: GPL-3.0-or-later
//! Fixed-point 50 Hz -> 60 Hz PWL-EMA Multi-Touch Resampler (`docs/IPC_V1.md` §5).

mod engine;
mod slot;
#[cfg(test)]
mod tests;

pub use engine::TouchResampler;

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};

pub const MAX_SLOTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchResamplerConfig {
    pub enabled: bool,
    pub latency_us: u64,
    pub max_pred_us: u64,
    pub multitouch: bool,
    pub display_width: u16,
    pub display_height: u16,
}

impl Default for TouchResamplerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            latency_us: 10_000,
            max_pred_us: 8_000,
            multitouch: true,
            display_width: DISPLAY_WIDTH,
            display_height: DISPLAY_HEIGHT,
        }
    }
}

/// Immediate HID report(s) produced by [`TouchResampler::feed`].
///
/// When a finger lifts and its velocity-consistent release coordinate advances beyond the last
/// emitted `Move` coordinate, `pre_up_move` flushes a final `touch=1` report at the release
/// coordinate immediately before `report` carries `touch=0`. This ensures iOS gesture recognizers
/// (including third-party `CPMapTemplate` pan/fling handlers) observe real `touchesMoved`
/// displacement right before `touchesEnded`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TouchFeedReports {
    pub pre_up_move: Option<Vec<u8>>,
    pub report: Option<Vec<u8>>,
}

impl TouchFeedReports {
    pub fn is_empty(&self) -> bool {
        self.pre_up_move.is_none() && self.report.is_none()
    }
}

impl IntoIterator for TouchFeedReports {
    type Item = Vec<u8>;
    type IntoIter =
        std::iter::Chain<std::option::IntoIter<Vec<u8>>, std::option::IntoIter<Vec<u8>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.pre_up_move.into_iter().chain(self.report)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchContact {
    pub slot: u8,
    pub down: bool,
    pub x: u16,
    pub y: u16,
}
