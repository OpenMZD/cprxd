// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux kernel `<sound/asound.h>` direct ALSA PCM ioctl implementation.

mod abi;
mod pcm;

#[cfg(test)]
mod tests;

pub use abi::{SndInterval, SndMask, SndPcmHwParams, SndPcmSwParams, SndXferi};
pub use pcm::{KernelAlsaPcm, LazyAlsaPlayback};
