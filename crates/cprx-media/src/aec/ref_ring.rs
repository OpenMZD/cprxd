// SPDX-License-Identifier: GPL-3.0-or-later
//! Lock-free 32-bit SPSC far-end playback reference ring for telephony AEC.

use super::{AEC_REF_MAX_BACKLOG, AEC_REF_RING_CAP, AEC_REF_RING_MASK};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Lock-free single-producer / single-consumer 48 kHz mono far-end reference ring buffer.
///
/// Uses strictly 32-bit atomics (`AtomicU32` + `AtomicBool`) with zero `unsafe` and zero 64-bit
/// atomics so ARMv7 builds require zero `libatomic` imports.
pub struct AecRefRing {
    buf: Box<[AtomicU32]>,
    write_idx: AtomicU32,
    read_idx: AtomicU32,
    active: AtomicBool,
}

impl Default for AecRefRing {
    fn default() -> Self {
        Self::new()
    }
}

impl AecRefRing {
    pub fn new() -> Self {
        let mut v = Vec::with_capacity(AEC_REF_RING_CAP);
        for _ in 0..AEC_REF_RING_CAP {
            v.push(AtomicU32::new(0));
        }
        Self {
            buf: v.into_boxed_slice(),
            write_idx: AtomicU32::new(0),
            read_idx: AtomicU32::new(0),
            active: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Claims exclusive consumer ownership for a telephony AEC stream, discarding any stale
    /// pre-call samples. Returns `None` if another telephony consumer is already active.
    pub fn try_activate(self: &Arc<Self>) -> Option<AecRefConsumerGuard> {
        if self
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // Consumer owns `read_idx`: align to current `write_idx` so no stale audio is replayed.
        let w = self.write_idx.load(Ordering::Acquire);
        self.read_idx.store(w, Ordering::Release);
        Some(AecRefConsumerGuard {
            ring: Arc::clone(self),
        })
    }

    /// Producer fast path called by `cprx-alsa-mix` after writing a 48 kHz stereo period.
    /// Does a single `AtomicBool` load and returns immediately when no telephony call is active.
    #[inline]
    pub fn push_stereo_48k_if_active(&self, stereo_48k: &[i16]) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let frames = stereo_48k.len() / 2;
        if frames == 0 {
            return;
        }
        let w = self.write_idx.load(Ordering::Relaxed);
        let r = self.read_idx.load(Ordering::Acquire);
        let used = w.wrapping_sub(r) as usize;
        let free = AEC_REF_RING_CAP.saturating_sub(used);
        let n = frames.min(free);
        for i in 0..n {
            let l = i32::from(stereo_48k[i * 2]);
            let r_s = i32::from(stereo_48k[i * 2 + 1]);
            let mono = ((l + r_s) >> 1) as i16;
            let slot = (w.wrapping_add(i as u32) as usize) & AEC_REF_RING_MASK;
            self.buf[slot].store(u32::from(mono as u16), Ordering::Relaxed);
        }
        self.write_idx
            .store(w.wrapping_add(n as u32), Ordering::Release);
    }

    /// Producer path for 48 kHz mono samples (no-op unless a telephony consumer is active).
    pub fn push_mono_48k_if_active(&self, mono_48k: &[i16]) {
        if !self.active.load(Ordering::Acquire) || mono_48k.is_empty() {
            return;
        }
        let w = self.write_idx.load(Ordering::Relaxed);
        let r = self.read_idx.load(Ordering::Acquire);
        let used = w.wrapping_sub(r) as usize;
        let free = AEC_REF_RING_CAP.saturating_sub(used);
        let n = mono_48k.len().min(free);
        for (i, &s) in mono_48k[..n].iter().enumerate() {
            let slot = (w.wrapping_add(i as u32) as usize) & AEC_REF_RING_MASK;
            self.buf[slot].store(u32::from(s as u16), Ordering::Relaxed);
        }
        self.write_idx
            .store(w.wrapping_add(n as u32), Ordering::Release);
    }

    /// Consumer pop: fills `dst` with 48 kHz mono reference samples (zero-filling any shortfall
    /// when far-end playback is silent/idle, and trimming excessive backlog > 40 ms). Returns the
    /// number of live samples read from the ring.
    pub fn pop_48k_frame(&self, dst: &mut [i16]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let w = self.write_idx.load(Ordering::Acquire);
        let mut r = self.read_idx.load(Ordering::Relaxed);
        let mut avail = w.wrapping_sub(r) as usize;
        if avail > AEC_REF_MAX_BACKLOG && avail > dst.len() {
            let drop_n = avail - dst.len();
            r = r.wrapping_add(drop_n as u32);
            avail = dst.len();
        }
        let take = avail.min(dst.len());
        for (i, slot_out) in dst[..take].iter_mut().enumerate() {
            let slot = (r.wrapping_add(i as u32) as usize) & AEC_REF_RING_MASK;
            *slot_out = (self.buf[slot].load(Ordering::Relaxed) as u16) as i16;
        }
        dst[take..].fill(0);
        self.read_idx
            .store(r.wrapping_add(take as u32), Ordering::Release);
        take
    }
}

/// RAII consumer guard releasing `AecRefRing` automatically when the telephony uplink thread exits.
pub struct AecRefConsumerGuard {
    ring: Arc<AecRefRing>,
}

impl Drop for AecRefConsumerGuard {
    fn drop(&mut self) {
        self.ring.active.store(false, Ordering::Release);
    }
}
