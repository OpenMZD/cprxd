// SPDX-License-Identifier: GPL-3.0-or-later
//! ARMv7 NEON ChaCha20 single-block and 2-block-interleaved XOR assembly kernels.

use super::{KEY_LEN, NONCE_LEN, load_state};
use core::arch::asm;
use std::sync::atomic::{AtomicU8, Ordering};
use zeroize::Zeroize;

const HWCAP_NEON: libc::c_ulong = 1 << 12;
static NEON_HWCAP_CACHE: AtomicU8 = AtomicU8::new(0);

#[inline]
pub(super) fn runtime_neon_available() -> bool {
    match NEON_HWCAP_CACHE.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            // SAFETY: `libc::getauxval(AT_HWCAP)` reads the process ELF auxiliary vector without side effects.
            let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
            let ok = (hwcap & HWCAP_NEON) != 0;
            NEON_HWCAP_CACHE.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
            ok
        }
    }
}

pub(super) fn chacha20_block_neon(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
    out: &mut [u8; 64],
) {
    let init = load_state(key, counter, nonce);
    // SAFETY: Caller only invokes this after `runtime_neon_available()` confirmed `HWCAP_NEON`;
    // `init` holds 16 `u32` words (64 bytes) and `out` is a writable 64-byte array; all clobbered
    // registers are declared accurately.
    unsafe {
        asm!(
            ".fpu neon",
            "vld1.32 {{q4, q5}}, [{init}]!",
            "vld1.32 {{q6, q7}}, [{init}]",
            "vmov q0, q4",
            "vmov q1, q5",
            "vmov q2, q6",
            "vmov q3, q7",
            "2:",
            // Column round
            "vadd.i32 q0, q0, q1",
            "veor q3, q3, q0",
            "vrev32.16 q3, q3",
            "vadd.i32 q2, q2, q3",
            "veor q1, q1, q2",
            "vshl.u32 q12, q1, #12",
            "vshr.u32 q1, q1, #20",
            "vorr q1, q1, q12",
            "vadd.i32 q0, q0, q1",
            "veor q3, q3, q0",
            "vshl.u32 q12, q3, #8",
            "vshr.u32 q3, q3, #24",
            "vorr q3, q3, q12",
            "vadd.i32 q2, q2, q3",
            "veor q1, q1, q2",
            "vshl.u32 q12, q1, #7",
            "vshr.u32 q1, q1, #25",
            "vorr q1, q1, q12",
            // Diagonal shift
            "vext.8 q1, q1, q1, #4",
            "vext.8 q2, q2, q2, #8",
            "vext.8 q3, q3, q3, #12",
            // Diagonal round
            "vadd.i32 q0, q0, q1",
            "veor q3, q3, q0",
            "vrev32.16 q3, q3",
            "vadd.i32 q2, q2, q3",
            "veor q1, q1, q2",
            "vshl.u32 q12, q1, #12",
            "vshr.u32 q1, q1, #20",
            "vorr q1, q1, q12",
            "vadd.i32 q0, q0, q1",
            "veor q3, q3, q0",
            "vshl.u32 q12, q3, #8",
            "vshr.u32 q3, q3, #24",
            "vorr q3, q3, q12",
            "vadd.i32 q2, q2, q3",
            "veor q1, q1, q2",
            "vshl.u32 q12, q1, #7",
            "vshr.u32 q1, q1, #25",
            "vorr q1, q1, q12",
            // Undiagonal shift
            "vext.8 q1, q1, q1, #12",
            "vext.8 q2, q2, q2, #8",
            "vext.8 q3, q3, q3, #4",
            "subs {cnt}, {cnt}, #1",
            "bne 2b",
            // Feed-forward add & store
            "vadd.i32 q0, q0, q4",
            "vadd.i32 q1, q1, q5",
            "vadd.i32 q2, q2, q6",
            "vadd.i32 q3, q3, q7",
            "vst1.8 {{q0, q1}}, [{out}]!",
            "vst1.8 {{q2, q3}}, [{out}]",
            init = inout(reg) init.as_ptr() => _,
            out = inout(reg) out.as_mut_ptr() => _,
            cnt = inout(reg) 10u32 => _,
            out("q0") _, out("q1") _, out("q2") _, out("q3") _,
            out("q4") _, out("q5") _, out("q6") _, out("q7") _,
            out("q12") _,
            options(nostack),
        );
    }
}

macro_rules! emit_chacha20_xor_128_asm {
    ($init:expr, $one:expr, $data_ptr:expr, $n128:expr; $($qround:literal,)+) => {
        asm!(
            ".fpu neon",
            "vld1.32 {{q4, q5}}, [{init}]!",
            "vld1.32 {{q6, q7}}, [{init}]",
            "vld1.32 {{q14}}, [{one}]",
            "3:",
            "vadd.i32 q15, q7, q14",
            "vmov q0, q4",
            "vmov q8, q4",
            "vmov q1, q5",
            "vmov q9, q5",
            "vmov q2, q6",
            "vmov q10, q6",
            "vmov q3, q7",
            "vmov q11, q15",
            "mov {rcnt}, #10",
            "4:",
            // Interleaved column round (Block A: q0..q3, Block B: q8..q11)
            $($qround,)+
            // Diagonal shift
            "vext.8 q1, q1, q1, #4",
            "vext.8 q9, q9, q9, #4",
            "vext.8 q2, q2, q2, #8",
            "vext.8 q10, q10, q10, #8",
            "vext.8 q3, q3, q3, #12",
            "vext.8 q11, q11, q11, #12",
            // Interleaved diagonal round (Block A: q0..q3, Block B: q8..q11)
            $($qround,)+
            // Undiagonal shift
            "vext.8 q1, q1, q1, #12",
            "vext.8 q9, q9, q9, #12",
            "vext.8 q2, q2, q2, #8",
            "vext.8 q10, q10, q10, #8",
            "vext.8 q3, q3, q3, #4",
            "vext.8 q11, q11, q11, #4",
            "subs {rcnt}, {rcnt}, #1",
            "bne 4b",
            // Feed-forward add
            "vadd.i32 q0, q0, q4",
            "vadd.i32 q8, q8, q4",
            "vadd.i32 q1, q1, q5",
            "vadd.i32 q9, q9, q5",
            "vadd.i32 q2, q2, q6",
            "vadd.i32 q10, q10, q6",
            "vadd.i32 q3, q3, q7",
            "vadd.i32 q11, q11, q15",
            // XOR and store 128 bytes
            "vld1.8 {{q12, q13}}, [{ptr}]",
            "veor q0, q0, q12",
            "veor q1, q1, q13",
            "vst1.8 {{q0, q1}}, [{ptr}]!",
            "vld1.8 {{q12, q13}}, [{ptr}]",
            "veor q2, q2, q12",
            "veor q3, q3, q13",
            "vst1.8 {{q2, q3}}, [{ptr}]!",
            "vld1.8 {{q12, q13}}, [{ptr}]",
            "veor q8, q8, q12",
            "veor q9, q9, q13",
            "vst1.8 {{q8, q9}}, [{ptr}]!",
            "vld1.8 {{q12, q13}}, [{ptr}]",
            "veor q10, q10, q12",
            "veor q11, q11, q13",
            "vst1.8 {{q10, q11}}, [{ptr}]!",
            // Advance block counter by 2 (s3_a = s3_b + 1)
            "vadd.i32 q7, q15, q14",
            "subs {n128}, {n128}, #1",
            "bne 3b",
            init = inout(reg) $init.as_ptr() => _,
            one = in(reg) $one.as_ptr(),
            ptr = inout(reg) $data_ptr => _,
            n128 = inout(reg) $n128 => _,
            rcnt = out(reg) _,
            out("q0") _, out("q1") _, out("q2") _, out("q3") _,
            out("q4") _, out("q5") _, out("q6") _, out("q7") _,
            out("q8") _, out("q9") _, out("q10") _, out("q11") _,
            out("q12") _, out("q13") _, out("q14") _, out("q15") _,
            options(nostack),
        )
    };
}

macro_rules! with_x2_quarter_round {
    ($cb:ident!($($args:tt)*)) => {
        $cb!(
            $($args)*
            "vadd.i32 q0, q0, q1",
            "vadd.i32 q8, q8, q9",
            "veor q3, q3, q0",
            "veor q11, q11, q8",
            "vrev32.16 q3, q3",
            "vrev32.16 q11, q11",
            "vadd.i32 q2, q2, q3",
            "vadd.i32 q10, q10, q11",
            "veor q1, q1, q2",
            "veor q9, q9, q10",
            "vshl.u32 q12, q1, #12",
            "vshl.u32 q13, q9, #12",
            "vshr.u32 q1, q1, #20",
            "vshr.u32 q9, q9, #20",
            "vorr q1, q1, q12",
            "vorr q9, q9, q13",
            "vadd.i32 q0, q0, q1",
            "vadd.i32 q8, q8, q9",
            "veor q3, q3, q0",
            "veor q11, q11, q8",
            "vshl.u32 q12, q3, #8",
            "vshl.u32 q13, q11, #8",
            "vshr.u32 q3, q3, #24",
            "vshr.u32 q11, q11, #24",
            "vorr q3, q3, q12",
            "vorr q11, q11, q13",
            "vadd.i32 q2, q2, q3",
            "vadd.i32 q10, q10, q11",
            "veor q1, q1, q2",
            "veor q9, q9, q10",
            "vshl.u32 q12, q1, #7",
            "vshl.u32 q13, q9, #7",
            "vshr.u32 q1, q1, #25",
            "vshr.u32 q9, q9, #25",
            "vorr q1, q1, q12",
            "vorr q9, q9, q13",
        )
    };
}

/// 2-block-interleaved ARMv7 NEON ChaCha20 XOR (all 16 Q-registers, 0 stack spills).
///
/// # Safety
/// Caller must have verified `runtime_neon_available()`, `n128 > 0`, and `data_ptr` must be
/// valid for reads and writes of `n128 * 128` contiguous bytes.
#[inline(never)]
unsafe fn chacha20_xor_128_loop(init: &[u32; 16], data_ptr: *mut u8, n128: usize) {
    let one: [u32; 4] = [1, 0, 0, 0];
    // SAFETY: Guaranteed by caller preconditions (`HWCAP_NEON`, `n128 > 0`, valid `n128 * 128`
    // byte buffer at `data_ptr`); `init` and `one` are valid stack arrays and all registers
    // clobbered by the assembly kernel are explicitly listed.
    unsafe {
        with_x2_quarter_round!(emit_chacha20_xor_128_asm!(init, one, data_ptr, n128;));
    }
}

pub(super) fn chacha20_xor_neon(
    key: &[u8; KEY_LEN],
    mut counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) {
    let mut off = 0usize;
    let n128 = data.len() / 128;
    if n128 > 0 {
        let init = load_state(key, counter, nonce);
        // SAFETY: `runtime_neon_available()` was verified by the caller, `n128 > 0`, and
        // `data` has length `>= n128 * 128`, so `data.as_mut_ptr()` is valid for `n128 * 128` bytes.
        unsafe {
            chacha20_xor_128_loop(&init, data.as_mut_ptr(), n128);
        }
        off = n128 * 128;
        counter = counter.wrapping_add((n128 * 2) as u32);
    }
    while off < data.len() {
        let mut tail_block = [0u8; 64];
        chacha20_block_neon(key, counter, nonce, &mut tail_block);
        counter = counter.wrapping_add(1);
        let take = (data.len() - off).min(64);
        for (b, &k) in data[off..off + take].iter_mut().zip(tail_block.iter()) {
            *b ^= k;
        }
        tail_block.zeroize();
        off += take;
    }
}
