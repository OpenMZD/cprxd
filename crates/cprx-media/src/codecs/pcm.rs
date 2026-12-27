// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 3551 L16 Big-Endian PCM conversion with ARMv7 NEON `vrev16.8` acceleration.

/// Converts raw RFC 3551 Big-Endian signed 16-bit PCM bytes into native little-endian `i16`
/// samples, using ARMv7 NEON `vrev16.8` (8 samples/cycle) when compiled with `arm-neon`.
pub fn decode_l16_be_to_i16(src: &[u8], out: &mut Vec<i16>) {
    let n_samples = src.len() / 2;
    out.clear();
    if n_samples == 0 {
        return;
    }
    out.resize(n_samples, 0);

    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    if cprx_hap::aead::neon_enabled() {
        let blocks8 = n_samples / 8;
        if blocks8 > 0 {
            // SAFETY: Runtime NEON support is checked via `neon_enabled()`. `src` has at least
            // `blocks8 * 16` readable bytes (`n_samples = src.len() / 2`, `blocks8 = n_samples / 8`),
            // `out` has `n_samples >= blocks8 * 8` writable `i16`s, pointers do not overlap
            // (distinct shared/exclusive slices), and `vld1.8`/`vst1.16` permit unaligned access.
            unsafe {
                core::arch::asm!(
                    ".fpu neon",
                    "2:",
                    "vld1.8 {{q0}}, [{src}]!",
                    "vrev16.8 q0, q0",
                    "vst1.16 {{q0}}, [{dst}]!",
                    "subs {cnt}, {cnt}, #1",
                    "bne 2b",
                    src = inout(reg) src.as_ptr() => _,
                    dst = inout(reg) out.as_mut_ptr() => _,
                    cnt = inout(reg) blocks8 => _,
                    out("q0") _,
                    options(nostack),
                );
            }
        }
        for i in (blocks8 * 8)..n_samples {
            out[i] = i16::from_be_bytes([src[i * 2], src[i * 2 + 1]]);
        }
        return;
    }

    for i in 0..n_samples {
        out[i] = i16::from_be_bytes([src[i * 2], src[i * 2 + 1]]);
    }
}

/// Encodes native `i16` PCM samples into RFC 3551 Big-Endian bytes (ARMv7 NEON `vrev16.8` fast path).
pub fn encode_i16_to_l16_be(src: &[i16], out: &mut Vec<u8>) {
    out.clear();
    if src.is_empty() {
        return;
    }
    out.resize(src.len() * 2, 0);

    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    if cprx_hap::aead::neon_enabled() {
        let blocks8 = src.len() / 8;
        if blocks8 > 0 {
            // SAFETY: Runtime NEON support is checked via `neon_enabled()`. `src` has at least
            // `blocks8 * 8` readable `i16`s, `out` was resized to `src.len() * 2 >= blocks8 * 16`
            // writable bytes, slices are disjoint, and `vld1.16`/`vst1.8` allow unaligned access.
            unsafe {
                core::arch::asm!(
                    ".fpu neon",
                    "2:",
                    "vld1.16 {{q0}}, [{src}]!",
                    "vrev16.8 q0, q0",
                    "vst1.8 {{q0}}, [{dst}]!",
                    "subs {cnt}, {cnt}, #1",
                    "bne 2b",
                    src = inout(reg) src.as_ptr() => _,
                    dst = inout(reg) out.as_mut_ptr() => _,
                    cnt = inout(reg) blocks8 => _,
                    out("q0") _,
                    options(nostack),
                );
            }
        }
        for i in (blocks8 * 8)..src.len() {
            let b = src[i].to_be_bytes();
            out[i * 2] = b[0];
            out[i * 2 + 1] = b[1];
        }
        return;
    }

    for (i, &s) in src.iter().enumerate() {
        let b = s.to_be_bytes();
        out[i * 2] = b[0];
        out[i * 2 + 1] = b[1];
    }
}
