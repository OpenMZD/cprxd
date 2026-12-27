// SPDX-License-Identifier: GPL-3.0-or-later
//! H.264 AVCC configuration parsing and zero-allocation Annex-B VPU framing.

use super::MAX_VPU_FRAME_BYTES;

pub(super) const ANNEX_B_SC: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Cached H.264 AVCC configuration parsed from `opcode == 1` (`AVCDecoderConfigurationRecord`).
#[derive(Debug, Clone)]
pub struct AvccConfig {
    pub nal_size_len: usize,
    pub annex_b_sps_pps: Vec<u8>,
}

/// Parses ISO/IEC 14496-15 `AVCDecoderConfigurationRecord` into Annex-B `SPS + PPS`.
pub fn parse_avcc_config(data: &[u8]) -> Option<AvccConfig> {
    if data.len() < 7 || data[0] != 1 {
        return None;
    }
    let nal_size_len = usize::from(data[4] & 0x03) + 1;
    let num_sps = usize::from(data[5] & 0x1F);
    let mut off = 6usize;
    let mut out = Vec::with_capacity(data.len() + 16);

    for _ in 0..num_sps {
        if data.len() - off < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
        off += 2;
        if len == 0 || len > data.len() - off {
            return None;
        }
        out.extend_from_slice(&ANNEX_B_SC);
        out.extend_from_slice(&data[off..off + len]);
        off += len;
    }

    if off >= data.len() {
        return None;
    }
    let num_pps = usize::from(data[off]);
    off += 1;
    for _ in 0..num_pps {
        if data.len() - off < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
        off += 2;
        if len == 0 || len > data.len() - off {
            return None;
        }
        out.extend_from_slice(&ANNEX_B_SC);
        out.extend_from_slice(&data[off..off + len]);
        off += len;
    }

    if out.is_empty() {
        return None;
    }
    Some(AvccConfig {
        nal_size_len,
        annex_b_sps_pps: out,
    })
}

/// Converts AVCC length-prefixed NAL units into a single `[u32_le len][Annex-B]` VPU frame
/// directly inside reusable `out_buf` (zero per-frame heap allocation after warmup).
///
/// Returns `Some(contains_idr)` or `None` if malformed/empty/oversized.
pub fn encode_avcc_to_vpu_frame(
    avcc: &[u8],
    cfg: Option<&AvccConfig>,
    force_prepend_sps_pps: bool,
    out_buf: &mut Vec<u8>,
) -> Option<bool> {
    let nal_size_len = cfg.map(|c| c.nal_size_len).unwrap_or(4);
    if !(1..=4).contains(&nal_size_len) || avcc.is_empty() {
        return None;
    }

    // First scan NAL units to detect whether an IDR (type 5) is present
    let mut contains_idr = false;
    let mut has_any_nal = false;
    let mut off = 0usize;
    while avcc.len() - off >= nal_size_len {
        let nal_len = read_be_nal_len(&avcc[off..off + nal_size_len]);
        off += nal_size_len;
        if nal_len == 0 || nal_len > avcc.len() - off {
            return None;
        }
        let nal_type = avcc[off] & 0x1F;
        if nal_type == 5 {
            contains_idr = true;
        }
        has_any_nal = true;
        off += nal_len;
    }
    if !has_any_nal {
        return None;
    }

    out_buf.clear();
    out_buf.extend_from_slice(&[0u8; 4]); // placeholder for u32 LE body_len

    if (contains_idr || force_prepend_sps_pps)
        && let Some(c) = cfg
    {
        out_buf.extend_from_slice(&c.annex_b_sps_pps);
    }

    off = 0;
    while avcc.len() - off >= nal_size_len {
        let nal_len = read_be_nal_len(&avcc[off..off + nal_size_len]);
        off += nal_size_len;
        if nal_len == 0 || nal_len > avcc.len() - off {
            return None;
        }
        out_buf.extend_from_slice(&ANNEX_B_SC);
        out_buf.extend_from_slice(&avcc[off..off + nal_len]);
        off += nal_len;
    }

    let body_len = out_buf.len() - 4;
    if body_len == 0 || body_len > MAX_VPU_FRAME_BYTES {
        return None;
    }
    out_buf[0..4].copy_from_slice(&(body_len as u32).to_le_bytes());
    Some(contains_idr)
}

#[inline]
fn read_be_nal_len(slice: &[u8]) -> usize {
    let mut v = 0usize;
    for &b in slice {
        v = (v << 8) | usize::from(b);
    }
    v
}
