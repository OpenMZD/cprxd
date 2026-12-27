// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure deterministic RTP sequence tracking, bounded `MainHighAudio (102)` reorder buffer,
//! AirPlay RTCP `0xD5` Retransmit Request framing, and smooth `AacLc` fade-out concealment
//! (`docs/WIRE_SPEC.md` §11.1).

mod buffer;
mod gap;

#[cfg(test)]
mod tests;

pub use buffer::RtpReorderBuffer;

pub const RTCP_PT_AUDIO_SYNC: u8 = 0xD4;
pub const RTCP_PT_RETRANSMIT_REQ: u8 = 0xD5;
pub const RTCP_PT_RETRANSMIT_RESP: u8 = 0xD6;

/// Bounded sequence reorder window for `MainHighAudio (102)` (`16` packets ≈ `370 ms` @ 44.1 kHz).
pub const RTP_REORDER_WINDOW: usize = 16;
/// Holdback timeout before declaring a missing `MainHighAudio (102)` packet permanently lost (`100 ms`).
/// Sits strictly inside the `550 ms` prefill / `600 ms` Media ring with zero added end-to-end latency.
pub const RTP_REORDER_HOLDBACK_MS: u64 = 100;
/// Delay before sending the single bounded AirPlay RTCP `0xD5` Retransmit Request retry (`30 ms`).
pub const RTP_RTX_RETRY_MS: u64 = 30;
/// Maximum contiguous missing RTP gap eligible for an AirPlay RTCP `0xD5` Retransmit Request.
pub const RTP_RTX_MAX_GAP: u16 = 8;
/// Maximum consecutive unrecoverable `AacLc` packets concealed per gap (`1..=3`) so small RF drops
/// preserve exact sample-clock timing without synthesizing long silence on stream jumps.
pub const RTP_AAC_MAX_CONCEAL: u16 = 3;
/// Short linear fade-out ramp length (`64` samples ≈ `1.45 ms` @ 44.1 kHz) on unrecovered `AacLc`
/// concealment so missing packets never produce a hard step click.
pub const AAC_CONCEAL_FADE_FRAMES: usize = 64;

/// Returns `Some(missing_count)` for an in-order RTP sequence jump (`0` = normal next packet,
/// `1..=3` = small loss gap eligible for Opus PLC), or `None` for stale/duplicate/out-of-order
/// packets where `(seq - prev) as i16 <= 0`.
#[inline]
pub fn rtp_seq_advance(last_seq: Option<u16>, seq: u16) -> Option<u16> {
    let Some(prev) = last_seq else {
        return Some(0);
    };
    let delta = seq.wrapping_sub(prev) as i16;
    if delta <= 0 {
        return None;
    }
    Some((delta - 1) as u16)
}

/// Encodes an 8-byte AirPlay RTCP Retransmit Request (`PT = 0xD5`) requesting `count` contiguous
/// missing RTP packets starting at `first_seq` (`WIRE_SPEC.md` §11.1).
#[inline]
pub fn encode_rtcp_retransmit_request(first_seq: u16, count: u16) -> [u8; 8] {
    let seq_b = first_seq.to_be_bytes();
    let cnt_b = count.to_be_bytes();
    [
        0x80,
        RTCP_PT_RETRANSMIT_REQ,
        0x00,
        0x01,
        seq_b[0],
        seq_b[1],
        cnt_b[0],
        cnt_b[1],
    ]
}

/// Synthesizes one concealed `AacLc` PCM frame block (`frames * channels` samples) using a short
/// smooth linear fade-out from `(last_l, last_r)` to silence so an unrecovered RF packet loss
/// preserves exact sample-clock timing without a hard step click.
pub fn synthesize_aac_concealment_pcm(
    last_l: i16,
    last_r: i16,
    channels: u8,
    frames: usize,
    out: &mut Vec<i16>,
) {
    out.clear();
    let ch = usize::from(channels.clamp(1, 2));
    if frames == 0 {
        return;
    }
    out.resize(frames * ch, 0);
    let fade = frames.min(AAC_CONCEAL_FADE_FRAMES);
    if fade == 0 || (last_l == 0 && last_r == 0) {
        return;
    }
    let denom = (fade + 1) as f32;
    for i in 0..fade {
        let gain = ((fade - i) as f32) / denom;
        let l = (f32::from(last_l) * gain).round().clamp(-32768.0, 32767.0) as i16;
        if ch == 2 {
            let r = (f32::from(last_r) * gain).round().clamp(-32768.0, 32767.0) as i16;
            out[i * 2] = l;
            out[i * 2 + 1] = r;
        } else {
            out[i] = l;
        }
    }
}

/// Action emitted by [`RtpReorderBuffer`] for the `MainHighAudio (102)` RX pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReorderAction {
    /// Deliver decrypted payload in exact RTP sequence order (`from_rtx` indicates `0xD6` recovery).
    Deliver {
        seq: u16,
        payload: Vec<u8>,
        from_rtx: bool,
    },
    /// Transmit an AirPlay RTCP `0xD5` Retransmit Request for `count` packets starting at `first_seq`.
    SendRtx { first_seq: u16, count: u16 },
    /// Permanently lost contiguous gap of `count` packets starting at `first_seq` (after holdback
    /// timeout or reorder-window overflow).
    LostGap { first_seq: u16, count: u16 },
}

/// Named counter increments produced by a single [`RtpReorderBuffer`] operation.
///
/// Actual wire `0xD5` transmissions are counted at the UDP `send_to` site when executing
/// [`ReorderAction::SendRtx`] so telemetry reflects kernel-accepted socket writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReorderDeltas {
    pub ooo: u32,
    pub lost: u32,
    pub rtx_ok: u32,
}
