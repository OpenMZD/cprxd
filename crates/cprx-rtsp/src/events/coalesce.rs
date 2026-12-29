// SPDX-License-Identifier: GPL-3.0-or-later
//! Touch tip-mask classification and signed relative rotary knob delta coalescing helpers.

use super::{OutboundCommand, OutboundPayload, PacingClass};
use std::time::Instant;

/// USB HID 1.11 rotary `Wheel` (`0x38`) Logical Minimum (`0x81 = -127`).
pub(super) const HID_WHEEL_MIN: i16 = -127;
/// USB HID 1.11 rotary `Wheel` (`0x38`) Logical Maximum (`0x7F = +127`).
pub(super) const HID_WHEEL_MAX: i16 = 127;

/// Outcome of attempting to coalesce an incoming pure rotary turn into the back of `hid_knob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KnobCoalesceAction {
    /// Absorbed in-place into the queued rotary command (net wheel remains non-zero in `[-127, 127]`).
    Merged,
    /// Opposite-direction turn cancelled the queued rotary command to net `0`; pop the back entry.
    Cancelled,
    /// Sum exceeded `[-127, 127]`; back entry was saturated to `±127` and caller must push remainder.
    OverflowSplit(i8),
    /// Back entry is not a matching coalesceable rotary command; push incoming command normally.
    NotCoalesced,
}

/// Normalizes a 4-byte rotary report's relative wheel axis into the USB HID descriptor's valid
/// `[-127, +127]` signed range (`i8::MIN = -128` clamps to `-127`) and returns `(report, delta)`.
pub(super) fn clamp_wheel_report(report: &[u8; 4]) -> ([u8; 4], i16) {
    let delta = i16::from(report[3] as i8).clamp(HID_WHEEL_MIN, HID_WHEEL_MAX);
    let mut normalized = *report;
    normalized[3] = (delta as i8) as u8;
    (normalized, delta)
}

/// Attempts to coalesce a pure rotary turn (`buttons == back_buttons`, `wheel_delta != 0`) into
/// the tail entry of `hid_knob` without ever touching a button/D-pad edge or mismatched UUID.
pub(super) fn try_coalesce_rotary_back(
    back: &mut OutboundCommand,
    uuid: &str,
    buttons: [u8; 3],
    wheel_delta: i16,
    now: Instant,
) -> KnobCoalesceAction {
    if back.pacing != PacingClass::KnobRotary {
        return KnobCoalesceAction::NotCoalesced;
    }
    let OutboundPayload::HidReport {
        uuid: ref b_uuid,
        ref mut report,
        len: 4,
    } = back.payload
    else {
        return KnobCoalesceAction::NotCoalesced;
    };
    if b_uuid.as_ref() != uuid || report[..3] != buttons {
        return KnobCoalesceAction::NotCoalesced;
    }

    let back_w = i16::from(report[3] as i8).clamp(HID_WHEEL_MIN, HID_WHEEL_MAX);
    let sum = back_w + wheel_delta;
    if sum == 0 {
        return KnobCoalesceAction::Cancelled;
    }
    if (HID_WHEEL_MIN..=HID_WHEEL_MAX).contains(&sum) {
        report[3] = (sum as i8) as u8;
        back.enqueued_at = now;
        return KnobCoalesceAction::Merged;
    }
    let clamped = sum.clamp(HID_WHEEL_MIN, HID_WHEEL_MAX);
    report[3] = (clamped as i8) as u8;
    let rem = (sum - clamped) as i8;
    KnobCoalesceAction::OverflowSplit(rem)
}

/// Extracts the active touch tip-switch contact bitmask from a 5-byte single-touch or 24-byte
/// 4-slot multi-touch HID report.
pub(super) fn touch_tip_bitmask(report: &[u8]) -> Option<u8> {
    match report.len() {
        5 => Some(report[0] & 0x01),
        24 => {
            // 4-slot Multi-Touch layout: [slot_id, tip_switch, x_lo, x_hi, y_lo, y_hi] * 4
            let mut m = 0u8;
            for i in 0..4 {
                if (report[i * 6 + 1] & 0x01) != 0 {
                    m |= 1 << i;
                }
            }
            Some(m)
        }
        _ => None,
    }
}
