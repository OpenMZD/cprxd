// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw multi-touch / single-touch HID contact tracker and USB HID report encoder
//! (`docs/IPC_V1.md` §5).

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};

pub const MAX_SLOTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchConfig {
    pub multitouch: bool,
    pub display_width: u16,
    pub display_height: u16,
    /// When `true`, consecutive same-tip mid-drag moves are coalesced during HID datagram
    /// draining while preserving press/release, multi-finger, and pre-up edges in FIFO order.
    pub coalesce_drags: bool,
}

impl Default for TouchConfig {
    fn default() -> Self {
        Self {
            multitouch: true,
            display_width: DISPLAY_WIDTH,
            display_height: DISPLAY_HEIGHT,
            coalesce_drags: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TouchContact {
    pub slot: u8,
    pub down: bool,
    pub x: u16,
    pub y: u16,
}

/// Stack-allocated touch HID report (5-byte single-touch or 24-byte 4-slot multi-touch)
/// carrying its active tip-switch bitmask and mid-drag classification with zero heap allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchReport {
    bytes: [u8; 24],
    len: u8,
    tip_mask: u8,
    coalesceable_drag: bool,
}

impl TouchReport {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    pub const fn tip_mask(&self) -> u8 {
        self.tip_mask
    }

    /// Returns `true` iff this report is a pure same-tip mid-drag continuation (never `Down`,
    /// `Up`, multi-finger count change, or a mandatory `pre_up_move` flush before release).
    pub const fn is_coalesceable_drag(&self) -> bool {
        self.coalesceable_drag
    }
}

impl std::ops::Deref for TouchReport {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for TouchReport {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Immediate HID report(s) produced by [`TouchTracker::feed`].
///
/// When a finger lifts at a coordinate different from its last emitted `Move`, `pre_up_move`
/// flushes a final `touch=1` report at the release coordinate immediately before `report` carries
/// `touch=0` so gesture recognizers observe displacement right before `touchesEnded`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TouchFeedReports {
    pub pre_up_move: Option<TouchReport>,
    pub report: Option<TouchReport>,
}

impl TouchFeedReports {
    pub fn is_empty(&self) -> bool {
        self.pre_up_move.is_none() && self.report.is_none()
    }
}

impl IntoIterator for TouchFeedReports {
    type Item = TouchReport;
    type IntoIter =
        std::iter::Chain<std::option::IntoIter<TouchReport>, std::option::IntoIter<TouchReport>>;

    fn into_iter(self) -> Self::IntoIter {
        self.pre_up_move.into_iter().chain(self.report)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SlotState {
    active: bool,
    x: u16,
    y: u16,
}

/// Direct 4-slot touch passthrough tracker with duplicate suppression and pre-lift coordinate flush.
#[derive(Debug, Clone)]
pub struct TouchTracker {
    cfg: TouchConfig,
    slots: [SlotState; MAX_SLOTS],
    last_emitted_tip_mask: u8,
}

impl TouchTracker {
    pub fn new(cfg: TouchConfig) -> Self {
        Self {
            cfg,
            slots: [SlotState::default(); MAX_SLOTS],
            last_emitted_tip_mask: 0,
        }
    }

    pub fn reset(&mut self) {
        self.slots = [SlotState::default(); MAX_SLOTS];
        self.last_emitted_tip_mask = 0;
    }

    fn active_tip_mask(&self) -> u8 {
        if self.cfg.multitouch {
            let mut m = 0u8;
            for (i, s) in self.slots.iter().enumerate() {
                if s.active {
                    m |= 1 << i;
                }
            }
            m
        } else {
            u8::from(self.slots[0].active)
        }
    }

    /// Feeds one or more contacts from an incoming `T` or `MT` datagram and returns the immediate
    /// HID report(s) to dispatch in order.
    pub fn feed(&mut self, contacts: &[TouchContact]) -> TouchFeedReports {
        let mut emit_now = false;
        let mut pending_lifts: [Option<(u16, u16)>; MAX_SLOTS] = [None; MAX_SLOTS];
        let mut need_pre_up_move = false;

        for c in contacts {
            let idx = usize::from(c.slot);
            if idx >= MAX_SLOTS || (!self.cfg.multitouch && idx != 0) {
                continue;
            }
            let x = c.x.min(self.cfg.display_width);
            let y = c.y.min(self.cfg.display_height);
            let s = &mut self.slots[idx];

            if c.down {
                if !s.active || x != s.x || y != s.y {
                    s.active = true;
                    s.x = x;
                    s.y = y;
                    emit_now = true;
                }
            } else if s.active {
                if x != s.x || y != s.y {
                    need_pre_up_move = true;
                }
                pending_lifts[idx] = Some((x, y));
            }
        }

        let pre_up_move = if need_pre_up_move {
            for (idx, lift) in pending_lifts.iter().enumerate() {
                if let Some((lx, ly)) = *lift {
                    self.slots[idx].x = lx;
                    self.slots[idx].y = ly;
                }
            }
            let rep = self.encode_touch_report(false);
            self.last_emitted_tip_mask = rep.tip_mask;
            Some(rep)
        } else {
            None
        };

        for (idx, lift) in pending_lifts.iter().enumerate() {
            if let Some((lx, ly)) = *lift {
                self.slots[idx].active = false;
                self.slots[idx].x = lx;
                self.slots[idx].y = ly;
                emit_now = true;
            }
        }

        let report = if emit_now {
            let cur_mask = self.active_tip_mask();
            let coalesceable_drag =
                pre_up_move.is_none() && cur_mask != 0 && cur_mask == self.last_emitted_tip_mask;
            self.last_emitted_tip_mask = cur_mask;
            Some(self.encode_touch_report(coalesceable_drag))
        } else {
            None
        };

        TouchFeedReports {
            pre_up_move,
            report,
        }
    }

    fn encode_touch_report(&self, coalesceable_drag: bool) -> TouchReport {
        let mut bytes = [0u8; 24];
        let tip_mask = self.active_tip_mask();
        let len = if self.cfg.multitouch {
            for (i, s) in self.slots.iter().enumerate() {
                let base = i * 6;
                bytes[base] = i as u8;
                bytes[base + 1] = u8::from(s.active);
                bytes[base + 2..base + 4].copy_from_slice(&s.x.to_le_bytes());
                bytes[base + 4..base + 6].copy_from_slice(&s.y.to_le_bytes());
            }
            24
        } else {
            let s = &self.slots[0];
            bytes[0] = u8::from(s.active);
            bytes[1..3].copy_from_slice(&s.x.to_le_bytes());
            bytes[3..5].copy_from_slice(&s.y.to_le_bytes());
            5
        };
        TouchReport {
            bytes,
            len,
            tip_mask,
            coalesceable_drag,
        }
    }

    /// Encodes the current slot states into either the 24-byte 4-finger Multi-Touch HID report
    /// or the 5-byte single-touch fallback report.
    pub fn encode_report(&self) -> Vec<u8> {
        self.encode_touch_report(false).as_bytes().to_vec()
    }
}

/// Builds a synthetic slot-0 touch tap report (24-byte multitouch or 5-byte single-touch).
pub fn build_touch_tap_report(multitouch: bool, down: bool, x: u16, y: u16) -> Vec<u8> {
    if multitouch {
        let mut out = vec![0u8; 24];
        out[0] = 0;
        out[1] = u8::from(down);
        out[2..4].copy_from_slice(&x.to_le_bytes());
        out[4..6].copy_from_slice(&y.to_le_bytes());
        for i in 1..MAX_SLOTS {
            out[i * 6] = i as u8;
        }
        out
    } else {
        let mut out = vec![0u8; 5];
        out[0] = u8::from(down);
        out[1..3].copy_from_slice(&x.to_le_bytes());
        out[3..5].copy_from_slice(&y.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_mt_slot(report: &[u8], slot: usize) -> (u8, bool, u16, u16) {
        let b = slot * 6;
        (
            report[b],
            report[b + 1] != 0,
            u16::from_le_bytes([report[b + 2], report[b + 3]]),
            u16::from_le_bytes([report[b + 4], report[b + 5]]),
        )
    }

    #[test]
    fn passthrough_suppresses_duplicates_and_flushes_pre_up_move_when_lift_advances() {
        let mut tracker = TouchTracker::new(TouchConfig::default());

        // Down emits immediately.
        let r_down = tracker.feed(&[TouchContact {
            slot: 0,
            down: true,
            x: 100,
            y: 200,
        }]);
        assert!(r_down.pre_up_move.is_none());
        let rep = r_down.report.unwrap();
        assert!(!rep.is_coalesceable_drag());
        assert_eq!(rep.tip_mask(), 0x01);
        assert_eq!(rep.len(), 24);
        assert_eq!(decode_mt_slot(&rep, 0), (0, true, 100, 200));

        // Identical repeat is suppressed.
        assert!(
            tracker
                .feed(&[TouchContact {
                    slot: 0,
                    down: true,
                    x: 100,
                    y: 200,
                }])
                .is_empty()
        );

        // Same-tip move is classified as a coalesceable mid-drag.
        let r_move = tracker.feed(&[TouchContact {
            slot: 0,
            down: true,
            x: 130,
            y: 200,
        }]);
        assert!(r_move.pre_up_move.is_none());
        let mv = r_move.report.expect("Move report expected");
        assert!(mv.is_coalesceable_drag());
        assert_eq!(mv.tip_mask(), 0x01);
        assert_eq!(decode_mt_slot(&mv, 0), (0, true, 130, 200));

        // Adding a 2nd finger is a non-coalesceable edge; moving both is a coalesceable drag;
        // lifting the 2nd finger is a non-coalesceable edge.
        let r_down2 = tracker
            .feed(&[TouchContact {
                slot: 1,
                down: true,
                x: 220,
                y: 200,
            }])
            .report
            .unwrap();
        assert!(!r_down2.is_coalesceable_drag());
        assert_eq!(r_down2.tip_mask(), 0x03);
        let r_move2 = tracker
            .feed(&[TouchContact {
                slot: 1,
                down: true,
                x: 240,
                y: 200,
            }])
            .report
            .unwrap();
        assert!(r_move2.is_coalesceable_drag());
        assert_eq!(r_move2.tip_mask(), 0x03);
        let r_up2 = tracker
            .feed(&[TouchContact {
                slot: 1,
                down: false,
                x: 240,
                y: 200,
            }])
            .report
            .unwrap();
        assert!(!r_up2.is_coalesceable_drag());
        assert_eq!(r_up2.tip_mask(), 0x01);

        // Lifting slot 0 at a new coordinate flushes a non-coalesceable pre-Up Move at (160, 200)
        // before Up.
        let r_up = tracker.feed(&[TouchContact {
            slot: 0,
            down: false,
            x: 160,
            y: 200,
        }]);
        let pre = r_up.pre_up_move.expect("pre-Up move expected");
        let up = r_up.report.expect("Up report expected");
        assert!(!pre.is_coalesceable_drag());
        assert!(!up.is_coalesceable_drag());
        assert_eq!(pre.tip_mask(), 0x01);
        assert_eq!(up.tip_mask(), 0x00);
        assert_eq!(decode_mt_slot(&pre, 0), (0, true, 160, 200));
        assert_eq!(decode_mt_slot(&up, 0), (0, false, 160, 200));

        // Redundant Up on inactive slot emits nothing.
        assert!(
            tracker
                .feed(&[TouchContact {
                    slot: 0,
                    down: false,
                    x: 160,
                    y: 200,
                }])
                .is_empty()
        );
    }

    #[test]
    fn single_touch_clamps_bounds_and_tap_report_matches_layout() {
        let mut tracker = TouchTracker::new(TouchConfig {
            multitouch: false,
            display_width: 800,
            display_height: 480,
            coalesce_drags: true,
        });
        let r = tracker.feed(&[TouchContact {
            slot: 0,
            down: true,
            x: 999,
            y: 777,
        }]);
        assert_eq!(
            r.report.unwrap().as_bytes(),
            build_touch_tap_report(false, true, 800, 480).as_slice()
        );
        // Non-zero slots in single-touch mode are ignored without emitting redundant slot-0 reports.
        assert!(
            tracker
                .feed(&[TouchContact {
                    slot: 1,
                    down: true,
                    x: 120,
                    y: 200,
                }])
                .is_empty()
        );
        assert!(
            tracker
                .feed(&[TouchContact {
                    slot: 1,
                    down: false,
                    x: 120,
                    y: 200,
                }])
                .is_empty()
        );
        tracker.reset();
        let mt_tap = build_touch_tap_report(true, true, 42, 438);
        assert_eq!(mt_tap.len(), 24);
        assert_eq!(decode_mt_slot(&mt_tap, 0), (0, true, 42, 438));
        assert_eq!(decode_mt_slot(&mt_tap, 3), (3, false, 0, 0));
    }
}
