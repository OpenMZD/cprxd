// SPDX-License-Identifier: GPL-3.0-or-later
//! Pipelined rotary commander knob encoder preserving strict spin-before-select ordering
//! (`docs/IPC_V1.md` §6.1).

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KnobButtons {
    pub select: bool,
    pub home: bool,
    pub back: bool,
    pub dpad_x: i8,
    pub dpad_y: i8,
}

impl KnobButtons {
    pub const fn encode_with_wheel(self, wheel: i8) -> [u8; 4] {
        let b0 = (self.select as u8) | ((self.home as u8) << 1) | ((self.back as u8) << 2);
        [b0, self.dpad_x as u8, self.dpad_y as u8, wheel as u8]
    }
}

/// Maximum discrete `±1` wheel reports emitted from a single pipelined `K` datagram so a
/// malformed extreme delta (e.g. `±127`) cannot flood the Reverse Event HID queue.
pub const MAX_PIPELINED_WHEEL_STEPS: usize = 32;

/// Pipelined Commander Knob HID state tracker.
///
/// - Drops no-op `K` datagrams (`!buttons_changed && wheel == 0`) so neutral/duplicate reports
///   never waste a Reverse Event TCP RTT.
/// - Expands non-zero `wheel` into discrete `±1` detent ticks carrying the *previous* button state
///   strictly before any button/D-pad edge so fast spins stream at full hardware detent rate
///   without multi-click `+N` clamping or RTT stalls.
#[derive(Debug, Clone, Default)]
pub struct KnobCoalescer {
    active_buttons: KnobButtons,
}

impl KnobCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears tracked button state when an outbound knob report could not be queued (e.g. no
    /// active session or channel closed during teardown) so stale button edges never leak.
    pub fn on_send_failed(&mut self) {
        self.active_buttons = KnobButtons::default();
    }

    pub fn reset(&mut self) {
        self.active_buttons = KnobButtons::default();
    }

    /// Feeds one `K` report:
    /// - Drops neutral/duplicate no-op datagrams (`!buttons_changed && wheel == 0`).
    /// - Expands non-zero `wheel` into discrete `±1` detent reports (capped at
    ///   [`MAX_PIPELINED_WHEEL_STEPS`]) carrying the *previous* button state FIRST so rapid
    ///   rotary spins never suffer multi-click `+N` clamping, and "spin + Select" strictly
    ///   preserves wheel-before-button TCP byte order.
    /// - Emits any button/D-pad change strictly AFTER the wheel ticks.
    pub fn feed(&mut self, buttons: KnobButtons, wheel: i8) -> Vec<[u8; 4]> {
        let buttons_changed = buttons != self.active_buttons;
        if !buttons_changed && wheel == 0 {
            return Vec::new();
        }
        let steps = usize::from(wheel.unsigned_abs()).min(MAX_PIPELINED_WHEEL_STEPS);
        let mut out = Vec::with_capacity(steps + usize::from(buttons_changed));
        if steps > 0 {
            let step: i8 = if wheel > 0 { 1 } else { -1 };
            let rep = self.active_buttons.encode_with_wheel(step);
            for _ in 0..steps {
                out.push(rep);
            }
        }
        if buttons_changed {
            self.active_buttons = buttons;
            out.push(buttons.encode_with_wheel(0));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutral_noop_is_dropped_and_pipelined_emits_discrete_unit_detents_before_buttons() {
        let mut kc = KnobCoalescer::new();
        let neutral = KnobButtons::default();
        let select_down = KnobButtons {
            select: true,
            ..Default::default()
        };

        assert!(kc.feed(neutral, 0).is_empty());

        // Multi-click delta expands into discrete +1 ticks (zero multi-click +N clamping).
        assert_eq!(
            kc.feed(neutral, 4),
            vec![[0, 0, 0, 1], [0, 0, 0, 1], [0, 0, 0, 1], [0, 0, 0, 1]]
        );

        // Spin + Select edge preserves strict wheel-before-button order with previous buttons.
        assert_eq!(
            kc.feed(select_down, -3),
            vec![
                [0, 0, 0, 0xFF],
                [0, 0, 0, 0xFF],
                [0, 0, 0, 0xFF],
                [1, 0, 0, 0],
            ]
        );
        // Duplicate Select hold with wheel=0 is a no-op; releasing Select emits neutral once.
        assert!(kc.feed(select_down, 0).is_empty());
        assert_eq!(kc.feed(neutral, 0), vec![[0, 0, 0, 0]]);
        assert!(kc.feed(neutral, 0).is_empty());

        // Extreme deltas (including i8::MIN = -128) are cleanly capped at MAX_PIPELINED_WHEEL_STEPS.
        let max_cw = kc.feed(neutral, i8::MAX);
        assert_eq!(max_cw.len(), MAX_PIPELINED_WHEEL_STEPS);
        assert!(max_cw.iter().all(|&r| r == [0, 0, 0, 1]));

        let max_ccw = kc.feed(neutral, i8::MIN);
        assert_eq!(max_ccw.len(), MAX_PIPELINED_WHEEL_STEPS);
        assert!(max_ccw.iter().all(|&r| r == [0, 0, 0, 0xFF]));

        // Failed send resets tracked button state so subsequent press re-emits cleanly.
        assert_eq!(kc.feed(select_down, 0), vec![[1, 0, 0, 0]]);
        kc.on_send_failed();
        assert_eq!(kc.feed(select_down, 0), vec![[1, 0, 0, 0]]);
        kc.reset();
        assert_eq!(kc.feed(select_down, 0), vec![[1, 0, 0, 0]]);
    }
}
