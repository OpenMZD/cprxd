// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn decode_slot_xy(rep: &[u8], slot: usize) -> (bool, u16, u16) {
    let base = slot * 6;
    (
        rep[base + 1] != 0,
        u16::from_le_bytes([rep[base + 2], rep[base + 3]]),
        u16::from_le_bytes([rep[base + 4], rep[base + 5]]),
    )
}

fn decode_slot0_xy(rep: &[u8]) -> (bool, u16, u16) {
    decode_slot_xy(rep, 0)
}

fn slot0(down: bool, x: u16, y: u16) -> [TouchContact; 1] {
    [TouchContact {
        slot: 0,
        down,
        x,
        y,
    }]
}

#[test]
fn resamples_50hz_drag_monotonically_at_60hz_with_zero_backward_snap() {
    let mut rs = TouchResampler::new(TouchResamplerConfig::default());

    // Down at t=0 -> immediate 0 ms emit
    let r0 = rs
        .feed(&slot0(true, 100, 200), 0)
        .report
        .expect("immediate down report");
    assert_eq!(decode_slot0_xy(&r0), (true, 100, 200));

    // First move at t=20ms -> immediate 0 ms drag-start emit
    let r1 = rs
        .feed(&slot0(true, 140, 200), 20_000)
        .report
        .expect("immediate first-move report");
    assert_eq!(decode_slot0_xy(&r1), (true, 140, 200));

    // Feed 50 Hz samples (40ms, 60ms, 80ms, 100ms) while ticking at 60 Hz
    let mut prev_x = 140u16;
    for step in 2..=5u64 {
        let hw_t = step * 20_000;
        let hw_x = 100 + (step as u16) * 40;
        let _ = rs.feed(&slot0(true, hw_x, 200), hw_t);
        for sub in [hw_t + 6_000, hw_t + 16_667] {
            if let Some(rep) = rs.tick(sub) {
                let (down, x, y) = decode_slot0_xy(&rep);
                assert!(down);
                assert_eq!(y, 200);
                assert!(
                    x >= prev_x,
                    "Chromium monotonicity violated: {x} < {prev_x} at t={sub}"
                );
                prev_x = x;
            }
        }
    }

    // Lift at t=110ms -> immediate lift report (plus optional pre-Up Move)
    let lift = rs.feed(&slot0(false, 300, 200), 110_000);
    if let Some(pre) = lift.pre_up_move {
        let (down, x, y) = decode_slot0_xy(&pre);
        assert!(down);
        assert_eq!(y, 200);
        assert!(x >= prev_x);
        prev_x = x;
    }
    let up = lift.report.expect("immediate up report");
    let (down, x, _) = decode_slot0_xy(&up);
    assert!(!down);
    assert!(x >= prev_x);
}

#[test]
fn crisp_100hz_flick_flushes_final_move_before_up_with_exact_release_velocity() {
    let mut rs = TouchResampler::new(TouchResamplerConfig::default());

    // Constant 4.0 px/ms flick over 50 ms at 100 Hz, with zero-delta Up at t=50 ms.
    let _ = rs.feed(&slot0(true, 100, 240), 0);
    let first = rs.feed(&slot0(true, 140, 240), 10_000);
    assert!(first.pre_up_move.is_none());
    assert_eq!(decode_slot0_xy(&first.report.unwrap()), (true, 140, 240));

    let _ = rs.feed(&slot0(true, 180, 240), 20_000);
    let tick1 = rs.tick(26_667).expect("60 Hz tick emits at t=26.67ms");
    let (d1, x1, _) = decode_slot0_xy(&tick1);
    assert!(d1);
    assert_eq!(x1, 167); // eval_at(16.667ms) = 140 + 4 * 6.667 = 166.7 -> 167

    let _ = rs.feed(&slot0(true, 220, 240), 30_000);
    let _ = rs.feed(&slot0(true, 260, 240), 40_000);
    let tick2 = rs.tick(43_333).expect("60 Hz tick emits at t=43.33ms");
    let (d2, x2, _) = decode_slot0_xy(&tick2);
    assert!(d2);
    assert_eq!(x2, 233); // eval_at(33.333ms) = 220 + 4 * 3.333 = 233

    // Zero-delta Up at t=50ms -> must flush touch=1 at x=260 BEFORE touch=0 at x=260.
    // Displacement: 260 - 233 = +27 px over 6.667 ms = 4.05 px/ms (exact finger velocity!).
    let lift = rs.feed(&slot0(false, 260, 240), 50_000);
    let pre = lift
        .pre_up_move
        .expect("must flush final Move (touch=1) before Up on active flick");
    let up = lift
        .report
        .expect("must emit Up (touch=0) after pre_up_move");
    assert_eq!(decode_slot0_xy(&pre), (true, 260, 240));
    assert_eq!(decode_slot0_xy(&up), (false, 260, 240));
}

#[test]
fn single_10ms_stationary_repeat_preserves_fling_while_25ms_hold_zeros_velocity() {
    // Part A: Single 10 ms lift-debounce repeat right before Up preserves fling velocity.
    let mut rs = TouchResampler::new(TouchResamplerConfig::default());
    for (t, x) in [(0, 100), (10_000, 140), (20_000, 180)] {
        let _ = rs.feed(&slot0(true, x, 240), t);
    }
    let _ = rs.tick(26_667);
    for (t, x) in [(30_000, 220), (40_000, 260)] {
        let _ = rs.feed(&slot0(true, x, 240), t);
    }
    let tick = rs.tick(43_333).expect("tick emits x=233");
    let (_, emit_before_repeat, _) = decode_slot0_xy(&tick);
    assert_eq!(emit_before_repeat, 233);

    // Single 10 ms stationary repeat at t=50ms -> must NOT zero vx_q12!
    let _ = rs.feed(&slot0(true, 260, 240), 50_000);
    assert!(
        rs.slots[0].vx_q12 > 0,
        "single 10 ms stationary repeat must not zero velocity"
    );

    let lift = rs.feed(&slot0(false, 260, 240), 60_000);
    let pre = lift
        .pre_up_move
        .expect("preserved velocity must flush pre-Up Move");
    let (pre_down, pre_x, _) = decode_slot0_xy(&pre);
    assert!(pre_down);
    assert!(
        pre_x >= 260,
        "expected preserved velocity lift >= 260, got {pre_x}"
    );
    let (up_down, up_x, _) = decode_slot0_xy(&lift.report.unwrap());
    assert!(!up_down);
    assert_eq!(up_x, pre_x);

    // Part B: Genuine >= 25 ms stationary hold zeroes velocity and emits NO accidental fling.
    let mut rs_hold = TouchResampler::new(TouchResamplerConfig::default());
    for (t, x) in [(0, 100), (10_000, 140), (20_000, 180), (30_000, 220)] {
        let _ = rs_hold.feed(&slot0(true, x, 240), t);
    }
    let tick_hold = rs_hold.tick(36_667).expect("tick emits mid-drag");
    let (_, last_emit_x, _) = decode_slot0_xy(&tick_hold);
    // Hold still at x=220 for 30 ms (40ms, 50ms, 60ms -> 30 ms >= 25 ms threshold)
    for t in [40_000, 50_000, 60_000] {
        let _ = rs_hold.feed(&slot0(true, 220, 240), t);
    }
    assert_eq!(rs_hold.slots[0].vx_q12, 0);
    assert!(!rs_hold.any_streaming(60_000));
    let hold_lift = rs_hold.feed(&slot0(false, 220, 240), 70_000);
    assert!(
        hold_lift.pre_up_move.is_none(),
        "genuine hold-still lift must not inject a sudden pre-Up Move fling"
    );
    let (up_down, up_x, _) = decode_slot0_xy(&hold_lift.report.unwrap());
    assert!(!up_down);
    assert_eq!(up_x, last_emit_x);
}

#[test]
fn sub_2ms_vsync_burst_samples_preserve_full_velocity() {
    let mut rs = TouchResampler::new(TouchResamplerConfig::default());
    let _ = rs.feed(&slot0(true, 100, 200), 0);
    // Burst 1: two 100 Hz samples drained 30 us apart in one 60 Hz VSync tick (~3.6 px/ms)
    let _ = rs.feed(&slot0(true, 130, 200), 16_670);
    let _ = rs.feed(&slot0(true, 160, 200), 16_700);
    // Velocity should reflect full (160 - 100) / 16.70ms = ~3.59 px/ms (~14716 q12),
    // NOT the stale half-speed 1.80 px/ms (~7371 q12) from the first sample alone!
    let v1_px_per_ms = f64::from(rs.slots[0].vx_q12) / 4096.0;
    assert!(
        v1_px_per_ms > 3.4 && v1_px_per_ms < 3.8,
        "burst 1 velocity corrupted: {v1_px_per_ms:.2} px/ms"
    );

    // Burst 2: two more samples 30 us apart at t=33.34ms / 33.37ms (+60 px in 16.67ms)
    let _ = rs.feed(&slot0(true, 190, 200), 33_340);
    let _ = rs.feed(&slot0(true, 220, 200), 33_370);
    let v2_px_per_ms = f64::from(rs.slots[0].vx_q12) / 4096.0;
    assert!(
        v2_px_per_ms > 3.4 && v2_px_per_ms < 3.8,
        "burst 2 velocity corrupted: {v2_px_per_ms:.2} px/ms"
    );
}

#[test]
fn gap_over_24ms_before_zero_delta_up_preserves_lift_velocity_without_cliff() {
    let mut rs = TouchResampler::new(TouchResamplerConfig::default());
    let _ = rs.feed(&slot0(true, 100, 200), 0);
    let _ = rs.feed(&slot0(true, 140, 200), 10_000);
    let _ = rs.feed(&slot0(true, 180, 200), 20_000);
    let tick = rs.tick(26_667).expect("tick emits x=167");
    assert_eq!(decode_slot0_xy(&tick), (true, 167, 200));

    // 30 ms gap (> old 24 ms cliff, <= 50 ms window) before zero-delta Up at t=50ms
    let lift = rs.feed(&slot0(false, 180, 200), 50_000);
    let pre = lift
        .pre_up_move
        .expect("30 ms gap must not drop un-emitted last movement at Up");
    let (pre_down, pre_x, _) = decode_slot0_xy(&pre);
    assert!(pre_down);
    assert!(
        pre_x >= 180,
        "expected pre-Up Move to reach >= 180 across 30 ms gap, got {pre_x}"
    );
    let (up_down, up_x, _) = decode_slot0_xy(&lift.report.unwrap());
    assert!(!up_down);
    assert_eq!(up_x, pre_x);
}

#[test]
fn multitouch_two_finger_pinch_preserves_both_contacts_and_single_finger_lift() {
    let mut rs = TouchResampler::new(TouchResamplerConfig::default());

    // Two fingers touch down simultaneously at (300, 240) and (500, 240)
    let down = rs
        .feed(
            &[
                TouchContact {
                    slot: 0,
                    down: true,
                    x: 300,
                    y: 240,
                },
                TouchContact {
                    slot: 1,
                    down: true,
                    x: 500,
                    y: 240,
                },
            ],
            0,
        )
        .report
        .expect("immediate 2-finger down report");
    assert_eq!(decode_slot_xy(&down, 0), (true, 300, 240));
    assert_eq!(decode_slot_xy(&down, 1), (true, 500, 240));

    // Pinch outward at 100 Hz (slot 0 moves left, slot 1 moves right)
    for step in 1..=4u64 {
        let t = step * 10_000;
        let dx = (step as u16) * 20;
        let _ = rs.feed(
            &[
                TouchContact {
                    slot: 0,
                    down: true,
                    x: 300 - dx,
                    y: 240,
                },
                TouchContact {
                    slot: 1,
                    down: true,
                    x: 500 + dx,
                    y: 240,
                },
            ],
            t,
        );
        if step == 3 {
            let tick = rs.tick(t + 3_333).expect("tick updates both pinch slots");
            let (d0, x0, _) = decode_slot_xy(&tick, 0);
            let (d1, x1, _) = decode_slot_xy(&tick, 1);
            assert!(d0 && d1);
            assert!(x0 < 280 && x1 > 520);
        }
    }

    // Slot 0 lifts while Slot 1 remains active and moving
    let lift0 = rs.feed(
        &[
            TouchContact {
                slot: 0,
                down: false,
                x: 220,
                y: 240,
            },
            TouchContact {
                slot: 1,
                down: true,
                x: 600,
                y: 240,
            },
        ],
        50_000,
    );
    let pre = lift0
        .pre_up_move
        .expect("lifting slot 0 must flush pre-Up Move while keeping both slots down");
    assert_eq!(decode_slot_xy(&pre, 0), (true, 220, 240));
    assert!(
        decode_slot_xy(&pre, 1).0,
        "slot 1 must stay down in pre_up_move"
    );

    let up0 = lift0.report.expect("lift report for slot 0");
    assert_eq!(decode_slot_xy(&up0, 0), (false, 220, 240));
    assert!(
        decode_slot_xy(&up0, 1).0,
        "slot 1 must remain active after slot 0 lifts"
    );
    assert!(rs.any_streaming(50_000), "slot 1 must continue streaming");
}

#[test]
fn passthrough_mode_emits_zero_latency_moves_and_preserves_pre_up_move_fling() {
    let mut rs = TouchResampler::new(TouchResamplerConfig {
        enabled: false,
        ..TouchResamplerConfig::default()
    });

    // 1) Down -> immediate report, zero streaming timer wakeups
    let down = rs.feed(&slot0(true, 200, 240), 0);
    assert!(down.pre_up_move.is_none());
    assert_eq!(decode_slot_xy(&down.report.unwrap(), 0), (true, 200, 240));
    assert!(!rs.any_streaming(0));

    // 2) Mid-drag moves emit immediately (0 ms delay); identical stationary repeat deduplicates
    let m1 = rs.feed(&slot0(true, 230, 240), 10_000);
    assert_eq!(decode_slot_xy(&m1.report.unwrap(), 0), (true, 230, 240));
    assert!(!rs.any_streaming(10_000));

    let dup = rs.feed(&slot0(true, 230, 240), 15_000);
    assert!(dup.is_empty());

    // 3) Finger Up at an advanced release coordinate flushes pre_up_move before Up
    let up = rs.feed(&slot0(false, 265, 240), 20_000);
    assert_eq!(
        decode_slot_xy(&up.pre_up_move.expect("pre_up_move flush"), 0),
        (true, 265, 240)
    );
    assert_eq!(
        decode_slot_xy(&up.report.expect("up report"), 0),
        (false, 265, 240)
    );
    assert!(!rs.any_streaming(20_000));
}
