// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure unit tests for Reverse Event queue coalescing and telemetry formatting.

use super::super::telemetry::{EventTelemetry, InflightEntry};
use super::super::wire::{encode_hid_report_bplist_into, encode_outbound_command_into};
use super::super::{
    EVENT_TELEMETRY_MAX_SAMPLES, EventCommandKind, OutboundCommand, OutboundPayload,
    ReverseEventSender,
};
use crate::bplist::{self, Plist};
use crate::rtsp_wire::{EventTcpInfo, SessionStopSignal, encode_rtsp_request};
use std::borrow::Cow;
use std::time::{Duration, Instant};

#[test]
fn touch_coalesce_collapses_same_tip_drags_but_preserves_edges() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // Down (tip=1), drag1 (tip=1), drag2 (tip=1), lift (tip=0):
    // Down MUST be preserved (never overwritten by drag coords); drag2 coalesces onto drag1.
    assert!(tx.send_touch_hid_report("u", &[1, 10, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("u", &[1, 30, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("u", &[1, 50, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("u", &[0, 50, 0, 20, 0], true));

    let down = tx.pop_next(&stop).unwrap();
    let drag = tx.pop_next(&stop).unwrap();
    let up = tx.pop_next(&stop).unwrap();
    assert_eq!(
        down.payload.hid_report_bytes(),
        Some(&[1, 10, 0, 20, 0][..])
    );
    assert!(
        !down.is_mid_drag,
        "unsent Down edge must never be overwritten"
    );
    assert_eq!(
        drag.payload.hid_report_bytes(),
        Some(&[1, 50, 0, 20, 0][..])
    );
    assert!(drag.is_mid_drag);
    assert_eq!(up.payload.hid_report_bytes(), Some(&[0, 50, 0, 20, 0][..]));
    assert!(!up.is_mid_drag);
    assert_eq!(tx.take_coalesced_touch(), 1);
}

#[test]
fn unsent_down_preserved_across_pre_up_move_and_drags() {
    let tx = ReverseEventSender::with_touch_drag_max_inflight(1);
    let stop = SessionStopSignal::new();

    // 1) Quick swipe burst queued before writer pops Down: Down(100) -> pre_up_move(250) -> Up(250).
    //    Must NOT collapse Down(100) into pre_up_move(250) (would turn a 150 px swipe into a 0 px tap!).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 100, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 250, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 250, 0, 240, 0], true, true));
    let r1 = tx.pop_ready(&stop).unwrap();
    let r2 = tx.pop_ready(&stop).unwrap();
    let r3 = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        r1.payload.hid_report_bytes(),
        Some(&[1, 100, 0, 240, 0][..])
    );
    assert_eq!(
        r2.payload.hid_report_bytes(),
        Some(&[1, 250, 0, 240, 0][..])
    );
    assert_eq!(
        r3.payload.hid_report_bytes(),
        Some(&[0, 250, 0, 240, 0][..])
    );
    for c in [r1, r2, r3] {
        tx.on_inflight_acked(c.is_mid_drag);
    }

    // 2) Swipe with drags + pre_up_move queued while Down is still unsent:
    //    Down(100) stays intact, Move1(140) + Move2(180) + pre_up_move(250) coalesce into a
    //    non-drag edge at (250), followed by Up(250).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 100, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 140, 0, 240, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 180, 0, 240, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 250, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 250, 0, 240, 0], true, true));
    let d = tx.pop_ready(&stop).unwrap();
    let pre = tx.pop_ready(&stop).unwrap();
    let u = tx.pop_ready(&stop).unwrap();
    assert_eq!(d.payload.hid_report_bytes(), Some(&[1, 100, 0, 240, 0][..]));
    assert_eq!(
        pre.payload.hid_report_bytes(),
        Some(&[1, 250, 0, 240, 0][..])
    );
    assert!(
        !pre.is_mid_drag,
        "pre_up_move must promote coalesced drag to edge"
    );
    assert_eq!(u.payload.hid_report_bytes(), Some(&[0, 250, 0, 240, 0][..]));
    assert_eq!(tx.take_coalesced_touch(), 2);
    for c in [d, pre, u] {
        tx.on_inflight_acked(c.is_mid_drag);
    }
}

#[test]
fn synthetic_touch_pulse_stays_fifo_behind_gated_drag() {
    let tx = ReverseEventSender::with_touch_drag_max_inflight(1);
    let stop = SessionStopSignal::new();

    // Synthetic touch pulse (`AcHomePulse`, coalesce=false, force_edge=true) queued behind a
    // gated mid-drag Move2 MUST flush Move2 FIRST in strict FIFO order (never overtake via hid_other).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, true));
    let s_down = tx.pop_ready(&stop).unwrap();
    assert!(tx.send_touch_hid_report_classified("u", &[1, 20, 0, 20, 0], true, false));
    let s_mv1 = tx.pop_ready(&stop).unwrap();
    assert!(s_mv1.is_mid_drag);
    assert!(tx.send_touch_hid_report_classified("u", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 42, 0, 184, 1], false, true));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 42, 0, 184, 1], false, true));
    let s_mv2 = tx.pop_ready(&stop).unwrap();
    let s_home_down = tx.pop_ready(&stop).unwrap();
    let s_home_up = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        s_mv2.payload.hid_report_bytes(),
        Some(&[1, 30, 0, 20, 0][..])
    );
    assert_eq!(
        s_home_down.payload.hid_report_bytes(),
        Some(&[1, 42, 0, 184, 1][..])
    );
    assert_eq!(
        s_home_up.payload.hid_report_bytes(),
        Some(&[0, 42, 0, 184, 1][..])
    );
    for c in [s_down, s_mv1, s_mv2, s_home_down, s_home_up] {
        tx.on_inflight_acked(c.is_mid_drag);
    }
}

#[test]
fn hid_send_report_fast_encoder_matches_generic_bplist_byte_for_byte() {
    let long_uuid = "a".repeat(260);
    let cases: &[(&str, &[u8])] = &[
        ("u", &[0x04]),
        ("11111111-2222-3333-4444-555555555555", &[0x01, 0, 0, 1]),
        ("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", &[1, 10, 0, 20, 0]),
        ("touch-14b-uuid", &[0x5A; 14]),
        ("touch-15b-uuid", &[0xA5; 15]),
        ("4c9b2e10-8a74-4b2c-9d31-6e0f5a123456", &[0x11; 24]),
        (&long_uuid, &[0x33; 24]),
    ];
    let mut bplist_buf = Vec::with_capacity(256);
    let mut wire_buf = Vec::with_capacity(512);
    for (idx, (uuid, report)) in cases.iter().enumerate() {
        encode_hid_report_bplist_into(uuid, report, &mut bplist_buf);
        let generic_plist = Plist::dict(vec![
            ("type", Plist::String("hidSendReport".into())),
            ("uuid", Plist::String((*uuid).to_string())),
            ("hidReport", Plist::Data((*report).to_vec())),
        ]);
        let generic_bplist = bplist::encode(&generic_plist).unwrap();
        assert_eq!(
            bplist_buf,
            generic_bplist,
            "bplist mismatch for uuid len={} report len={}",
            uuid.len(),
            report.len()
        );

        let cseq = (idx as u32) + 1;
        let cmd = OutboundCommand {
            payload: OutboundPayload::from_hid_report(Cow::Owned((*uuid).to_string()), report),
            touch_tip_mask: None,
            is_mid_drag: false,
            enqueued_at: Instant::now(),
            kind: EventCommandKind::Touch,
        };
        assert!(encode_outbound_command_into(
            cmd,
            cseq,
            &mut bplist_buf,
            &mut wire_buf
        ));
        let generic_wire = encode_rtsp_request(
            "POST",
            "/command",
            cseq,
            Some("application/x-apple-binary-plist"),
            &generic_bplist,
        );
        assert_eq!(wire_buf, generic_wire, "RTSP wire mismatch for cseq={cseq}");
    }
}

#[test]
fn mid_drag_cap_gates_lone_drag_while_edges_and_knobs_bypass_without_reordering() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // Down (edge) + Move1 (mid-drag) both pop immediately.
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, true));
    let down = tx.pop_ready(&stop).unwrap();
    assert!(!down.is_mid_drag);
    assert!(tx.send_touch_hid_report_classified("u", &[1, 20, 0, 20, 0], true, false));
    let mv1 = tx.pop_ready(&stop).unwrap();
    assert!(mv1.is_mid_drag);

    // While Move1 is unacked, Move2..Move4 coalesce in-place and Knob bypasses immediately.
    assert!(tx.send_touch_hid_report_classified("u", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 40, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 50, 0, 20, 0], true, false));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let knob = tx.pop_ready(&stop).unwrap();
    assert_eq!(knob.kind, EventCommandKind::Knob);
    assert_eq!(tx.take_coalesced_touch(), 2);

    // Enqueuing Up behind Move4 immediately unlocks Move4 THEN Up in strict FIFO order!
    assert!(tx.send_touch_hid_report_classified("u", &[0, 50, 0, 20, 0], true, true));
    let mv4 = tx.pop_ready(&stop).unwrap();
    let up = tx.pop_ready(&stop).unwrap();
    assert_eq!(mv4.payload.hid_report_bytes(), Some(&[1, 50, 0, 20, 0][..]));
    assert_eq!(up.payload.hid_report_bytes(), Some(&[0, 50, 0, 20, 0][..]));
    assert!(!up.is_mid_drag);

    // ACK everything and verify clean slot accounting.
    tx.on_inflight_acked(down.is_mid_drag);
    tx.on_inflight_acked(mv1.is_mid_drag);
    tx.on_inflight_acked(knob.is_mid_drag);
    tx.on_inflight_acked(mv4.is_mid_drag);
    tx.on_inflight_acked(up.is_mid_drag);
}

#[test]
fn explicit_mid_drag_cap_three_sustains_three_inflight_then_coalesces_with_edge_bypass() {
    let tx = ReverseEventSender::with_touch_drag_max_inflight(3);
    let stop = SessionStopSignal::new();

    // Down (edge) + 3 concurrent unacked mid-drags all pop immediately under explicit cap (3).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, true));
    let down = tx.pop_ready(&stop).unwrap();
    assert!(!down.is_mid_drag);

    let mut drags = Vec::new();
    for x in [20u8, 30, 40] {
        assert!(tx.send_touch_hid_report_classified("u", &[1, x, 0, 20, 0], true, false));
        let mv = tx.pop_ready(&stop).unwrap();
        assert!(mv.is_mid_drag);
        assert_eq!(mv.payload.hid_report_bytes(), Some(&[1, x, 0, 20, 0][..]));
        drags.push(mv);
    }

    // With 3 mid-drags unacked, 4th..6th moves coalesce in-place while Knob bypasses immediately.
    for x in [50u8, 60, 70] {
        assert!(tx.send_touch_hid_report_classified("u", &[1, x, 0, 20, 0], true, false));
    }
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let knob = tx.pop_ready(&stop).unwrap();
    assert_eq!(knob.kind, EventCommandKind::Knob);
    assert_eq!(tx.take_coalesced_touch(), 2);

    // ACKing 1 mid-drag immediately unblocks coalesced Move6(70).
    tx.on_inflight_acked(drags[0].is_mid_drag);
    let mv6 = tx.pop_ready(&stop).unwrap();
    assert!(mv6.is_mid_drag);
    assert_eq!(mv6.payload.hid_report_bytes(), Some(&[1, 70, 0, 20, 0][..]));

    // With 3 drags still unacked (Move2, Move3, Move6), Move7 + Up bypass immediately in FIFO order.
    tx.on_inflight_acked(down.is_mid_drag);
    tx.on_inflight_acked(knob.is_mid_drag);
    assert!(tx.send_touch_hid_report_classified("u", &[1, 80, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 80, 0, 20, 0], true, true));
    let mv7 = tx.pop_ready(&stop).unwrap();
    let up = tx.pop_ready(&stop).unwrap();
    assert_eq!(mv7.payload.hid_report_bytes(), Some(&[1, 80, 0, 20, 0][..]));
    assert_eq!(up.payload.hid_report_bytes(), Some(&[0, 80, 0, 20, 0][..]));
    assert!(!up.is_mid_drag);

    for c in [drags.remove(2), drags.remove(1), mv6, mv7, up] {
        tx.on_inflight_acked(c.is_mid_drag);
    }
}

#[test]
fn event_telemetry_formats_cadence_percentiles_and_resets_window() {
    let t0 = Instant::now();
    let mut tel = EventTelemetry::new(t0);
    assert_eq!(tel.flush_cadence(t0, 0, 0, None), None);

    // 5 commands across all 4 EventCommandKind variants with deterministic queue & wire delays
    let samples = [
        (EventCommandKind::Touch, 1_000u64, 5_000u64, 1usize), // tot = 6 ms
        (EventCommandKind::Touch, 2_000, 10_000, 2),           // tot = 12 ms
        (EventCommandKind::Knob, 4_000, 52_000, 4),            // tot = 56 ms (>50)
        (EventCommandKind::OtherHid, 10_000, 110_000, 3),      // tot = 120 ms (>50, >100)
        (EventCommandKind::ControlOrIap2, 20_000, 260_000, 1), // tot = 280 ms (>50, >100, >250)
    ];
    for (idx, (kind, q_us, wire_us, depth)) in samples.into_iter().enumerate() {
        let enq = t0 + Duration::from_millis((idx as u64) * 10);
        let wr = enq + Duration::from_micros(q_us);
        let ack = wr + Duration::from_micros(wire_us);
        let slow = tel.record_ack(
            InflightEntry {
                kind,
                is_touch_drag: false,
                enqueued_at: enq,
                written_at: wr,
                inflight_depth: depth,
            },
            ack,
            || None,
        );
        // None of Touch/Knob exceeded 80 ms; OtherHid/ControlOrIap2 never emit HID_SLOW_ACK
        assert_eq!(slow, None);
    }

    assert!(!tel.should_flush(t0 + Duration::from_secs(29)));
    assert!(tel.should_flush(t0 + Duration::from_secs(30)));

    let tcp = EventTcpInfo {
        rtt_us: 3_400,
        rttvar_us: 1_200,
        retrans: 1,
        total_retrans: 7,
        unacked: 2,
        snd_cwnd: 10,
    };
    let line = tel
        .flush_cadence(t0 + Duration::from_secs(30), 11, 3, Some(tcp))
        .expect("cadence summary");
    assert_eq!(
        line,
        "touch=2 knob=1 other=1 ctrl=1 coalesced=11 max_inflight=4 backpressure=3 q_p50_ms=4.0 q_max_ms=20.0 rtt_p50_ms=52.0 rtt_p95_ms=110.0 rtt_max_ms=260.0 gt50=3 gt100=2 gt250=1 ev_rtt_ms=3.4 ev_rttvar_ms=1.2 ev_retrans=1 ev_total_retrans=7 ev_unacked=2 ev_cwnd=10"
    );
    // Window counters reset cleanly while retaining allocated sample capacity
    assert_eq!(tel.total_acked(), 0);
    assert!(tel.q_us.capacity() >= EVENT_TELEMETRY_MAX_SAMPLES);
    assert_eq!(
        tel.flush_cadence(t0 + Duration::from_secs(60), 0, 0, None),
        None
    );
}

#[test]
fn event_telemetry_slow_ack_threshold_and_500ms_rate_limit_suppression() {
    let t0 = Instant::now();
    let mut tel = EventTelemetry::new(t0);
    let tcp = EventTcpInfo {
        rtt_us: 45_600,
        rttvar_us: 12_300,
        retrans: 2,
        total_retrans: 9,
        unacked: 3,
        snd_cwnd: 4,
    };

    // 79.9 ms knob -> strictly below 80 ms threshold, no alert
    let below = tel.record_ack(
        InflightEntry {
            kind: EventCommandKind::Knob,
            is_touch_drag: false,
            enqueued_at: t0,
            written_at: t0 + Duration::from_millis(1),
            inflight_depth: 1,
        },
        t0 + Duration::from_micros(79_900),
        || panic!("TCP_INFO must not be sampled below 80 ms slow-ACK threshold"),
    );
    assert_eq!(below, None);

    // 80.0 ms touch -> emits first HID_SLOW_ACK with suppressed=0
    let t1 = t0 + Duration::from_millis(200);
    let first = tel
        .record_ack(
            InflightEntry {
                kind: EventCommandKind::Touch,
                is_touch_drag: false,
                enqueued_at: t1,
                written_at: t1 + Duration::from_millis(5),
                inflight_depth: 2,
            },
            t1 + Duration::from_millis(80),
            || Some(tcp),
        )
        .expect("expected HID_SLOW_ACK at 80 ms");
    assert_eq!(
        first,
        "kind=touch q_ms=5.0 wire_ms=75.0 tot_ms=80.0 inflight=2 ev_rtt_ms=45.6 ev_retrans=2 ev_total_retrans=9 ev_unacked=3 ev_cwnd=4 suppressed=0"
    );

    // Two more slow knob ACKs within 500 ms -> suppressed (counter increments to 2)
    for delta_ms in [100u64, 499] {
        let enq = t1 + Duration::from_millis(delta_ms);
        let wr = enq + Duration::from_millis(5);
        let ack_t = t1 + Duration::from_millis(80 + delta_ms);
        let sup = tel.record_ack(
            InflightEntry {
                kind: EventCommandKind::Knob,
                is_touch_drag: false,
                enqueued_at: enq,
                written_at: wr,
                inflight_depth: 5,
            },
            ack_t,
            || panic!("TCP_INFO must not be sampled while rate-limited"),
        );
        assert_eq!(sup, None);
    }

    // At +500 ms after previous slow alert -> emits with suppressed=2 and resets suppressed
    let enq_emit = t1 + Duration::from_millis(440);
    let wr_emit = enq_emit + Duration::from_millis(10);
    let ack_emit = t1 + Duration::from_millis(80 + 500);
    let second = tel
        .record_ack(
            InflightEntry {
                kind: EventCommandKind::Knob,
                is_touch_drag: false,
                enqueued_at: enq_emit,
                written_at: wr_emit,
                inflight_depth: 6,
            },
            ack_emit,
            || Some(tcp),
        )
        .expect("expected HID_SLOW_ACK after 500 ms cooldown");
    assert_eq!(
        second,
        "kind=knob q_ms=10.0 wire_ms=130.0 tot_ms=140.0 inflight=6 ev_rtt_ms=45.6 ev_retrans=2 ev_total_retrans=9 ev_unacked=3 ev_cwnd=4 suppressed=2"
    );
}
