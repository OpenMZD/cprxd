// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure unit tests for Reverse Event queue coalescing and telemetry formatting.

use super::super::telemetry::{EventTelemetry, InflightEntry};
use super::super::{EVENT_TELEMETRY_MAX_SAMPLES, EventCommandKind, ReverseEventSender};
use crate::bplist::Plist;
use crate::rtsp_wire::{EventTcpInfo, SessionStopSignal};
use std::time::{Duration, Instant};

#[test]
fn touch_coalesce_collapses_same_tip_drags_but_preserves_edges() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // Down (tip=1), drag1 (tip=1), drag2 (tip=1), lift (tip=0)
    assert!(tx.send_touch_hid_report("u", &[1, 10, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("u", &[1, 30, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("u", &[1, 50, 0, 20, 0], true));
    assert!(tx.send_touch_hid_report("u", &[0, 50, 0, 20, 0], true));

    let first = tx.pop_next(&stop).unwrap();
    let second = tx.pop_next(&stop).unwrap();
    assert_eq!(
        first.params.get("hidReport").and_then(Plist::as_data),
        Some(&[1, 50, 0, 20, 0][..])
    );
    assert_eq!(
        second.params.get("hidReport").and_then(Plist::as_data),
        Some(&[0, 50, 0, 20, 0][..])
    );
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
