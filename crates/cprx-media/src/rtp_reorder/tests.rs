// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::codecs::Stereo48kResampler;
use crate::mixer::{MediaLaneProfile, MixerCore, MixerLane};
use std::collections::VecDeque;

#[test]
fn rtp_seq_advance_drops_out_of_order_and_handles_wraparound() {
    assert_eq!(rtp_seq_advance(None, 100), Some(0));
    assert_eq!(rtp_seq_advance(Some(100), 101), Some(0));
    assert_eq!(rtp_seq_advance(Some(100), 103), Some(2));
    // Duplicate / out-of-order rejected cleanly
    assert_eq!(rtp_seq_advance(Some(100), 100), None);
    assert_eq!(rtp_seq_advance(Some(100), 99), None);
    assert_eq!(rtp_seq_advance(Some(100), 50), None);
    // 16-bit sequence wraparound
    assert_eq!(rtp_seq_advance(Some(65_535), 0), Some(0));
    assert_eq!(rtp_seq_advance(Some(65_534), 1), Some(2));
    assert_eq!(rtp_seq_advance(Some(0), 65_535), None);
}

#[test]
fn rtp_reorder_buffer_recovers_ooo_and_emits_0xd5_rtx_with_bounded_retry() {
    // 1) Exact AirPlay 8-byte RTCP Retransmit Request (PT=0xD5) wire vector
    assert_eq!(
        encode_rtcp_retransmit_request(0x1234, 3),
        [0x80, 0xD5, 0x00, 0x01, 0x12, 0x34, 0x00, 0x03]
    );

    let mut rb = RtpReorderBuffer::new();
    let mut acts = Vec::new();

    // 2) Zero-alloc fast path for first & in-order packets
    assert!(rb.try_accept_in_order(10, false));
    assert!(rb.try_accept_in_order(11, false));
    assert_eq!(rb.poll_timeout_ms(100), 50);

    // 3) Out-of-order recovery (`12` delayed behind `13`) -> emits 0xD5, then drains 12+13
    rb.push_packet(13, &[13], false, 100, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::SendRtx {
            first_seq: 12,
            count: 1
        }]
    );
    assert!(rb.has_pending_gap());
    assert!(rb.poll_timeout_ms(105) <= 20);

    // Duplicate of buffered `13` must be ignored without inflating ooo_count or rtx_tx_count
    acts.clear();
    let dup_deltas = rb.push_packet(13, &[13], false, 106, &mut acts);
    assert!(acts.is_empty());
    assert_eq!(dup_deltas, ReorderDeltas::default());

    // Late arrival of `12` on dataPort resolves OOO with 0 losses
    acts.clear();
    let ooo_deltas = rb.push_packet(12, &[12], false, 110, &mut acts);
    assert_eq!(
        ooo_deltas,
        ReorderDeltas {
            ooo: 1,
            lost: 0,
            rtx_ok: 0
        }
    );
    assert_eq!(
        acts,
        vec![
            ReorderAction::Deliver {
                seq: 12,
                payload: vec![12],
                from_rtx: false
            },
            ReorderAction::Deliver {
                seq: 13,
                payload: vec![13],
                from_rtx: false
            },
        ]
    );
    assert!(!rb.has_pending_gap());

    // 4) Single bounded 30 ms 0xD5 retry + 0xD6 recovery (no 3rd 0xD5 send!)
    acts.clear();
    rb.push_packet(15, &[15], false, 200, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::SendRtx {
            first_seq: 14,
            count: 1
        }]
    );
    acts.clear();
    rb.poll_timeouts(229, &mut acts);
    assert!(acts.is_empty(), "retry must not fire before 30 ms");
    rb.poll_timeouts(230, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::SendRtx {
            first_seq: 14,
            count: 1
        }]
    );
    acts.clear();
    rb.poll_timeouts(275, &mut acts);
    assert!(acts.is_empty(), "retry must be strictly bounded to 1 retry");
    let rtx_deltas = rb.push_packet(14, &[14], true, 280, &mut acts);
    assert_eq!(
        rtx_deltas,
        ReorderDeltas {
            ooo: 0,
            lost: 0,
            rtx_ok: 1
        }
    );
    assert_eq!(
        acts,
        vec![
            ReorderAction::Deliver {
                seq: 14,
                payload: vec![14],
                from_rtx: true
            },
            ReorderAction::Deliver {
                seq: 15,
                payload: vec![15],
                from_rtx: false
            },
        ]
    );
}

#[test]
fn rtp_reorder_buffer_handles_dedup_holdback_wraparound_overflow_and_reset() {
    let mut rb = RtpReorderBuffer::new();
    let mut acts = Vec::new();
    assert!(rb.try_accept_in_order(15, false));

    // 1) Multi-packet gap `(16, 17)` dedup: when `16` arrives via 0xD6 right after 0xD5(16, 2),
    //    do NOT spam a duplicate immediate 0xD5(17, 1) while `17` is already in flight!
    rb.push_packet(18, &[18], false, 300, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::SendRtx {
            first_seq: 16,
            count: 2
        }]
    );
    acts.clear();
    rb.push_packet(16, &[16], true, 305, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::Deliver {
            seq: 16,
            payload: vec![16],
            from_rtx: true
        }]
    );
    acts.clear();
    rb.push_packet(17, &[17], true, 306, &mut acts);
    assert_eq!(
        acts,
        vec![
            ReorderAction::Deliver {
                seq: 17,
                payload: vec![17],
                from_rtx: true
            },
            ReorderAction::Deliver {
                seq: 18,
                payload: vec![18],
                from_rtx: false
            },
        ]
    );

    // 2) Unrecovered gap expires cleanly after 100 ms holdback -> LostGap + Deliver
    acts.clear();
    rb.push_packet(20, &[20], false, 400, &mut acts);
    acts.clear();
    rb.poll_timeouts(500, &mut acts);
    assert_eq!(
        acts,
        vec![
            ReorderAction::LostGap {
                first_seq: 19,
                count: 1
            },
            ReorderAction::Deliver {
                seq: 20,
                payload: vec![20],
                from_rtx: false
            },
        ]
    );
    assert_eq!(rb.lost_count(), 1);

    // 3) 16-bit sequence wraparound (`0xFFFE -> 0x0000 -> 0xFFFF`)
    let mut wrap = RtpReorderBuffer::new();
    assert!(wrap.try_accept_in_order(0xFFFE, false));
    acts.clear();
    wrap.push_packet(0x0000, &[0], false, 10, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::SendRtx {
            first_seq: 0xFFFF,
            count: 1
        }]
    );
    acts.clear();
    wrap.push_packet(0xFFFF, &[0xFF], false, 15, &mut acts);
    assert_eq!(
        acts,
        vec![
            ReorderAction::Deliver {
                seq: 0xFFFF,
                payload: vec![0xFF],
                from_rtx: false
            },
            ReorderAction::Deliver {
                seq: 0x0000,
                payload: vec![0],
                from_rtx: false
            },
        ]
    );
    assert_eq!(wrap.ooo_count(), 1);
    assert_eq!(wrap.lost_count(), 0);

    // 4) Window overflow (`delta == 16`) expires missing head cleanly without panic
    let mut ov = RtpReorderBuffer::new();
    assert!(ov.try_accept_in_order(100, false));
    acts.clear();
    ov.push_packet(102, &[2], false, 10, &mut acts); // 101 missing, 102 buffered
    acts.clear();
    ov.push_packet(117, &[17], false, 20, &mut acts); // delta = 16 -> expires 101, delivers 102
    assert!(
        matches!(
            acts.first(),
            Some(ReorderAction::LostGap {
                first_seq: 101,
                count: 1
            })
        ),
        "expected LostGap for 101 on window overflow, got {acts:?}"
    );
    assert!(
        matches!(acts.get(1), Some(ReorderAction::Deliver { seq: 102, .. })),
        "expected buffered 102 delivered on window overflow, got {acts:?}"
    );

    // 5) Huge discontinuity (`delta > 64`) resets cleanly
    acts.clear();
    ov.push_packet(300, &[99], false, 30, &mut acts);
    assert_eq!(
        acts,
        vec![ReorderAction::Deliver {
            seq: 300,
            payload: vec![99],
            from_rtx: false
        }]
    );
    assert!(!ov.has_pending_gap());
    assert!(ov.try_accept_in_order(301, false));
}

#[test]
fn aac_lc_unrecovered_gap_conceals_with_smooth_fade_and_exact_frame_count() {
    let mut out = Vec::new();
    synthesize_aac_concealment_pcm(12_000, -12_000, 2, 1_024, &mut out);
    assert_eq!(out.len(), 2_048);

    // Smooth monotonic fade across AAC_CONCEAL_FADE_FRAMES (64) without step discontinuity
    let mut prev_l = 12_000i16;
    let mut prev_r = -12_000i16;
    for f in 0..AAC_CONCEAL_FADE_FRAMES {
        let l = out[f * 2];
        let r = out[f * 2 + 1];
        assert!(
            l >= 0 && l <= prev_l && (prev_l - l) <= 250,
            "left fade step too sharp at frame {f}: prev={prev_l} cur={l}"
        );
        assert!(
            r <= 0 && r >= prev_r && (r - prev_r) <= 250,
            "right fade step too sharp at frame {f}: prev={prev_r} cur={r}"
        );
        prev_l = l;
        prev_r = r;
    }
    assert!(prev_l <= 250 && prev_r >= -250);
    // Exact zero tail after fade-out
    for &s in &out[AAC_CONCEAL_FADE_FRAMES * 2..] {
        assert_eq!(s, 0);
    }

    // Mono concealment preserves exact sample count
    synthesize_aac_concealment_pcm(8_000, 8_000, 1, 512, &mut out);
    assert_eq!(out.len(), 512);
    assert!(out[0] > 7_000 && out[0] < 8_000);
    assert_eq!(out[AAC_CONCEAL_FADE_FRAMES], 0);
}

struct SoakHarness {
    reorder: RtpReorderBuffer,
    actions: Vec<ReorderAction>,
    resampler: Stereo48kResampler,
    core: MixerCore,
    pcm_44k: Vec<i16>,
    pcm_conceal: Vec<i16>,
    pcm_48k: Vec<i16>,
    last_lr: (i16, i16),
}

impl SoakHarness {
    fn new() -> Self {
        let mut core = MixerCore::new(false);
        core.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            0,
        );
        let mut pcm_44k = vec![0i16; 1_024 * 2];
        for f in 0..1_024 {
            let s = ((f as f32 * 0.08).sin() * 6_000.0) as i16;
            pcm_44k[f * 2] = s;
            pcm_44k[f * 2 + 1] = -s;
        }
        Self {
            reorder: RtpReorderBuffer::new(),
            actions: Vec::new(),
            resampler: Stereo48kResampler::new(44_100, 2),
            core,
            pcm_44k,
            pcm_conceal: Vec::with_capacity(2_048),
            pcm_48k: Vec::with_capacity(2_500),
            last_lr: (0, 0),
        }
    }

    fn deliver_pkt(&mut self, now_ms: u64) {
        self.last_lr = (
            self.pcm_44k[self.pcm_44k.len() - 2],
            self.pcm_44k[self.pcm_44k.len() - 1],
        );
        self.resampler.process(&self.pcm_44k, &mut self.pcm_48k);
        self.core.push_pcm(MixerLane::Media, &self.pcm_48k, now_ms);
    }

    fn apply_actions(&mut self, now_ms: u64) {
        let mut actions = std::mem::take(&mut self.actions);
        for a in actions.drain(..) {
            match a {
                ReorderAction::Deliver { .. } => self.deliver_pkt(now_ms),
                ReorderAction::LostGap { count, .. } => {
                    for _ in 0..count.min(RTP_AAC_MAX_CONCEAL) {
                        synthesize_aac_concealment_pcm(
                            self.last_lr.0,
                            self.last_lr.1,
                            2,
                            1_024,
                            &mut self.pcm_conceal,
                        );
                        self.last_lr = (0, 0);
                        self.resampler.process(&self.pcm_conceal, &mut self.pcm_48k);
                        self.core.push_pcm(MixerLane::Media, &self.pcm_48k, now_ms);
                    }
                }
                ReorderAction::SendRtx { .. } => {}
            }
        }
        self.actions = actions;
    }

    fn push_seq(&mut self, seq: u16, from_rtx: bool, now_ms: u64) {
        if !from_rtx && self.reorder.try_accept_in_order(seq, false) {
            self.deliver_pkt(now_ms);
            return;
        }
        self.actions.clear();
        self.reorder
            .push_packet(seq, &[], from_rtx, now_ms, &mut self.actions);
        self.apply_actions(now_ms);
    }
}

#[test]
fn main_high_102_half_percent_udp_loss_and_ooo_soak_has_zero_mixer_underruns() {
    // Deterministic 180-second (18,000 × 10 ms periods) real-car Wi-Fi soak driving:
    //   420 ms burst volleys -> 0.5% combined UDP loss + OOO -> RtpReorderBuffer
    //   -> Stereo48kResampler (44.1 kHz -> 48 kHz) -> MixerCore (MainHighBurst)
    // Two-thirds of affected packets recover via OOO / 0xD6 within 20 ms; one-third are
    // permanently unrecovered and concealed via smooth fade-out after 100 ms holdback.
    let mut h = SoakHarness::new();
    let mut mix_out = [0i16; 480 * 2];

    // Pending delayed OOO or 0xD6 packets: `(deliver_at_ms, seq, from_rtx)`
    let mut delayed: VecDeque<(u64, u16, bool)> = VecDeque::new();
    let mut seq = 1u16;
    let mut pkt_num = 0u32;
    let mut burst_frames_acc = 0u64;

    for period in 0u64..18_000 {
        let now_ms = period * 10;

        // 1) Deliver any scheduled OOO / 0xD6 retransmitted packets due now
        let mut remaining = VecDeque::new();
        while let Some((due_ms, dseq, from_rtx)) = delayed.pop_front() {
            if due_ms <= now_ms {
                h.actions.clear();
                h.reorder
                    .push_packet(dseq, &[], from_rtx, now_ms, &mut h.actions);
                h.apply_actions(now_ms);
            } else {
                remaining.push_back((due_ms, dseq, from_rtx));
            }
        }
        delayed = remaining;

        // 2) Generate burst volley every 420 ms (~18 AAC-LC 1024-sample packets @ 44.1 kHz)
        burst_frames_acc += 441;
        if period.is_multiple_of(42) {
            while burst_frames_acc >= 1_024 {
                burst_frames_acc -= 1_024;
                let cur_seq = seq;
                seq = seq.wrapping_add(1);
                pkt_num += 1;

                // 0.5% impairment rate (`1` in every `200` packets):
                //   - pkt_num % 600 == 200 -> delayed OOO on dataPort (+20 ms)
                //   - pkt_num % 600 == 400 -> dropped on dataPort, recovered by 0xD6 (+20 ms)
                //   - pkt_num % 600 == 0   -> permanently lost on Wi-Fi (concealed @ +100 ms)
                if pkt_num.is_multiple_of(200) {
                    match pkt_num % 600 {
                        200 => delayed.push_back((now_ms + 20, cur_seq, false)),
                        400 => delayed.push_back((now_ms + 20, cur_seq, true)),
                        _ => {} // permanently unrecovered RF drop
                    }
                    continue;
                }

                h.push_seq(cur_seq, false, now_ms);
            }
        }

        // 3) Poll reorder holdback & RTX retry timers
        if h.reorder.has_pending_gap() {
            h.actions.clear();
            h.reorder.poll_timeouts(now_ms, &mut h.actions);
            h.apply_actions(now_ms);
        }

        // 4) Mix one 10 ms (480 frames @ 48 kHz) ALSA output period
        let _ = h.core.mix_period(&mut mix_out, now_ms);
    }

    let snap = h.core.ring_stats_snapshot();
    assert_eq!(
        snap.media_underruns, 0,
        "180 s 0.5% loss+OOO soak must have ZERO media underruns: {snap:?}"
    );
    assert_eq!(
        snap.media_trims, 0,
        "180 s 0.5% loss+OOO soak must have ZERO media trims: {snap:?}"
    );
    assert_eq!(
        snap.media_drift_ppm, 0,
        "reorder + 0xD6 + AAC concealment must keep exact sample-clock neutrality (drift_ppm=0): {snap:?}"
    );
    assert!(h.reorder.ooo_count() > 0, "expected OOO recoveries");
    assert!(h.reorder.rtx_ok_count() > 0, "expected 0xD6 RTX recoveries");
    assert!(
        h.reorder.lost_count() > 0,
        "expected concealed permanent drops"
    );
}
