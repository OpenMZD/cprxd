// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted CarPlay RTP Audio UDP Receiver (streams `100`, `101`, `102`) & Duplex Uplink
//! Microphone Transmitter (`type=100`, `input=true`, `PT=100`, `SO_SNDBUF=32768`, `AC_BE=0x00`,
//! drop `>160 ms` stale frames) (`docs/WIRE_SPEC.md` §11.1).

mod downlink;
mod uplink;
mod wire;

#[cfg(test)]
mod tests;

pub use crate::rtp_reorder::{
    AAC_CONCEAL_FADE_FRAMES, RTCP_PT_AUDIO_SYNC, RTCP_PT_RETRANSMIT_REQ, RTCP_PT_RETRANSMIT_RESP,
    RTP_AAC_MAX_CONCEAL, RTP_REORDER_HOLDBACK_MS, RTP_REORDER_WINDOW, RTP_RTX_MAX_GAP,
    RTP_RTX_RETRY_MS, ReorderAction, ReorderDeltas, RtpReorderBuffer,
    encode_rtcp_retransmit_request, rtp_seq_advance, synthesize_aac_concealment_pcm,
};
pub use wire::{
    RtpPacketHeader, decrypt_rtcp_retransmit_in_place, decrypt_rtp_in_place, encrypt_rtp_packet,
};

use crate::codecs::AudioFormatSpec;
use crate::mixer::{AudioMixerHandle, MediaLaneProfile, MixerLane, classify_stream_lane};
use cprx_hap::hkdf::derive_data_stream_keys;
use downlink::{RxThreadParams, run_downlink_rx_loop};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use uplink::{UplinkMicParams, run_uplink_mic_tx};
use wire::{RtpAudioStats, bind_dual_stack_udp, resolve_peer_udp_addr};

pub const RTP_HEADER_LEN: usize = 12;
pub const RTP_TAG_LEN: usize = 16;
pub const RTP_NONCE_TAIL_LEN: usize = 8;
pub const RTP_MIN_ENC_PACKET_LEN: usize = RTP_HEADER_LEN + RTP_TAG_LEN + RTP_NONCE_TAIL_LEN; // 36 B
pub const MIC_MAX_FRAME_AGE_MS: u64 = 160;
pub const L16_MAX_UPLINK_FRAMES: usize = 352;
pub const AUDIO_RX_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);
/// Bounded startup wait when claiming `AecRefRing` during back-to-back telephony stream handover
/// (a dying `cprx-mic-tx` thread may still be blocked in a `10 ms` ALSA read/sleep while holding
/// `AecRefConsumerGuard`). Zero delay when uncontended.
pub(super) const AEC_ACTIVATE_RETRY_WINDOW: Duration = Duration::from_millis(60);
pub(super) const AEC_ACTIVATE_RETRY_POLL: Duration = Duration::from_millis(3);

/// Structured diagnostic/lifecycle event emitted by RTP audio downlink and uplink workers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtpAudioEvent {
    /// Normal audio lifecycle milestone (`CARPLAY_AUDIO_RX_ACTIVE`, `CARPLAY_MIC_TX_ACTIVE`, etc.).
    Life { tag: &'static str, detail: String },
    /// Always-on failure or rate-limited warning diagnostic (`AUDIO_RX_ERR`, `CARPLAY_MIC_TX_ERR`, etc.).
    Error(String),
}

/// Per-category rate limiter for RTP audio RX decrypt/decode errors so malformed or
/// wrong-key packets fail loudly without spamming stderr at 50 Hz.
#[derive(Debug, Clone)]
pub struct AudioRxErrLimiter {
    interval: Duration,
    last_logged: Option<Instant>,
    suppressed: u32,
}

impl AudioRxErrLimiter {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_logged: None,
            suppressed: 0,
        }
    }

    /// Returns `Some(suppressed_since_last_log)` when an error should be logged now, or `None`
    /// while within the rate-limit window (incrementing the suppressed count).
    pub fn record(&mut self, now: Instant) -> Option<u32> {
        if let Some(last) = self.last_logged
            && now.saturating_duration_since(last) < self.interval
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.last_logged = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

#[derive(Debug, Clone)]
pub struct RtpAudioStreamConfig {
    pub stream_type: u8,
    pub stream_connection_id: u64,
    pub audio_format: u64,
    pub audio_type: String,
    pub input: bool,
    pub spf: u32,
    pub peer_ip: IpAddr,
    pub peer_scope_id: u32,
    pub peer_data_port: Option<u16>,
    pub peer_control_port: Option<u16>,
    pub shared_secret: [u8; 32],
    pub alsa_dev: String,
    pub mic_tx_sndbuf: u32,
    pub telephony_aec: bool,
}

/// Returns `true` iff the pure-Rust telephony AEC should engage for an uplink stream
/// (strictly enabled ONLY for `audioType == "telephony"` when `telephony_aec` is on; 100%
/// bypassed for Siri / `speechRecognition` / media / alerts).
pub fn should_enable_telephony_aec(telephony_aec: bool, audio_type: &str) -> bool {
    telephony_aec && audio_type.eq_ignore_ascii_case("telephony")
}

/// Bound local UDP ports allocated for an AirPlay RTP audio stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpAudioPorts {
    pub data_port: u16,
    pub control_port: Option<u16>,
}

/// Formats up to `max_bytes` of `bytes` as lowercase hex for bounded wire-forensics logging.
pub fn format_hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    use std::fmt::Write as _;
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 2);
    for &b in &bytes[..take] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Extracts the wire payload-type byte for decrypt-error logging: RTCP (`from_rtx == true`)
/// carries an 8-bit packet type (e.g. `0xD6`), whereas RTP (`from_rtx == false`) masks off
/// the high Marker bit (`hdr1 & 0x7F`, e.g. `0xE0 -> 0x60`).
#[inline]
pub fn wire_packet_type_for_log(hdr1: u8, from_rtx: bool) -> u8 {
    if from_rtx { hdr1 } else { hdr1 & 0x7F }
}

/// Computes peak absolute PCM amplitude (`0..=32768`, handling `i16::MIN` without overflow).
#[inline]
pub fn peak_abs_i16(samples: &[i16]) -> u16 {
    let mut peak = 0u16;
    for &s in samples {
        let a = s.unsigned_abs();
        if a > peak {
            peak = a;
        }
    }
    peak
}

/// Snapshot of per-stream RTP audio RX packet/frame/error/recovery counters emitted on `CARPLAY_CLOSE_AUDIO`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpAudioStatsSnapshot {
    pub rx_packets: u32,
    pub rx_frames: u32,
    pub ctrl_rx_packets: u32,
    pub decrypt_errs: u32,
    pub decode_errs: u32,
    pub rtp_ooo: u32,
    pub rtp_lost: u32,
    pub rtp_rtx_tx: u32,
    pub rtp_rtx_ok: u32,
    pub max_peak_i16: u16,
}

/// Active handle for an open RTP audio stream (downlink RX + optional uplink mic TX).
pub struct RtpAudioStreamHandle {
    pub stream_type: u8,
    pub lane: MixerLane,
    pub alt_underruns_start: u32,
    stop: Arc<AtomicBool>,
    closed_notified: Arc<AtomicBool>,
    mixer: AudioMixerHandle,
    stats: Arc<RtpAudioStats>,
}

impl RtpAudioStreamHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if !self.closed_notified.swap(true, Ordering::AcqRel) {
            self.mixer.on_stream_closed(self.lane);
        }
    }

    /// Returns cumulative downlink RX packet, decoded-frame, peak amplitude, and error counters.
    pub fn stats_snapshot(&self) -> RtpAudioStatsSnapshot {
        self.stats.snapshot()
    }
}

impl Drop for RtpAudioStreamHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct BoundCtrlSocket {
    sock: Option<UdpSocket>,
    port: Option<u16>,
    is_v6: bool,
    peer_addr: Option<SocketAddr>,
}

fn bind_optional_ctrl_socket(cfg: &RtpAudioStreamConfig) -> io::Result<BoundCtrlSocket> {
    // Bind a dedicated dual-stack UDP RTCP `controlPort` whenever iOS negotiates `MainHighAudio`
    // (`stream_type == 102`) or advertises `peer_control_port` so RTCP AudioSync (`0xD4`) and
    // Retransmit Response (`0xD6`) packets are handled cleanly inside the same RX thread with
    // zero extra threads and zero ICMP `ECONNREFUSED`.
    if cfg.stream_type != 102 && cfg.peer_control_port.is_none() {
        return Ok(BoundCtrlSocket {
            sock: None,
            port: None,
            is_v6: false,
            peer_addr: None,
        });
    }
    let cs = bind_dual_stack_udp()?;
    let cp = cs.local_addr()?.port();
    let cs_is_v6 = cs.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    cs.set_nonblocking(true)?;
    let peer_addr = cfg
        .peer_control_port
        .filter(|&p| p > 0 && (cs_is_v6 || cfg.peer_ip.is_ipv4()))
        .map(|p| resolve_peer_udp_addr(cfg.peer_ip, cfg.peer_scope_id, p, cs_is_v6));
    Ok(BoundCtrlSocket {
        sock: Some(cs),
        port: Some(cp),
        is_v6: cs_is_v6,
        peer_addr,
    })
}

fn try_clone_uplink_sock<FEvent: Fn(RtpAudioEvent)>(
    sock: &UdpSocket,
    sock_is_v6: bool,
    cfg: &RtpAudioStreamConfig,
    event_cb: &FEvent,
) -> Option<UdpSocket> {
    // Clone the exact SETUP `dataPort` UDP socket for duplex uplink Mic TX so source port matches
    // the advertised AirPlay `dataPort` (strict iOS 18/26 source-port check + 1 fewer FD).
    if !(cfg.input
        && cfg.peer_data_port.is_some_and(|p| p > 0)
        && (sock_is_v6 || cfg.peer_ip.is_ipv4()))
    {
        return None;
    }
    match sock.try_clone() {
        Ok(s) => Some(s),
        Err(e) => {
            event_cb(RtpAudioEvent::Error(format!(
                "CARPLAY_MIC_TX_WARN: UDP data socket clone failed ({e}); binding separate uplink socket"
            )));
            None
        }
    }
}

/// Spawns an AirPlay RTP Audio UDP receiver (+ optional RTCP `controlPort` multiplexed in the
/// same RX thread + duplex uplink mic transmitter when `cfg.input`).
/// Returns `(RtpAudioPorts, RtpAudioStreamHandle)`.
pub fn spawn_rtp_audio_stream<FEvent>(
    cfg: RtpAudioStreamConfig,
    mixer: AudioMixerHandle,
    on_event: FEvent,
) -> io::Result<(RtpAudioPorts, RtpAudioStreamHandle)>
where
    FEvent: Fn(RtpAudioEvent) + Send + Sync + 'static,
{
    let spec = AudioFormatSpec::from_airplay_mask(cfg.audio_format).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported audioFormat bitmask 0x{:x}", cfg.audio_format),
        )
    })?;

    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    let sock_is_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

    let ctrl = bind_optional_ctrl_socket(&cfg)?;
    let event_cb = Arc::new(on_event);
    let mic_tx_sock = try_clone_uplink_sock(&sock, sock_is_v6, &cfg, &*event_cb);

    let (lane, _is_voice) = classify_stream_lane(cfg.stream_type, cfg.input, &cfg.audio_type);
    let keys = derive_data_stream_keys(&cfg.shared_secret, cfg.stream_connection_id);
    let stop = Arc::new(AtomicBool::new(false));
    let closed_notified = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(RtpAudioStats::default());
    let alt_underruns_start = mixer.alt_underrun_count();

    let media_profile =
        (lane == MixerLane::Media).then_some(MediaLaneProfile::for_stream_type(cfg.stream_type));
    let use_reorder = media_profile == Some(MediaLaneProfile::MainHighBurst);
    mixer.on_stream_opened_with_profile(lane, media_profile);

    let stype = cfg.stream_type;
    let rx_params = RxThreadParams {
        stype,
        spec,
        spf: cfg.spf,
        lane,
        use_reorder,
        rx_key: keys.server_read_key,
        peer_ip: cfg.peer_ip,
        peer_scope_id: cfg.peer_scope_id,
        sock,
        ctrl_sock: ctrl.sock,
        ctrl_sock_is_v6: ctrl.is_v6,
        peer_ctrl_addr: ctrl.peer_addr,
        stop: Arc::clone(&stop),
        closed_notified: Arc::clone(&closed_notified),
        stats: Arc::clone(&stats),
        mixer: mixer.clone(),
        on_event: Arc::clone(&event_cb),
    };
    if let Err(e) = thread::Builder::new()
        .name(format!("cprx-aud-rx-{stype}"))
        .spawn(move || run_downlink_rx_loop(rx_params))
    {
        if !closed_notified.swap(true, Ordering::AcqRel) {
            mixer.on_stream_closed(lane);
        }
        return Err(e);
    }

    if cfg.input
        && let Some(peer_port) = cfg.peer_data_port
        && peer_port > 0
    {
        let event_tx = Arc::clone(&event_cb);
        let peer_addr = resolve_peer_udp_addr(
            cfg.peer_ip,
            cfg.peer_scope_id,
            peer_port,
            mic_tx_sock.is_some() && sock_is_v6,
        );
        let aec_ref = should_enable_telephony_aec(cfg.telephony_aec, &cfg.audio_type)
            .then(|| mixer.aec_ref_ring());
        let tx_params = UplinkMicParams {
            cloned_sock: mic_tx_sock,
            spec,
            spf: cfg.spf,
            tx_key: keys.server_write_key,
            peer_addr,
            alsa_dev: cfg.alsa_dev,
            mic_tx_sndbuf: cfg.mic_tx_sndbuf,
            aec_ref,
            stop: Arc::clone(&stop),
        };
        if let Err(e) = thread::Builder::new()
            .name("cprx-mic-tx".into())
            .spawn(move || run_uplink_mic_tx(tx_params, &*event_tx))
        {
            event_cb(RtpAudioEvent::Error(format!(
                "CARPLAY_MIC_TX_ERR: failed to spawn cprx-mic-tx thread: {e}"
            )));
        }
    }

    Ok((
        RtpAudioPorts {
            data_port: local_port,
            control_port: ctrl.port,
        },
        RtpAudioStreamHandle {
            stream_type: stype,
            lane,
            alt_underruns_start,
            stop,
            closed_notified,
            mixer,
            stats,
        },
    ))
}
