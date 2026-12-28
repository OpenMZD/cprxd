// SPDX-License-Identifier: GPL-3.0-or-later
//! Duplex uplink microphone capture, optional telephony AEC, encoding, and UDP RTP TX worker.

use super::wire::{RtpPacketHeader, encrypt_rtp_packet, mono_ms};
use super::{
    AEC_ACTIVATE_RETRY_POLL, AEC_ACTIVATE_RETRY_WINDOW, AUDIO_RX_ERR_LOG_INTERVAL,
    AudioRxErrLimiter, L16_MAX_UPLINK_FRAMES, MIC_MAX_FRAME_AGE_MS, RtpAudioEvent,
    RtpAudioStreamConfig, RtpStreamShared, should_enable_telephony_aec,
};
use crate::aec::{AecRefConsumerGuard, AecRefRing, TelephonyAec};
use crate::codecs::{AudioCodecKind, AudioFormatSpec, UplinkEncoder, downsample_48k_to_mono};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub(super) struct UplinkMicWorker {
    cloned_sock: Option<UdpSocket>,
    spec: AudioFormatSpec,
    spf: u32,
    tx_key: [u8; 32],
    peer_addr: SocketAddr,
    alsa_dev: String,
    mic_tx_sndbuf: u32,
    aec_ref: Option<Arc<AecRefRing>>,
    shared: Arc<RtpStreamShared>,
}

pub(super) fn try_activate_aec_with_retry(
    ring: &Arc<AecRefRing>,
    stop: &AtomicBool,
    max_wait: Duration,
) -> Option<AecRefConsumerGuard> {
    if let Some(guard) = ring.try_activate() {
        return Some(guard);
    }
    if max_wait.is_zero() {
        return None;
    }
    let started = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let elapsed = started.elapsed();
        if elapsed >= max_wait {
            break;
        }
        thread::sleep(
            max_wait
                .saturating_sub(elapsed)
                .min(AEC_ACTIVATE_RETRY_POLL),
        );
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(guard) = ring.try_activate() {
            return Some(guard);
        }
    }
    None
}

fn prepare_uplink_socket(
    cloned_sock: Option<UdpSocket>,
    peer_addr: SocketAddr,
    mic_tx_sndbuf: u32,
    on_event: &dyn Fn(RtpAudioEvent),
) -> Option<UdpSocket> {
    let sock = match cloned_sock {
        Some(s) => s,
        None => {
            let bind_addr = if peer_addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(_) => {
                    on_event(RtpAudioEvent::Error("mic tx UDP bind failed".into()));
                    return None;
                }
            }
        }
    };

    // Bounded 32 KiB SO_SNDBUF + WMM AC_BE (BOTH IP_TOS & IPV6_TCLASS = 0x00 for dual-stack)
    let fd = sock.as_raw_fd();
    let sz = mic_tx_sndbuf.clamp(8_192, 262_144) as libc::c_int;
    let tos_be: libc::c_int = 0x00;
    // SAFETY: `fd` is an open UDP socket fd owned by `sock`, and option pointers point to valid
    // stack `c_int` values matching `size_of::<libc::c_int>()`.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const sz).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            (&raw const tos_be).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            (&raw const tos_be).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    Some(sock)
}

struct ActiveTelephonyAec {
    ring: Arc<AecRefRing>,
    _guard: AecRefConsumerGuard,
    aec: Box<TelephonyAec>,
    ref_48k: [i16; 480],
}

impl ActiveTelephonyAec {
    fn new(ring: &Arc<AecRefRing>, guard: AecRefConsumerGuard, sample_rate: u32) -> Self {
        Self {
            ring: Arc::clone(ring),
            _guard: guard,
            aec: TelephonyAec::new_boxed(sample_rate),
            ref_48k: [0i16; 480],
        }
    }
}

#[cfg(target_os = "linux")]
struct CaptureSource {
    pcm: Option<crate::alsa::linux::KernelAlsaPcm>,
    err_lim: AudioRxErrLimiter,
}

#[cfg(target_os = "linux")]
impl CaptureSource {
    fn open(alsa_dev: &str, on_event: &dyn Fn(RtpAudioEvent)) -> Self {
        let (card, dev) = crate::alsa::parse_alsa_card_dev(alsa_dev);
        let pcm =
            match crate::alsa::linux::KernelAlsaPcm::open_capture(card, dev, 48_000, 2, 480, 4) {
                Ok(p) => Some(p),
                Err(e) => {
                    on_event(RtpAudioEvent::Error(format!(
                        "ALSA capture hw:{card},{dev} open failed ({e}); transmitting silence"
                    )));
                    None
                }
            };
        Self {
            pcm,
            err_lim: AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL),
        }
    }

    fn read_chunk(&mut self, raw_cap: &mut Vec<i16>, on_event: &dyn Fn(RtpAudioEvent)) -> u16 {
        if let Some(ref mut p) = self.pcm {
            let need = p.period_frames.min(480) * usize::from(p.channels);
            if raw_cap.len() != need {
                raw_cap.resize(need, 0);
            }
            if let Err(e) = p.read_interleaved(raw_cap) {
                if let Some(suppressed) = self.err_lim.record(Instant::now()) {
                    on_event(RtpAudioEvent::Error(format!(
                        "CARPLAY_MIC_CAP_ERR: err={e} suppressed={suppressed}"
                    )));
                }
                raw_cap.fill(0);
                thread::sleep(Duration::from_millis(10));
            }
            p.channels
        } else {
            raw_cap.resize(480 * 2, 0);
            raw_cap.fill(0);
            thread::sleep(Duration::from_millis(10));
            2
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct CaptureSource;

#[cfg(not(target_os = "linux"))]
impl CaptureSource {
    fn open(_alsa_dev: &str, _on_event: &dyn Fn(RtpAudioEvent)) -> Self {
        Self
    }

    fn read_chunk(&mut self, raw_cap: &mut Vec<i16>, _on_event: &dyn Fn(RtpAudioEvent)) -> u16 {
        raw_cap.resize(480 * 2, 0);
        raw_cap.fill(0);
        thread::sleep(Duration::from_millis(10));
        2
    }
}

struct UplinkTxState {
    sock: UdpSocket,
    spec: AudioFormatSpec,
    tx_key: [u8; 32],
    peer_addr: SocketAddr,
    target_pkt_frames: usize,
    encoder: UplinkEncoder,
    encoded: Vec<u8>,
    rtp_wire: Vec<u8>,
    seq: u16,
    rtp_ts: u32,
    nonce_ctr: u64,
    first_pkt: bool,
    tx_err_lim: AudioRxErrLimiter,
}

impl UplinkTxState {
    fn flush_ready_frames(
        &mut self,
        mono_acc: &mut Vec<i16>,
        acc_started_ms: &mut Option<u64>,
        aec_active: bool,
        on_event: &dyn Fn(RtpAudioEvent),
    ) {
        while mono_acc.len() >= self.target_pkt_frames {
            let frame: Vec<i16> = mono_acc.drain(..self.target_pkt_frames).collect();
            let send_now = mono_ms();
            let age = acc_started_ms
                .map(|t| send_now.saturating_sub(t))
                .unwrap_or(0);
            *acc_started_ms = (!mono_acc.is_empty()).then_some(send_now);

            // Real-time stale mic drop (>160 ms old) per WIRE_SPEC §11.1
            if age > MIC_MAX_FRAME_AGE_MS {
                self.rtp_ts = self.rtp_ts.wrapping_add(self.target_pkt_frames as u32);
                continue;
            }

            if self.encoder.encode(&frame, &mut self.encoded).is_ok() && !self.encoded.is_empty() {
                // PT = 100 (0x64) MainAudio uplink mic
                encrypt_rtp_packet(
                    &self.tx_key,
                    RtpPacketHeader {
                        pt: 100,
                        marker: self.first_pkt,
                        seq: self.seq,
                        timestamp: self.rtp_ts,
                        ssrc: 0,
                        nonce_counter: self.nonce_ctr,
                    },
                    &self.encoded,
                    &mut self.rtp_wire,
                );
                if let Err(e) = self.sock.send_to(&self.rtp_wire, self.peer_addr)
                    && !matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    )
                    && let Some(suppressed) = self.tx_err_lim.record(Instant::now())
                {
                    on_event(RtpAudioEvent::Error(format!(
                        "CARPLAY_MIC_TX_ERR: send_to peer={} err={e} suppressed={suppressed}",
                        self.peer_addr
                    )));
                }
                if self.first_pkt {
                    on_event(RtpAudioEvent::Life {
                        tag: "CARPLAY_MIC_TX_ACTIVE",
                        detail: format!(
                            "codec={:?} rate={} spf={} aec={} peer={} wire_bytes={}",
                            self.spec.codec,
                            self.spec.sample_rate,
                            self.target_pkt_frames,
                            if aec_active { "on" } else { "off" },
                            self.peer_addr,
                            self.rtp_wire.len()
                        ),
                    });
                }
                self.first_pkt = false;
                self.seq = self.seq.wrapping_add(1);
                self.nonce_ctr = self.nonce_ctr.wrapping_add(1);
            }
            self.rtp_ts = self.rtp_ts.wrapping_add(self.target_pkt_frames as u32);
        }
    }
}

impl UplinkMicWorker {
    pub(super) fn spawn<FEvent>(
        cfg: &RtpAudioStreamConfig,
        spec: AudioFormatSpec,
        tx_key: [u8; 32],
        cloned_sock: Option<UdpSocket>,
        peer_addr: SocketAddr,
        shared: Arc<RtpStreamShared>,
        event_cb: Arc<FEvent>,
    ) where
        FEvent: Fn(RtpAudioEvent) + Send + Sync + 'static,
    {
        let aec_ref = should_enable_telephony_aec(cfg.telephony_aec, &cfg.audio_type)
            .then(|| shared.mixer.aec_ref_ring());
        let worker = Self {
            cloned_sock,
            spec,
            spf: cfg.spf,
            tx_key,
            peer_addr,
            alsa_dev: cfg.alsa_dev.clone(),
            mic_tx_sndbuf: cfg.mic_tx_sndbuf,
            aec_ref,
            shared,
        };
        let thread_cb = Arc::clone(&event_cb);
        if let Err(e) = thread::Builder::new()
            .name("cprx-mic-tx".into())
            .spawn(move || worker.run(&*thread_cb))
        {
            event_cb(RtpAudioEvent::Error(format!(
                "CARPLAY_MIC_TX_ERR: failed to spawn cprx-mic-tx thread: {e}"
            )));
        }
    }

    fn run(mut self, on_event: &dyn Fn(RtpAudioEvent)) {
        let Some(sock) = prepare_uplink_socket(
            self.cloned_sock.take(),
            self.peer_addr,
            self.mic_tx_sndbuf,
            on_event,
        ) else {
            return;
        };

        let Ok(encoder) = UplinkEncoder::new(self.spec, self.spf) else {
            on_event(RtpAudioEvent::Error("mic tx encoder init failed".into()));
            return;
        };

        // Activate pure-Rust telephony AEC ONLY when `audioType == "telephony"` and enabled.
        // Declared BEFORE `cap_src` so on thread exit `cap_src` closes ALSA capture FIRST and
        // `AecRefConsumerGuard` releases SECOND; `try_activate_aec_with_retry` handles back-to-back
        // telephony stream handovers without blocking uncontended starts (0 ms when free).
        let mut aec_ref = self.aec_ref.take();
        let mut aec_state = aec_ref.as_ref().and_then(|ring| {
            let guard =
                try_activate_aec_with_retry(ring, &self.shared.stop, AEC_ACTIVATE_RETRY_WINDOW)?;
            Some(ActiveTelephonyAec::new(ring, guard, self.spec.sample_rate))
        });
        if aec_state.is_some() {
            aec_ref = None;
        }
        if self.shared.stop.load(Ordering::Relaxed) {
            return;
        }

        let mut cap_src = CaptureSource::open(&self.alsa_dev, on_event);
        let target_pkt_frames: usize = match self.spec.codec {
            AudioCodecKind::Opus => {
                if self.spf > 0 {
                    (self.spf as usize).clamp(160, 960)
                } else {
                    (self.spec.sample_rate / 50) as usize
                }
            }
            _ => L16_MAX_UPLINK_FRAMES.min((self.spec.sample_rate / 50).max(160) as usize),
        };

        let mut raw_cap = vec![0i16; 480 * 2];
        let mut mono_acc: Vec<i16> = Vec::with_capacity(target_pkt_frames * 2 + 512);
        let mut acc_started_ms: Option<u64> = None;
        let mut tx = UplinkTxState {
            sock,
            spec: self.spec,
            tx_key: self.tx_key,
            peer_addr: self.peer_addr,
            target_pkt_frames,
            encoder,
            encoded: Vec::with_capacity(1024),
            rtp_wire: Vec::with_capacity(1100),
            seq: 0,
            rtp_ts: 0,
            nonce_ctr: 0,
            first_pkt: true,
            tx_err_lim: AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL),
        };

        while !self.shared.stop.load(Ordering::Relaxed) {
            let now_ms = mono_ms();
            let cap_ch = cap_src.read_chunk(&mut raw_cap, on_event);
            if acc_started_ms.is_none() {
                acc_started_ms = Some(now_ms);
            }
            // Lazy capture-loop retry: even if a prior `cprx-mic-tx` took >60 ms to exit ALSA,
            // claim `AecRefRing` as soon as it frees instead of staying stuck `aec=off` for the call.
            if aec_state.is_none()
                && let Some(ref ring) = aec_ref
                && let Some(guard) = ring.try_activate()
            {
                aec_state = Some(ActiveTelephonyAec::new(ring, guard, self.spec.sample_rate));
                aec_ref = None;
                if !tx.first_pkt {
                    on_event(RtpAudioEvent::Life {
                        tag: "CARPLAY_MIC_AEC_ACTIVE",
                        detail: format!(
                            "codec={:?} rate={} late=true",
                            self.spec.codec, self.spec.sample_rate
                        ),
                    });
                }
            }
            if let Some(ref mut active) = aec_state {
                let n_frames =
                    (raw_cap.len() / usize::from(cap_ch.clamp(1, 2))).min(active.ref_48k.len());
                active.ring.pop_48k_frame(&mut active.ref_48k[..n_frames]);
                active.aec.process_48k_interleaved(
                    &raw_cap,
                    cap_ch,
                    &active.ref_48k[..n_frames],
                    &mut mono_acc,
                );
            } else {
                downsample_48k_to_mono(&raw_cap, cap_ch, self.spec.sample_rate, &mut mono_acc);
            }

            tx.flush_ready_frames(
                &mut mono_acc,
                &mut acc_started_ms,
                aec_state.is_some(),
                on_event,
            );
        }
    }
}
