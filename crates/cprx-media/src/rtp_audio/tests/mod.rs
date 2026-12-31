// SPDX-License-Identifier: GPL-3.0-or-later

mod rtx_and_aec;
mod wire_and_rx;

use super::*;
use crate::alsa::StereoPlaybackSink;
use crate::mixer::{AudioMixerHandle, MixerCallbacks};
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub(super) const RAW_AAC_LC_STEREO_SILENT: [u8; 6] = [0x21, 0x00, 0x00, 0x00, 0x00, 0x1C];

struct DummySink;
impl StereoPlaybackSink for DummySink {
    fn ensure_open(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn is_open(&self) -> bool {
        false
    }
    fn write_frames(&mut self, buf: &[i16]) -> io::Result<usize> {
        Ok(buf.len() / 2)
    }
    fn delay_frames(&self) -> Option<isize> {
        Some(0)
    }
    fn drop_and_prepare(&mut self) {}
    fn close(&mut self) {}
}

struct DummyCb;
impl MixerCallbacks for DummyCb {
    fn on_alt_audio_state(&self, _active: bool, _wait_ms: u64) {}
    fn on_nav_split_state(&self, _active: bool) {}
    fn on_audio_error(&self, _msg: &str) {}
}

pub(super) fn spawn_dummy_mixer() -> (Arc<AtomicBool>, AudioMixerHandle) {
    let stop = Arc::new(AtomicBool::new(false));
    let mixer = AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&stop));
    (stop, mixer)
}

pub(super) fn base_stream_cfg(
    stream_type: u8,
    conn_id: u64,
    audio_format: u64,
    audio_type: &str,
    spf: u32,
    secret: [u8; 32],
) -> RtpAudioStreamConfig {
    RtpAudioStreamConfig {
        stream_type,
        stream_connection_id: conn_id,
        audio_format,
        audio_type: audio_type.into(),
        input: false,
        spf,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        peer_scope_id: 0,
        peer_data_port: None,
        peer_control_port: None,
        shared_secret: secret,
        alsa_dev: "null".into(),
        mic_tx_sndbuf: 32_768,
        telephony_aec: true,
    }
}

pub(super) fn send_aac_seq(
    sock: &UdpSocket,
    port: u16,
    rx_key: &[u8; 32],
    pt: u8,
    seq: u16,
    ssrc: u32,
    wrap_ios_0xd6: bool,
) {
    let mut enc = Vec::new();
    encrypt_rtp_packet(
        rx_key,
        RtpPacketHeader {
            pt,
            marker: seq == 1,
            seq,
            timestamp: u32::from(seq) * 1024,
            ssrc,
            nonce_counter: u64::from(seq),
        },
        &RAW_AAC_LC_STEREO_SILENT,
        &mut enc,
    );
    if wrap_ios_0xd6 {
        // Exact live iOS CarPlay MainHighAudio 0xD6 wire framing: outer 4 B
        // `[0x80, 0xD6, len_words_be]` + inner encrypted RTP with zeroed `inner[0..2]`.
        let words = ((enc.len() / 4) as u16).to_be_bytes();
        let mut rtx = Vec::with_capacity(4 + enc.len());
        rtx.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
        enc[0] = 0x00;
        enc[1] = 0x00;
        rtx.extend_from_slice(&enc);
        sock.send_to(&rtx, ("127.0.0.1", port)).unwrap();
    } else {
        sock.send_to(&enc, ("127.0.0.1", port)).unwrap();
    }
}
