// SPDX-License-Identifier: GPL-3.0-or-later
//! Active `_carplay-ctrl._tcp` HTTP/1.1 invite client (`GET /ctrl-int/1/connect`)
//! (`docs/WIRE_SPEC.md` §6.2).
//!
//! When an iPhone joins `wlan0` and advertises `_carplay-ctrl._tcp.local.`, sending
//! `GET /ctrl-int/1/connect` with `AirPlay-Receiver-Device-ID: <mac_u48_decimal>` causes iOS
//! to match our `_airplay._tcp` advertisement and immediately connect to RTSP port `7000`.

mod connect;
mod health;
mod inviter;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::time::Duration;

pub use connect::send_connect_invite;
pub use health::{PeerIpHealth, ordered_peer_addrs, prioritized_peer_addrs};
pub use inviter::{CarPlayCtrlInviter, CtrlInviteEvent};

/// Bounded per-batch TCP connect timeout for local 1-hop AP `_carplay-ctrl._tcp` invites.
/// Because `connect_parallel_race()` already races IPv4 and IPv6 (`fe80::`) simultaneously at
/// `t = 0 ms` (Happy Eyeballs), healthy AP links still complete SYN-ACK in `2-25 ms` with zero
/// failover penalty, while clients waking from 802.11 Power Save (`400-900 ms`) complete cleanly
/// without premature `RST` churn or ARP/ND `DELAY -> PROBE` retries.
pub const CTRL_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);

/// Cooldown after an HTTP `200 OK` `/ctrl-int/1/connect` invite on the same `(instance, port)`
/// so follow-up mDNS packets adding extra addresses do not fire duplicate invites while iOS is
/// opening the RTSP connection.
pub const INVITE_OK_COOLDOWN: Duration = Duration::from_millis(2500);

/// Bounded duration for keeping a per-port `ECONNREFUSED` tombstone so stale mDNS echoes of a
/// closed ephemeral port cannot re-trigger retries while still allowing cleanup or rare port reuse.
pub const STALE_PORT_TOMBSTONE_TTL: Duration = Duration::from_secs(10);

/// Converts a 6-byte big-endian MAC address into its 48-bit unsigned decimal integer
/// required by Apple's `AirPlay-Receiver-Device-ID` header.
pub const fn mac_bytes_to_u48_decimal(mac: [u8; 6]) -> u64 {
    ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64)
}

/// Builds the exact HTTP/1.1 CarPlay Control invite request.
pub fn build_connect_invite_http(port: u16, receiver_mac: [u8; 6]) -> Vec<u8> {
    let dev_id = mac_bytes_to_u48_decimal(receiver_mac);
    format!(
        "GET /ctrl-int/1/connect HTTP/1.1\r\n\
         Host: carplay:{port}\r\n\
         AirPlay-Receiver-Device-ID: {dev_id}\r\n\
         User-Agent: cprxd/0.1\r\n\
         Connection: close\r\n\
         \r\n"
    )
    .into_bytes()
}

/// Splits `candidates` into sequential parallel-race batches of up to 2 addresses, always pairing
/// the top candidate with the highest-priority candidate of the opposite IP family (IPv4 +
/// `fe80::`) when available so Happy-Eyeballs races IPv4 and IPv6 simultaneously with `0 ms` stagger.
pub fn plan_parallel_race_batches(candidates: &[SocketAddr]) -> Vec<Vec<SocketAddr>> {
    let mut remaining: Vec<SocketAddr> = candidates.to_vec();
    let mut batches: Vec<Vec<SocketAddr>> = Vec::new();
    while !remaining.is_empty() {
        let first = remaining.remove(0);
        if remaining.is_empty() {
            batches.push(vec![first]);
            break;
        }
        let other_family_idx = remaining
            .iter()
            .position(|a| a.is_ipv4() != first.is_ipv4())
            .unwrap_or(0);
        let second = remaining.remove(other_family_idx);
        batches.push(vec![first, second]);
    }
    batches
}

/// Stepped retry backoff after a failed or non-200 `/ctrl-int/1/connect` invite:
/// starts at `200 ms` so initial bring-up recovers fast, then backs off to `1500 ms` to prevent
/// 2.4 GHz TCP SYN churn when a peer stops listening.
pub fn invite_error_backoff(consecutive_errors: u8) -> Duration {
    match consecutive_errors {
        0 => Duration::from_millis(200),
        1 => Duration::from_millis(400),
        2 => Duration::from_millis(800),
        _ => Duration::from_millis(1500),
    }
}
