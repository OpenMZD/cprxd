// SPDX-License-Identifier: GPL-3.0-or-later
//! Live Linux mDNS responder thread and Netlink/UDP event loop.

use super::cache::MdnsPeerCache;
use super::control::{MdnsControl, wait_for_initial_iface};
use super::discovery::{
    MDNS_BOOST_WINDOW, MdnsDiscoveryState, MdnsSocketFlags, format_mdns_trace_neigh_active,
    format_mdns_trace_rx_ctrl_peer, format_mdns_trace_rx_query, format_mdns_trace_trigger,
    format_mdns_trace_tx,
};
use super::netlink::NetlinkRouteWake;
use super::sockets::{
    OwnedNlFd, bind_mdns_v4, bind_mdns_v6, open_netlink_route_monitor, poll_mdns_and_netlink,
};
use super::wire::{build_airplay_response, build_carplay_ctrl_query, parse_relevant_query};
use super::{CarPlayCtrlPeer, MDNS_MCAST_V4, MDNS_MCAST_V6, MDNS_PORT, MdnsServiceConfig};
use crate::netinfo::{IfaceNetInfo, query_iface};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type TraceCallback = Arc<Mutex<Box<dyn FnMut(&str) + Send>>>;

struct ResponderRuntime<FAnn, FPeer, FIdle> {
    cfg: MdnsServiceConfig,
    ctl: MdnsControl,
    cur_if_index: u32,
    cur_ipv4: Option<Ipv4Addr>,
    cur_ipv6: Option<Ipv6Addr>,
    sock_v4: Option<UdpSocket>,
    sock_v6: Option<UdpSocket>,
    mcast_v4: SocketAddr,
    mcast_v6: SocketAddr,
    query_pkt: Vec<u8>,
    nl_sock: Option<OwnedNlFd>,
    sched: MdnsDiscoveryState,
    peer_cache: MdnsPeerCache,
    last_reannounce: Instant,
    last_addr_refresh: Instant,
    is_idle: FIdle,
    on_announced: FAnn,
    on_ctrl_peer: FPeer,
    on_trace: TraceCallback,
}

impl<FAnn, FPeer, FIdle> ResponderRuntime<FAnn, FPeer, FIdle>
where
    FAnn: Fn(&IfaceNetInfo),
    FPeer: Fn(CarPlayCtrlPeer),
    FIdle: Fn() -> bool,
{
    fn trace(&self, line: &str) {
        if let Ok(mut cb) = self.on_trace.lock() {
            cb(line);
        }
    }

    fn socket_flags(&self) -> MdnsSocketFlags {
        MdnsSocketFlags {
            v4: self.sock_v4.is_some(),
            v6: self.sock_v6.is_some(),
        }
    }

    fn send_announce(&self, goodbye: bool) {
        let pkt = build_airplay_response(&self.cfg, self.cur_ipv4, self.cur_ipv6, goodbye);
        if let Some(ref s) = self.sock_v6 {
            let _ = s.send_to(&pkt, self.mcast_v6);
        }
        if let Some(ref s) = self.sock_v4 {
            let _ = s.send_to(&pkt, self.mcast_v4);
        }
    }

    fn send_ctrl_query(&self) {
        if let Some(ref s) = self.sock_v6 {
            let _ = s.send_to(&self.query_pkt, self.mcast_v6);
        }
        if let Some(ref s) = self.sock_v4 {
            let _ = s.send_to(&self.query_pkt, self.mcast_v4);
        }
    }

    fn is_boosted(&self, now: Instant) -> bool {
        self.ctl
            .boost_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| now < until)
    }

    fn handle_control_flags(&mut self, now: Instant) {
        if self.ctl.clear_cache.swap(false, Ordering::SeqCst) {
            self.peer_cache.clear();
            self.sched.on_clear_cache();
        }
        if self.ctl.goodbye_now.swap(false, Ordering::SeqCst) {
            self.sched.on_goodbye();
            self.send_announce(true);
        }
        if self.ctl.trigger_now.swap(false, Ordering::SeqCst) {
            self.ctl.refresh_query_now.store(false, Ordering::SeqCst);
            {
                let mut g = self
                    .ctl
                    .boost_until
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let min_until = now + MDNS_BOOST_WINDOW;
                if g.is_none_or(|u| u < min_until) {
                    *g = Some(min_until);
                }
            }
            let idle = (self.is_idle)();
            let fire = self.sched.on_trigger(now, idle);
            if self.sched.allow_trace(idle) {
                let sf = self.socket_flags();
                self.trace(&format_mdns_trace_trigger(sf.v4, sf.v6));
            }
            if fire {
                self.send_announce(false);
                self.send_ctrl_query();
                if self.sched.allow_trace(idle) {
                    self.trace(&format_mdns_trace_tx(
                        "trigger",
                        true,
                        true,
                        self.socket_flags(),
                    ));
                }
            }
        } else if self.ctl.refresh_query_now.swap(false, Ordering::SeqCst) {
            let idle = (self.is_idle)();
            if self.sched.on_stale_peer_refresh(now, idle) {
                self.send_ctrl_query();
                if self.sched.allow_trace(idle) {
                    self.trace(&format_mdns_trace_tx(
                        "stale_refresh",
                        false,
                        true,
                        self.socket_flags(),
                    ));
                }
            }
        }
    }

    fn poll_sockets(&self, now: Instant) -> libc::c_short {
        let boosted = self.is_boosted(now);
        let poll_ms = if (boosted && (self.is_idle)()) || self.cur_ipv6.is_none() {
            25
        } else {
            100
        };
        poll_mdns_and_netlink(
            self.sock_v6.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
            self.sock_v4.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
            self.nl_sock.as_ref().map(|s| s.0).unwrap_or(-1),
            poll_ms,
        )
    }

    fn drain_netlink_and_handle_neighbor(&mut self, nl_revents: libc::c_short) -> NetlinkRouteWake {
        let nl_wake = if let Some(ref nl) = self.nl_sock
            && (nl_revents & (libc::POLLIN | libc::POLLERR)) != 0
        {
            nl.drain_route_events(self.cur_if_index)
        } else {
            NetlinkRouteWake::default()
        };
        if nl_wake.neighbor_active {
            let now_nl = Instant::now();
            let idle = (self.is_idle)();
            let outcome = {
                let mut g = self
                    .ctl
                    .boost_until
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                self.sched.on_neighbor_active_outcome(now_nl, idle, &mut g)
            };
            if self.sched.allow_trace(idle) {
                self.trace(&format_mdns_trace_neigh_active(outcome));
            }
            if outcome.fired() {
                self.send_announce(false);
                self.send_ctrl_query();
                if self.sched.allow_trace(idle) {
                    self.trace(&format_mdns_trace_tx(
                        "neigh",
                        true,
                        true,
                        self.socket_flags(),
                    ));
                }
            }
        }
        nl_wake
    }

    fn drain_udp_packets(&mut self, is_v6: bool, buf: &mut [u8; 2048]) {
        let ver = if is_v6 { "v6" } else { "v4" };
        let mcast_dst = if is_v6 { self.mcast_v6 } else { self.mcast_v4 };
        loop {
            let recv_res = {
                let sock = if is_v6 {
                    self.sock_v6.as_ref()
                } else {
                    self.sock_v4.as_ref()
                };
                sock.map(|s| s.recv_from(buf))
            };
            let Some(Ok((n, peer))) = recv_res else {
                break;
            };
            let pkt = &buf[..n];
            if let Some(want_uc) = parse_relevant_query(pkt, &self.cfg) {
                if (self.is_idle)() {
                    let resp =
                        build_airplay_response(&self.cfg, self.cur_ipv4, self.cur_ipv6, false);
                    let dst = if want_uc { peer } else { mcast_dst };
                    let sock = if is_v6 {
                        self.sock_v6.as_ref()
                    } else {
                        self.sock_v4.as_ref()
                    };
                    if let Some(s) = sock {
                        let _ = s.send_to(&resp, dst);
                    }
                    let arm_query_boost = {
                        let mut g = self
                            .ctl
                            .boost_until
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        self.sched.on_peer_query(Instant::now(), true, &mut g)
                    };
                    if arm_query_boost {
                        self.send_ctrl_query();
                    }
                    if self.sched.allow_trace(true) {
                        self.trace(&format_mdns_trace_rx_query(ver, want_uc));
                    }
                    if arm_query_boost && self.sched.allow_trace(true) {
                        self.trace(&format_mdns_trace_tx(
                            "query_boost",
                            false,
                            true,
                            self.socket_flags(),
                        ));
                    }
                }
            } else if let Some(ctrl) = self.peer_cache.ingest(pkt, Some(peer.ip())) {
                let idle = (self.is_idle)();
                let do_announce = {
                    let mut g = self
                        .ctl
                        .boost_until
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    self.sched
                        .on_ctrl_peer_discovered(Instant::now(), idle, &mut g)
                };
                if do_announce {
                    self.send_announce(false);
                }
                if self.sched.allow_trace(idle) {
                    self.trace(&format_mdns_trace_rx_ctrl_peer(
                        ver,
                        ctrl.port,
                        ctrl.addrs.len(),
                        do_announce,
                    ));
                }
                (self.on_ctrl_peer)(ctrl);
            }
        }
    }

    fn maybe_refresh_iface_addrs(&mut self, iface_addr_changed: bool) {
        let refresh_iv = if self.cur_ipv4.is_none() || self.cur_ipv6.is_none() {
            Duration::from_millis(50)
        } else {
            Duration::from_secs(1)
        };
        if !iface_addr_changed && self.last_addr_refresh.elapsed() < refresh_iv {
            return;
        }
        self.last_addr_refresh = Instant::now();
        let fresh = query_iface(&self.cfg.iface);
        let if_changed = fresh.if_index > 0 && fresh.if_index != self.cur_if_index;
        let v6_changed = fresh.ipv6_link_local != self.cur_ipv6;
        let v4_changed = fresh.ipv4 != self.cur_ipv4;
        if !(if_changed || v4_changed || v6_changed) {
            return;
        }
        if fresh.if_index > 0 {
            self.cur_if_index = fresh.if_index;
            self.mcast_v6 = SocketAddr::V6(SocketAddrV6::new(
                MDNS_MCAST_V6,
                MDNS_PORT,
                0,
                self.cur_if_index,
            ));
        }
        self.cur_ipv4 = fresh.ipv4;
        self.peer_cache.set_local_ipv4(fresh.ipv4_subnet());
        self.cur_ipv6 = fresh.ipv6_link_local;
        if (self.sock_v4.is_none() || if_changed)
            && let Some(v4) = self.cur_ipv4
        {
            self.sock_v4 = bind_mdns_v4(&self.cfg.iface, self.cur_if_index, v4).ok();
        }
        if (self.sock_v6.is_none() || v6_changed || if_changed) && self.cur_ipv6.is_some() {
            self.sock_v6 = bind_mdns_v6(&self.cfg.iface, self.cur_if_index).ok();
        }
        if (self.is_idle)() {
            self.send_announce(false);
            self.send_ctrl_query();
            if self.sched.allow_trace(true) {
                self.trace(&format_mdns_trace_tx(
                    "init",
                    true,
                    true,
                    self.socket_flags(),
                ));
            }
        }
        (self.on_announced)(&fresh);
    }

    fn run_periodic_timers(&mut self) {
        let now_tick = Instant::now();
        let boosted_now = self.is_boosted(now_tick);
        let idle_tick = (self.is_idle)();
        let action = self.sched.poll_periodic(now_tick, idle_tick, boosted_now);
        if action.send_announce {
            self.send_announce(false);
        }
        if action.send_ctrl_query {
            self.send_ctrl_query();
        }
        if let Some(kind) = action.kind.as_trace_kind()
            && self.sched.allow_trace(idle_tick)
        {
            self.trace(&format_mdns_trace_tx(
                kind,
                action.send_announce,
                action.send_ctrl_query,
                self.socket_flags(),
            ));
        }
        if self.last_reannounce.elapsed() >= Duration::from_secs(30) {
            self.last_reannounce = Instant::now();
            if (self.is_idle)() {
                self.send_announce(false);
            }
        }
    }
}

pub fn spawn_mdns_responder<FAnn, FPeer, FIdle, FTrace>(
    mut cfg: MdnsServiceConfig,
    stop: Arc<AtomicBool>,
    is_idle: FIdle,
    on_announced: FAnn,
    on_ctrl_peer: FPeer,
    on_trace: FTrace,
) -> MdnsControl
where
    FAnn: Fn(&IfaceNetInfo) + Send + 'static,
    FPeer: Fn(CarPlayCtrlPeer) + Send + 'static,
    FIdle: Fn() -> bool + Send + 'static,
    FTrace: Fn(&str) + Send + 'static,
{
    let ctl = MdnsControl::new();
    let ctl_thread = ctl.clone();
    let trace_cb: TraceCallback = Arc::new(Mutex::new(Box::new(on_trace)));
    let trace_err = Arc::clone(&trace_cb);

    if let Err(e) = thread::Builder::new()
        .name("cprx-mdns".into())
        .spawn(move || {
            let Some(info) = wait_for_initial_iface(&cfg.iface, &stop) else {
                return;
            };
            if cfg.device_id_mac.is_empty() || cfg.device_id_mac == "02:00:00:00:00:01" {
                cfg.device_id_mac = info.mac_upper_colon();
            }
            let cur_if_index = info.if_index;
            let cur_ipv4 = info.ipv4;
            let cur_ipv6 = info.ipv6_link_local;
            let sock_v6 = cur_ipv6.and_then(|_| bind_mdns_v6(&cfg.iface, cur_if_index).ok());
            let sock_v4 = cur_ipv4.and_then(|v4| bind_mdns_v4(&cfg.iface, cur_if_index, v4).ok());
            let mut peer_cache = MdnsPeerCache::default();
            peer_cache.set_local_ipv4(info.ipv4_subnet());

            let now = Instant::now();
            let mut rt = ResponderRuntime {
                cfg,
                ctl: ctl_thread,
                cur_if_index,
                cur_ipv4,
                cur_ipv6,
                sock_v4,
                sock_v6,
                mcast_v4: SocketAddr::V4(SocketAddrV4::new(MDNS_MCAST_V4, MDNS_PORT)),
                mcast_v6: SocketAddr::V6(SocketAddrV6::new(
                    MDNS_MCAST_V6,
                    MDNS_PORT,
                    0,
                    cur_if_index,
                )),
                query_pkt: build_carplay_ctrl_query(),
                nl_sock: open_netlink_route_monitor(),
                sched: MdnsDiscoveryState::new(now),
                peer_cache,
                last_reannounce: now,
                last_addr_refresh: now,
                is_idle,
                on_announced,
                on_ctrl_peer,
                on_trace: trace_cb,
            };

            if (rt.is_idle)() {
                rt.send_announce(false);
                rt.send_ctrl_query();
                if rt.sched.allow_trace(true) {
                    rt.trace(&format_mdns_trace_tx("init", true, true, rt.socket_flags()));
                }
            }
            (rt.on_announced)(&info);

            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                let tick_now = Instant::now();
                rt.handle_control_flags(tick_now);
                let nl_revents = rt.poll_sockets(tick_now);
                let nl_wake = rt.drain_netlink_and_handle_neighbor(nl_revents);
                rt.drain_udp_packets(true, &mut buf);
                rt.drain_udp_packets(false, &mut buf);
                rt.maybe_refresh_iface_addrs(nl_wake.iface_addr_changed);
                rt.run_periodic_timers();
            }

            // Send TTL=0 goodbye packet on clean shutdown.
            rt.send_announce(true);
        })
        && let Ok(mut cb) = trace_err.lock()
    {
        cb(&format!("ev=spawn_err err={e}"));
    }

    ctl
}
