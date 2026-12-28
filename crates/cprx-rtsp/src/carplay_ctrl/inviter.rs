// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe `CarPlayCtrlInviter` handle and background invite worker loop.

use super::connect::{InviteErr, RaceConnectOutcome, connect_parallel_race, send_invite_on_stream};
use super::health::{AttemptOutcome, PeerRecord};
use super::{
    CTRL_CONNECT_TIMEOUT, STALE_PORT_TOMBSTONE_TTL, mac_bytes_to_u48_decimal,
    plan_parallel_race_batches,
};
use crate::mdns::CarPlayCtrlPeer;
use crate::server::ActiveSessionControl;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type StalePortCallback = Arc<dyn Fn(&str, u16) + Send + Sync>;

/// Structured lifecycle event emitted by [`CarPlayCtrlInviter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtrlInviteEvent {
    Invited {
        peer: String,
        addr: SocketAddr,
        dev_id: u64,
        status: String,
        accepted: bool,
    },
    Error {
        peer: String,
        addr: Option<SocketAddr>,
        error: String,
    },
    StalePortEvicted {
        peer: String,
        port: u16,
    },
}

struct DuePeer {
    key: String,
    instance: String,
    port: u16,
    candidates: Vec<SocketAddr>,
}

#[derive(Default)]
struct PassOutcome {
    got_200: bool,
    connected_any: bool,
    succeeded_ip: Option<IpAddr>,
    unreachable_ips: Vec<IpAddr>,
    refused_ips: Vec<IpAddr>,
    failed_ips: Vec<IpAddr>,
    aborted_by_state: bool,
}

impl PassOutcome {
    fn record_failure(&mut self, ip: IpAddr, err: &InviteErr) {
        if err.unreachable {
            self.unreachable_ips.push(ip);
        } else if err.refused {
            self.refused_ips.push(ip);
        } else {
            self.failed_ips.push(ip);
        }
    }
}

struct InviterWorker<FSup, FEvent> {
    peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)>,
    iface_state: Arc<Mutex<([u8; 6], u32)>>,
    pause_until: Arc<Mutex<Option<Instant>>>,
    on_stale_port: Arc<Mutex<Option<StalePortCallback>>>,
    session_ctl: ActiveSessionControl,
    stop: Arc<AtomicBool>,
    fallback_mac: [u8; 6],
    fallback_if_index: u32,
    should_suppress: FSup,
    on_event: Arc<Mutex<FEvent>>,
}

impl<FSup, FEvent> InviterWorker<FSup, FEvent>
where
    FSup: Fn() -> bool,
    FEvent: Fn(CtrlInviteEvent),
{
    fn emit(&self, ev: CtrlInviteEvent) {
        if let Ok(f) = self.on_event.lock() {
            f(ev);
        }
    }

    fn is_paused(&self) -> bool {
        self.pause_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until)
    }

    fn is_suppressed(&self) -> bool {
        self.session_ctl.is_active() || (self.should_suppress)() || self.is_paused()
    }

    fn should_abort(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || self.is_suppressed()
    }

    fn record_batch_failures(
        &self,
        peer_instance: &str,
        errs: Vec<(SocketAddr, InviteErr)>,
        pass: &mut PassOutcome,
    ) {
        for (faddr, ferr) in errs {
            pass.record_failure(faddr.ip(), &ferr);
            self.emit(CtrlInviteEvent::Error {
                peer: peer_instance.to_string(),
                addr: Some(faddr),
                error: ferr.message,
            });
        }
    }

    fn select_due_peer(&self, cur_if_index: u32) -> Result<Option<DuePeer>, ()> {
        let (lock, cv) = &*self.peers;
        let Ok(mut map) = lock.lock() else {
            return Err(());
        };
        let now = Instant::now();
        map.retain(|_, rec| {
            let unseen_ok = now.saturating_duration_since(rec.last_seen) < Duration::from_secs(60);
            let tombstone_ok = rec
                .stale_since
                .is_none_or(|t| now.saturating_duration_since(t) < STALE_PORT_TOMBSTONE_TTL);
            unseen_ok && tombstone_ok
        });
        let due = map.iter_mut().find_map(|(k, rec)| {
            if now < rec.next_try {
                return None;
            }
            let candidates = rec.candidates(cur_if_index);
            if candidates.is_empty() {
                return None;
            }
            rec.next_try = now + Duration::from_millis(1200);
            Some(DuePeer {
                key: k.clone(),
                instance: rec.peer.instance.clone(),
                port: rec.peer.port,
                candidates,
            })
        });
        if due.is_none() {
            let _ = cv.wait_timeout(map, Duration::from_millis(50));
        }
        Ok(due)
    }

    fn run_invite_pass(&self, due: &DuePeer, cur_mac: [u8; 6]) -> PassOutcome {
        let mut pass = PassOutcome::default();
        let should_abort_invite = || self.should_abort();
        for batch in plan_parallel_race_batches(&due.candidates) {
            if should_abort_invite() {
                pass.aborted_by_state = true;
                break;
            }
            match connect_parallel_race(&batch, CTRL_CONNECT_TIMEOUT, &should_abort_invite) {
                RaceConnectOutcome::Connected {
                    addr,
                    stream,
                    failures,
                } => {
                    pass.connected_any = true;
                    self.record_batch_failures(&due.instance, failures, &mut pass);
                    match send_invite_on_stream(stream, addr, due.port, cur_mac) {
                        Ok(status) => {
                            let accepted = status.contains("200");
                            if accepted {
                                pass.got_200 = true;
                                pass.succeeded_ip = Some(addr.ip());
                            }
                            self.emit(CtrlInviteEvent::Invited {
                                peer: due.instance.clone(),
                                addr,
                                dev_id: mac_bytes_to_u48_decimal(cur_mac),
                                status,
                                accepted,
                            });
                            break;
                        }
                        Err(err) => {
                            pass.record_failure(addr.ip(), &err);
                            self.emit(CtrlInviteEvent::Error {
                                peer: due.instance.clone(),
                                addr: Some(addr),
                                error: err.message,
                            });
                        }
                    }
                }
                RaceConnectOutcome::AllFailed { failures } => {
                    self.record_batch_failures(&due.instance, failures, &mut pass);
                }
                RaceConnectOutcome::Aborted { failures } => {
                    self.record_batch_failures(&due.instance, failures, &mut pass);
                    pass.aborted_by_state = true;
                    break;
                }
            }
        }
        pass
    }

    fn apply_pass_outcome(&self, due: &DuePeer, pass: &PassOutcome) {
        let mut stale_evicted = false;
        let (lock, _) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            let outcome = map
                .get_mut(&due.key)
                .map(|rec| {
                    rec.record_attempt_outcome(AttemptOutcome {
                        attempted_port: due.port,
                        succeeded_ip: pass.succeeded_ip,
                        connected_any: pass.connected_any,
                        got_200: pass.got_200,
                        unreachable_ips: &pass.unreachable_ips,
                        refused_ips: &pass.refused_ips,
                        failed_ips: &pass.failed_ips,
                        aborted_by_state: pass.aborted_by_state,
                        now: Instant::now(),
                    })
                })
                .unwrap_or_default();
            if outcome.remove_key {
                map.remove(&due.key);
            }
            stale_evicted = outcome.stale_port_evicted;
        }
        if stale_evicted {
            self.emit(CtrlInviteEvent::StalePortEvicted {
                peer: due.instance.clone(),
                port: due.port,
            });
            let cb = self.on_stale_port.lock().ok().and_then(|g| g.clone());
            if let Some(cb) = cb {
                cb(&due.instance, due.port);
            }
        }
    }

    fn run(self) {
        while !self.stop.load(Ordering::Relaxed) {
            if self.is_suppressed() {
                let (lock, cv) = &*self.peers;
                if let Ok(g) = lock.lock() {
                    let _ = cv.wait_timeout(g, Duration::from_millis(100));
                }
                continue;
            }

            let (cur_mac, cur_if_index) = self
                .iface_state
                .lock()
                .map(|g| *g)
                .unwrap_or((self.fallback_mac, self.fallback_if_index));

            let Ok(maybe_due) = self.select_due_peer(cur_if_index) else {
                break;
            };
            let Some(due) = maybe_due else {
                continue;
            };
            if self.is_suppressed() {
                continue;
            }
            let pass = self.run_invite_pass(&due, cur_mac);
            self.apply_pass_outcome(&due, &pass);
        }
    }
}

/// Thread-safe handle feeding discovered `_carplay-ctrl._tcp` peers into the background inviter.
#[derive(Clone)]
pub struct CarPlayCtrlInviter {
    peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)>,
    iface_state: Arc<Mutex<([u8; 6], u32)>>,
    pause_until: Arc<Mutex<Option<Instant>>>,
    on_stale_port: Arc<Mutex<Option<StalePortCallback>>>,
}

impl CarPlayCtrlInviter {
    pub fn spawn<FSup, FEvent>(
        receiver_mac: [u8; 6],
        if_index: u32,
        session_ctl: ActiveSessionControl,
        stop: Arc<AtomicBool>,
        should_suppress: FSup,
        on_event: FEvent,
    ) -> Self
    where
        FSup: Fn() -> bool + Send + 'static,
        FEvent: Fn(CtrlInviteEvent) + Send + 'static,
    {
        let peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)> =
            Arc::new((Mutex::new(HashMap::new()), Condvar::new()));
        let iface_state = Arc::new(Mutex::new((receiver_mac, if_index)));
        let pause_until: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let on_stale_port: Arc<Mutex<Option<StalePortCallback>>> = Arc::new(Mutex::new(None));
        let on_event = Arc::new(Mutex::new(on_event));

        let worker = InviterWorker {
            peers: Arc::clone(&peers),
            iface_state: Arc::clone(&iface_state),
            pause_until: Arc::clone(&pause_until),
            on_stale_port: Arc::clone(&on_stale_port),
            session_ctl,
            stop,
            fallback_mac: receiver_mac,
            fallback_if_index: if_index,
            should_suppress,
            on_event: Arc::clone(&on_event),
        };

        if let Err(e) = thread::Builder::new()
            .name("cprx-cp-ctrl".into())
            .spawn(move || worker.run())
            && let Ok(f) = on_event.lock()
        {
            f(CtrlInviteEvent::Error {
                peer: "cprx-cp-ctrl".into(),
                addr: None,
                error: format!("failed to spawn cprx-cp-ctrl thread: {e}"),
            });
        }

        Self {
            peers,
            iface_state,
            pause_until,
            on_stale_port,
        }
    }

    /// Registers a callback invoked once whenever all reachable candidates of a cached
    /// `(peer, port)` fail with `ECONNREFUSED`, allowing the mDNS responder to send one
    /// rate-limited `_carplay-ctrl._tcp` browse query for the peer's fresh ephemeral port.
    pub fn set_on_stale_port<F>(&self, cb: F)
    where
        F: Fn(&str, u16) + Send + Sync + 'static,
    {
        if let Ok(mut g) = self.on_stale_port.lock() {
            *g = Some(Arc::new(cb));
        }
    }

    /// Updates live `(receiver_mac, if_index)` once `wlan0` is ready after early boot.
    pub fn update_iface(&self, receiver_mac: [u8; 6], if_index: u32) {
        if let Ok(mut g) = self.iface_state.lock() {
            *g = (receiver_mac, if_index);
        }
    }

    /// Clears all cached `_carplay-ctrl._tcp` peers immediately (called on explicit
    /// `DisconnectSession`, `SetPairingMode(true)`, `ForgetDevice`, and `ClearPairings`)
    /// so a disconnected phone is never re-invited from stale cache entries.
    pub fn clear_peers(&self) {
        let (lock, cv) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            map.clear();
            cv.notify_one();
        }
    }

    /// Temporarily pauses outbound invites (e.g. while an RTSP handshake is already in flight
    /// prior to Pair-Verify M4 so duplicate `/ctrl-int/1/connect` requests never disrupt setup).
    pub fn pause_for(&self, dur: Duration) {
        let next = Instant::now() + dur;
        if let Ok(mut g) = self.pause_until.lock() {
            *g = Some(match *g {
                Some(prev) if prev > next => prev,
                _ => next,
            });
        }
    }

    /// Returns `true` while an explicit handshake pause (`pause_for`) is active.
    pub fn is_paused(&self) -> bool {
        self.pause_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Clears any temporary handshake pause and wakes the inviter immediately.
    pub fn clear_pause(&self) {
        if let Ok(mut g) = self.pause_until.lock() {
            *g = None;
        }
        let (lock, cv) = &*self.peers;
        if let Ok(_g) = lock.lock() {
            cv.notify_one();
        }
    }

    /// Registers or refreshes a resolved `_carplay-ctrl._tcp` peer and wakes the inviter immediately.
    pub fn on_peer(&self, peer: CarPlayCtrlPeer) {
        if peer.port == 0 || peer.addrs.is_empty() {
            return;
        }
        let (lock, cv) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            let now = Instant::now();
            match map.get_mut(&peer.instance) {
                Some(rec) => rec.on_refresh(peer, now),
                None => {
                    map.insert(peer.instance.clone(), PeerRecord::new(peer, now));
                }
            }
            cv.notify_one();
        }
    }
}
