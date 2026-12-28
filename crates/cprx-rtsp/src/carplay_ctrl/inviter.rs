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
use std::net::SocketAddr;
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

struct InviterShared {
    peers: (Mutex<HashMap<String, PeerRecord>>, Condvar),
    iface_state: Mutex<([u8; 6], u32)>,
    pause_until: Mutex<Option<Instant>>,
    on_stale_port: Mutex<Option<StalePortCallback>>,
}

struct InviterWorker<FSup, FEvent> {
    shared: Arc<InviterShared>,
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
        self.shared
            .pause_until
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
        outcome: &mut AttemptOutcome,
    ) {
        for (faddr, ferr) in errs {
            let ip = faddr.ip();
            if ferr.unreachable {
                outcome.unreachable_ips.push(ip);
            } else if ferr.refused {
                outcome.refused_ips.push(ip);
            } else {
                outcome.failed_ips.push(ip);
            }
            self.emit(CtrlInviteEvent::Error {
                peer: peer_instance.to_string(),
                addr: Some(faddr),
                error: ferr.message,
            });
        }
    }

    fn select_due_peer(&self, cur_if_index: u32) -> Result<Option<DuePeer>, ()> {
        let (lock, cv) = &self.shared.peers;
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

    fn run_invite_pass(&self, due: &DuePeer, cur_mac: [u8; 6]) -> AttemptOutcome {
        let mut outcome = AttemptOutcome::default();
        let should_abort_invite = || self.should_abort();
        for batch in plan_parallel_race_batches(&due.candidates) {
            if should_abort_invite() {
                outcome.aborted_by_state = true;
                break;
            }
            match connect_parallel_race(&batch, CTRL_CONNECT_TIMEOUT, &should_abort_invite) {
                RaceConnectOutcome::Connected {
                    addr,
                    stream,
                    failures,
                } => {
                    outcome.connected_any = true;
                    self.record_batch_failures(&due.instance, failures, &mut outcome);
                    match send_invite_on_stream(stream, addr, due.port, cur_mac) {
                        Ok(status) => {
                            let accepted = status.contains("200");
                            if accepted {
                                outcome.got_200 = true;
                                outcome.succeeded_ip = Some(addr.ip());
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
                            self.record_batch_failures(
                                &due.instance,
                                vec![(addr, err)],
                                &mut outcome,
                            );
                        }
                    }
                }
                RaceConnectOutcome::AllFailed { failures } => {
                    self.record_batch_failures(&due.instance, failures, &mut outcome);
                }
                RaceConnectOutcome::Aborted { failures } => {
                    self.record_batch_failures(&due.instance, failures, &mut outcome);
                    outcome.aborted_by_state = true;
                    break;
                }
            }
        }
        outcome
    }

    fn apply_pass_outcome(&self, due: &DuePeer, pass: &AttemptOutcome) {
        let mut stale_evicted = false;
        let (lock, _) = &self.shared.peers;
        if let Ok(mut map) = lock.lock() {
            let outcome = map
                .get_mut(&due.key)
                .map(|rec| rec.record_attempt_outcome(due.port, pass, Instant::now()))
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
            let cb = self
                .shared
                .on_stale_port
                .lock()
                .ok()
                .and_then(|g| g.clone());
            if let Some(cb) = cb {
                cb(&due.instance, due.port);
            }
        }
    }

    fn run(self) {
        while !self.stop.load(Ordering::Relaxed) {
            if self.is_suppressed() {
                let (lock, cv) = &self.shared.peers;
                if let Ok(g) = lock.lock() {
                    let _ = cv.wait_timeout(g, Duration::from_millis(100));
                }
                continue;
            }

            let (cur_mac, cur_if_index) = self
                .shared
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
    shared: Arc<InviterShared>,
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
        let shared = Arc::new(InviterShared {
            peers: (Mutex::new(HashMap::new()), Condvar::new()),
            iface_state: Mutex::new((receiver_mac, if_index)),
            pause_until: Mutex::new(None),
            on_stale_port: Mutex::new(None),
        });
        let on_event = Arc::new(Mutex::new(on_event));

        let worker = InviterWorker {
            shared: Arc::clone(&shared),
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

        Self { shared }
    }

    /// Registers a callback invoked once whenever all reachable candidates of a cached
    /// `(peer, port)` fail with `ECONNREFUSED`, allowing the mDNS responder to send one
    /// rate-limited `_carplay-ctrl._tcp` browse query for the peer's fresh ephemeral port.
    pub fn set_on_stale_port<F>(&self, cb: F)
    where
        F: Fn(&str, u16) + Send + Sync + 'static,
    {
        if let Ok(mut g) = self.shared.on_stale_port.lock() {
            *g = Some(Arc::new(cb));
        }
    }

    /// Updates live `(receiver_mac, if_index)` once `wlan0` is ready after early boot.
    pub fn update_iface(&self, receiver_mac: [u8; 6], if_index: u32) {
        if let Ok(mut g) = self.shared.iface_state.lock() {
            *g = (receiver_mac, if_index);
        }
    }

    /// Clears all cached `_carplay-ctrl._tcp` peers immediately (called on explicit
    /// `DisconnectSession`, `SetPairingMode(true)`, `ForgetDevice`, and `ClearPairings`)
    /// so a disconnected phone is never re-invited from stale cache entries.
    pub fn clear_peers(&self) {
        let (lock, cv) = &self.shared.peers;
        if let Ok(mut map) = lock.lock() {
            map.clear();
            cv.notify_one();
        }
    }

    /// Temporarily pauses outbound invites (e.g. while an RTSP handshake is already in flight
    /// prior to Pair-Verify M4 so duplicate `/ctrl-int/1/connect` requests never disrupt setup).
    pub fn pause_for(&self, dur: Duration) {
        let next = Instant::now() + dur;
        if let Ok(mut g) = self.shared.pause_until.lock() {
            *g = Some(match *g {
                Some(prev) if prev > next => prev,
                _ => next,
            });
        }
    }

    /// Returns `true` while an explicit handshake pause (`pause_for`) is active.
    pub fn is_paused(&self) -> bool {
        self.shared
            .pause_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Clears any temporary handshake pause and wakes the inviter immediately.
    pub fn clear_pause(&self) {
        if let Ok(mut g) = self.shared.pause_until.lock() {
            *g = None;
        }
        let (lock, cv) = &self.shared.peers;
        if let Ok(_g) = lock.lock() {
            cv.notify_one();
        }
    }

    /// Registers or refreshes a resolved `_carplay-ctrl._tcp` peer and wakes the inviter immediately.
    pub fn on_peer(&self, peer: CarPlayCtrlPeer) {
        if peer.port == 0 || peer.addrs.is_empty() {
            return;
        }
        let (lock, cv) = &self.shared.peers;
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
