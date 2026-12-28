// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe `MdnsControl` handle for steering the Linux mDNS responder thread.

use super::discovery::MDNS_BOOST_WINDOW;
use crate::netinfo::{IfaceNetInfo, query_iface};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct MdnsControlShared {
    boost_until: Mutex<Option<Instant>>,
    trigger_now: AtomicBool,
    goodbye_now: AtomicBool,
    clear_cache: AtomicBool,
    refresh_query_now: AtomicBool,
}

/// Control handle to trigger an aggressive `_airplay._tcp` announce + `_carplay-ctrl._tcp`
/// query burst (e.g. immediately after BT iAP2 `WifiCredentialsSent` or unintentional disconnect)
/// or an immediate RFC 6762 `TTL=0` goodbye announcement (e.g. on explicit `DisconnectSession`
/// or `SetPairingMode(true)`).
#[derive(Clone)]
pub struct MdnsControl {
    shared: Arc<MdnsControlShared>,
}

impl MdnsControl {
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(MdnsControlShared {
                boost_until: Mutex::new(None),
                trigger_now: AtomicBool::new(false),
                goodbye_now: AtomicBool::new(false),
                clear_cache: AtomicBool::new(false),
                refresh_query_now: AtomicBool::new(false),
            }),
        }
    }

    pub fn boost_discovery(&self) {
        self.shared.goodbye_now.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.shared.boost_until.lock() {
            *g = Some(Instant::now() + MDNS_BOOST_WINDOW);
        }
        self.shared.trigger_now.store(true, Ordering::SeqCst);
    }

    /// Requests ONE rate-limited `_carplay-ctrl._tcp` browse query after a cached peer port fails
    /// with `ECONNREFUSED`, without arming a multi-packet burst or extending `boost_until`.
    pub fn refresh_ctrl_peer(&self) {
        self.shared.refresh_query_now.store(true, Ordering::SeqCst);
    }

    /// Schedules an immediate wipe of `MdnsPeerCache` inside `cprx-mdns` so stale addresses
    /// or prior phones can never linger across disconnect/forget/phone-switch transitions.
    pub fn clear_peer_cache(&self) {
        self.shared.clear_cache.store(true, Ordering::SeqCst);
    }

    /// Cancels any active discovery boost, schedules a peer-cache wipe, and sends an immediate
    /// RFC 6762 `TTL=0` goodbye packet so iOS `mDNSResponder` evicts our cached `_airplay._tcp`.
    pub fn send_goodbye(&self) {
        if let Ok(mut g) = self.shared.boost_until.lock() {
            *g = None;
        }
        self.shared.trigger_now.store(false, Ordering::SeqCst);
        self.shared.refresh_query_now.store(false, Ordering::SeqCst);
        self.shared.clear_cache.store(true, Ordering::SeqCst);
        self.shared.goodbye_now.store(true, Ordering::SeqCst);
    }

    pub(super) fn is_boosted(&self, now: Instant) -> bool {
        self.shared
            .boost_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| now < until)
    }

    pub(super) fn with_boost_until<R>(&self, f: impl FnOnce(&mut Option<Instant>) -> R) -> R {
        let mut g = self
            .shared
            .boost_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }

    pub(super) fn take_clear_cache(&self) -> bool {
        self.shared.clear_cache.swap(false, Ordering::SeqCst)
    }

    pub(super) fn take_goodbye(&self) -> bool {
        self.shared.goodbye_now.swap(false, Ordering::SeqCst)
    }

    pub(super) fn take_trigger(&self) -> bool {
        if self.shared.trigger_now.swap(false, Ordering::SeqCst) {
            self.shared.refresh_query_now.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    pub(super) fn take_refresh_query(&self) -> bool {
        self.shared.refresh_query_now.swap(false, Ordering::SeqCst)
    }
}

pub(super) fn wait_for_initial_iface(iface: &str, stop: &AtomicBool) -> Option<IfaceNetInfo> {
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let q = query_iface(iface);
        if q.if_index > 0 && (q.ipv6_link_local.is_some() || q.ipv4.is_some()) {
            return Some(q);
        }
        thread::sleep(Duration::from_millis(20));
    }
}
