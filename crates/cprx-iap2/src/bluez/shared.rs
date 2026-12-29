// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared BlueZ transport state, configuration, status events, and RAII concurrency guards.

use super::disconnect::{AclDisconnectTracker, BtAclDisconnectResult};
use super::pager::{BtPagerState, RefusedRfcommCache};
use super::policy::{AdapterPairingTracker, PagingPause};
use super::transport::{BtPeerCache, BtTransportPolicy};
use crate::bt_cache::{format_mac, normalize_mac, parse_mac};
use crate::control::Iap2Event;
use crate::rfcomm_runner::RfcommCloseReason;
use cprx_mfi::MfiProvider;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone)]
pub enum BtStatusEvent {
    WaitingHci {
        hci: String,
        elapsed_s: u64,
        bluez_online: bool,
    },
    HciReady {
        adapter_mac: String,
    },
    ProfilesReady,
    AdapterPairingWindow {
        active: bool,
    },
    PageSent {
        peer_mac: String,
    },
    AclConnected {
        peer_mac: String,
    },
    BtBootstrapComplete {
        peer_mac: String,
        wifi_creds_sent: bool,
        disconnect: Option<BtAclDisconnectResult>,
        close_reason: RfcommCloseReason,
        elapsed_ms: u64,
        unacked: usize,
    },
    AclDisconnected {
        peer_mac: String,
        confirmed: bool,
        elapsed_ms: u64,
        via: &'static str,
        error: Option<String>,
    },
    DirectRfcomm {
        peer_mac: String,
        channel: u8,
        outcome: String,
    },
    Iap2Event {
        peer_mac: String,
        event: Iap2Event,
    },
    Error(String),
}

#[derive(Clone)]
pub struct BluezConfig {
    pub hci: String,
    pub alias: String,
    /// Directory holding standard BlueZ persistent adapter/peer `info` files
    /// (default `/var/lib/bluetooth`). Strictly read-only on the direct-MGMT hot path.
    pub bt_lib_dir: PathBuf,
    pub explicit_bt_mac: Option<String>,
    pub wifi_bssid: [u8; 6],
    pub wifi_ssid: String,
    pub wifi_passphrase: String,
    pub wifi_channel: u8,
    pub firmware_version: String,
    /// When `true`, `cprx-iap2-bt` synchronously tears down the peer BR/EDR ACL immediately after
    /// closing RFCOMM on `WifiCredentialsSent` before emitting [`BtStatusEvent::BtBootstrapComplete`].
    pub disconnect_acl_on_bootstrap: bool,
    /// Shared host audio-output readiness flag (`true` = speakers powered / normal boot,
    /// `false` = silent pre-wake where BT iAP2 probes `0x4154`/`0x4155` and defers `0x5703`
    /// during an active phone call).
    pub audio_output_ready: Arc<AtomicBool>,
    /// Authoritative connection/pairing policy queried by the transport layer.
    pub policy: Arc<dyn BtTransportPolicy>,
    /// Unified persistent Bluetooth peer cache (`last_bt_mac` + learned RFCOMM channels).
    pub peer_cache: Arc<dyn BtPeerCache>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DisconnectRequest {
    /// Target peer MAC to disconnect (`None` falls back to `resolve_target_mac`).
    pub target_mac: Option<String>,
    /// Optional MAC scope for clearing `last_connected_mac` when `clear_cache` is `true`
    /// (`None` clears unconditionally; `Some(mac)` clears only when matching `mac`).
    pub clear_scope: Option<String>,
    pub clear_cache: bool,
}

pub(super) type DisconnectReqSlot = Mutex<Vec<DisconnectRequest>>;

/// RAII guard releasing `BluezShared::active_rfcomm` when dropped.
pub(super) struct ActiveRfcommGuard(Arc<BluezShared>);

impl Drop for ActiveRfcommGuard {
    fn drop(&mut self) {
        self.0.active_rfcomm.store(false, Ordering::SeqCst);
    }
}

/// RAII guard releasing `BluezShared::page_in_flight` when dropped.
pub(super) struct PageInFlightGuard(Arc<BluezShared>);

impl Drop for PageInFlightGuard {
    fn drop(&mut self) {
        self.0.page_in_flight.store(false, Ordering::SeqCst);
    }
}

/// Shared transport state owned jointly by [`super::control::BluezControl`], the D-Bus loop, and workers.
pub(super) struct BluezShared {
    pub cfg: BluezConfig,
    pub mfi: Arc<dyn MfiProvider>,
    pub stop: Arc<AtomicBool>,
    pub wifi_carplay_active: AtomicBool,
    pub bluez_online: AtomicBool,
    pub pause_paging: Mutex<PagingPause>,
    pub last_connected_mac: Mutex<Option<String>>,
    pub disconnect_req: DisconnectReqSlot,
    pub acl_disconnected: Mutex<AclDisconnectTracker>,
    pub adapter_mac_state: Mutex<(String, [u8; 6])>,
    pub active_rfcomm: AtomicBool,
    pub rfcomm_cancel_epoch: AtomicU32,
    pub page_in_flight: AtomicBool,
    pub pager: Mutex<BtPagerState>,
    pub refused_rfcomm: Mutex<RefusedRfcommCache>,
    pub on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
}

impl BluezShared {
    pub fn new(
        cfg: BluezConfig,
        mfi: Arc<dyn MfiProvider>,
        stop: Arc<AtomicBool>,
        on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    ) -> Arc<Self> {
        let initial_adapter_mac = cfg
            .explicit_bt_mac
            .as_deref()
            .and_then(parse_mac)
            .map(|b| (format_mac(&b), b))
            .unwrap_or_else(|| (String::new(), [0u8; 6]));
        Arc::new(Self {
            cfg,
            mfi,
            stop,
            wifi_carplay_active: AtomicBool::new(false),
            bluez_online: AtomicBool::new(false),
            pause_paging: Mutex::new(PagingPause::default()),
            last_connected_mac: Mutex::new(None),
            disconnect_req: Mutex::new(Vec::new()),
            acl_disconnected: Mutex::new(AclDisconnectTracker::default()),
            adapter_mac_state: Mutex::new(initial_adapter_mac),
            active_rfcomm: AtomicBool::new(false),
            rfcomm_cancel_epoch: AtomicU32::new(0),
            page_in_flight: AtomicBool::new(false),
            pager: Mutex::new(BtPagerState::new(Instant::now())),
            refused_rfcomm: Mutex::new(RefusedRfcommCache::default()),
            on_status,
        })
    }

    pub fn emit(&self, ev: BtStatusEvent) {
        (self.on_status)(ev);
    }

    pub fn cancel_post_creds_rfcomm_hold(&self) {
        self.rfcomm_cancel_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn try_claim_active_rfcomm(self: &Arc<Self>) -> Option<ActiveRfcommGuard> {
        self.active_rfcomm
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| ActiveRfcommGuard(Arc::clone(self)))
    }

    pub fn try_claim_page_in_flight(self: &Arc<Self>) -> Option<PageInFlightGuard> {
        self.page_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| PageInFlightGuard(Arc::clone(self)))
    }

    pub fn resolve_target_mac(&self, explicit: Option<String>) -> Option<String> {
        explicit
            .as_deref()
            .and_then(normalize_mac)
            .or_else(|| self.last_connected_mac.lock().ok().and_then(|g| g.clone()))
            .or_else(|| self.cfg.peer_cache.last_bt_mac())
    }

    /// Clears in-memory `last_connected_mac` when `target_mac` is `None` or matches the stored
    /// MAC. Malformed `Some(...)` targets are ignored fail-closed.
    pub fn clear_last_connected_mac_if_matches(&self, target_mac: Option<&str>) {
        let norm_target = match target_mac {
            None => None,
            Some(raw) => match normalize_mac(raw) {
                Some(m) => Some(m),
                None => return,
            },
        };
        if let Ok(mut g) = self.last_connected_mac.lock() {
            let should_clear = match norm_target.as_deref() {
                None => true,
                Some(target) => g.as_deref() == Some(target),
            };
            if should_clear {
                *g = None;
            }
        }
    }

    pub fn is_external_pairing_active(&self, tracker: &Mutex<AdapterPairingTracker>) -> bool {
        tracker.lock().map(|t| t.is_active()).unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    pub fn is_direct_rfcomm_suppressed(&self) -> bool {
        let now = Instant::now();
        self.stop.load(Ordering::Relaxed)
            || self.wifi_carplay_active.load(Ordering::Relaxed)
            || self.active_rfcomm.load(Ordering::Relaxed)
            || self
                .pause_paging
                .lock()
                .map(|p| p.is_paused(now))
                .unwrap_or(false)
            || self.cfg.policy.is_explicit_pairing_active(now)
            || self.cfg.policy.is_paging_suppressed(now)
    }

    #[cfg(target_os = "linux")]
    pub fn is_page_worker_aborted(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
            || self.wifi_carplay_active.load(Ordering::Relaxed)
            || self.active_rfcomm.load(Ordering::Relaxed)
            || self.cfg.policy.is_paging_suppressed(Instant::now())
    }
}
