// SPDX-License-Identifier: GPL-3.0-or-later
//! Session coordinator bridging RTSP, Screen H.264 -> VPU, Wi-Fi iAP2, BlueZ, and Continuity IPC.

mod coex;
mod continuity;
#[cfg(test)]
mod continuity_tests;
mod hid_sink;
mod info_cache;
mod location;
mod outbox;
mod peer_cache;
mod phone_time;
mod policy;
mod rtsp_callbacks;
#[cfg(test)]
mod tests;

pub use continuity::spawn_continuity_loop;
#[cfg(feature = "sim")]
pub(crate) use hid_sink::format_send_hid_detail;
pub use hid_sink::{DaemonMixerCallbacks, HidBridgeSink};
pub use outbox::ContinuityOutbox;
#[allow(unused_imports)]
pub use peer_cache::{PairingStoreBtPeerCache, load_and_migrate_pairing_store};
pub use policy::{
    CallHijackEdge, CallHijackTransition, CoexEnterOutcome, ConnectionPolicy, DisplacedPeer,
};
pub use rtsp_callbacks::DaemonRtspCallbacks;
#[cfg(feature = "sim")]
pub(crate) use rtsp_callbacks::map_iap2_maneuver;

use self::hid_sink::{HID_WARN_LOG_INTERVAL, HidLogLimits};
pub(crate) use self::location::{LocationForwarder, format_nmea_kinds};
use self::phone_time::PhoneTimeTracker;
use crate::config::EnvConfig;
use crate::ipc::{
    CarPlayManeuverType, CarPlayRouteState, ContinuityCommand, ContinuityEvent, Entity,
    ModeChangeRequest, ModeTransferType, PhoneTimeSample, ResourceTransfer, SpeechMode,
    TimeObservationSource,
};
use crate::log;
use crate::oem_icons::ValidatedOemIcon;
use crate::{cprx_err, cprx_life};
use cprx_hap::store::{PairingStore, is_read_only_fs_error};
use cprx_hid::descriptors::DISPLAY_MAIN_UUID;
use cprx_hid::pulse::HidPulseQueue;
use cprx_hid::wake::WakeNotifier;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_iap2::control::LocationMask;
use cprx_media::mixer::AudioMixerHandle;
use cprx_media::rtp_audio::RtpAudioStreamHandle;
use cprx_media::screen::ScreenStreamHandle;
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
#[cfg(target_os = "linux")]
use cprx_rtsp::carplay_ctrl::CtrlInviteEvent;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::rtsp_wire::normalize_ip;
use cprx_rtsp::server::{ActiveSessionControl, WireModesState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type InfoCacheEntry = ((bool, String, String, String, u32), Arc<[u8]>);
type RouteGuidanceLogSig = (
    CarPlayRouteState,
    CarPlayManeuverType,
    Option<u16>,
    Option<i16>,
    Option<String>,
    Option<String>,
);
#[cfg(test)]
type LocationTxHook = Arc<dyn Fn(&[u8]) -> Result<(), &'static str> + Send + Sync>;

const ROUTE_GUIDANCE_INITIAL_RAW_FRAMES: u32 = 8;
const ROUTE_GUIDANCE_LOG_MIN_INTERVAL: Duration = Duration::from_secs(2);
const MAX_TRACKED_UNHANDLED_IAP2_MSGS: usize = 64;

#[derive(Debug, Default)]
pub(super) struct RouteGuidanceLogState {
    frames_seen: u32,
    last_logged_at: Option<Instant>,
    last_sig: Option<RouteGuidanceLogSig>,
    unhandled_msg_ids: Vec<u16>,
}

impl RouteGuidanceLogState {
    fn reset(&mut self) {
        self.frames_seen = 0;
        self.last_logged_at = None;
        self.last_sig = None;
        self.unhandled_msg_ids.clear();
    }

    /// Returns `(should_log, include_raw_summary)`:
    /// - First 8 frames of each session ALWAYS log including `raw=[...]`.
    /// - Subsequent frames log on state/maneuver/angle/road transition OR every `>= 2.0 s`.
    fn on_route_guidance(&mut self, now: Instant, sig: RouteGuidanceLogSig) -> (bool, bool) {
        self.frames_seen = self.frames_seen.saturating_add(1);
        let in_initial = self.frames_seen <= ROUTE_GUIDANCE_INITIAL_RAW_FRAMES;
        let changed = self.last_sig.as_ref() != Some(&sig);
        let periodic = self
            .last_logged_at
            .is_none_or(|t| now.saturating_duration_since(t) >= ROUTE_GUIDANCE_LOG_MIN_INTERVAL);
        if in_initial || changed || periodic {
            self.last_logged_at = Some(now);
            self.last_sig = Some(sig);
            (true, in_initial)
        } else {
            false_pair()
        }
    }

    fn on_cached_maneuver(&mut self) -> bool {
        if self.frames_seen < ROUTE_GUIDANCE_INITIAL_RAW_FRAMES {
            self.frames_seen = self.frames_seen.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn on_unhandled_msg(&mut self, msg_id: u16) -> bool {
        if self.unhandled_msg_ids.contains(&msg_id)
            || self.unhandled_msg_ids.len() >= MAX_TRACKED_UNHANDLED_IAP2_MSGS
        {
            return false;
        }
        self.unhandled_msg_ids.push(msg_id);
        true
    }
}

#[inline]
fn false_pair() -> (bool, bool) {
    (false, false)
}

pub const DEFAULT_PAIRING_MODE_TIMEOUT: Duration = Duration::from_secs(180);
/// Authorization window after a fresh Bluetooth iAP2 `AclConnected` / `WifiCredentialsSent`
/// during which `POST /pair-setup` (creating a new HAP pairing) is permitted over Wi-Fi.
/// Prevents forgotten phones lingering on the AP from silently re-pairing without Bluetooth!
pub const BT_HANDOFF_AUTH_WINDOW: Duration = Duration::from_secs(120);
/// Affinity window for an explicit `ConnectSession { bt_mac: Some(mac) }` or post-creds handoff
/// preventing a different phone lingering on Wi-Fi from hijacking the connect attempt (covers
/// human dwell time on iOS's first-time `"Use CarPlay?"` consent sheet).
pub const CONNECT_TARGET_WINDOW: Duration = Duration::from_secs(120);
/// Post-`WifiCredentialsSent` outbound BT paging pause for a phone that is NOT yet HAP-paired
/// (prevents `cprxd` from re-paging and tearing down BT ACL while iOS shows `"Use CarPlay?"`).
pub const POST_CREDS_PAUSE_UNPAIRED: Duration = Duration::from_secs(45);
/// Post-`WifiCredentialsSent` outbound BT paging pause for an already-HAP-paired phone.
pub const POST_CREDS_PAUSE_PAIRED: Duration = Duration::from_secs(20);
/// Connect watchdog restoring balanced radio priority if Wi-Fi CarPlay never opens after mDNS/RTSP.
const CONNECT_WATCHDOG_DUR: Duration = Duration::from_secs(8);
/// Post-`WifiCredentialsSent` connect watchdog restoring balanced radio priority if Wi-Fi CarPlay
/// never opens after Bluetooth bootstrap completes.
const POST_CREDS_CONNECT_WATCHDOG_DUR: Duration = Duration::from_secs(10);

/// Selects the post-`WifiCredentialsSent` BT paging pause duration:
/// `45 s` for first-time unpaired phones (protecting iOS's `"Use CarPlay?"` modal),
/// `20 s` for already-HAP-paired reconnects.
pub const fn post_creds_paging_pause_duration(is_hap_paired: bool) -> Duration {
    if is_hap_paired {
        POST_CREDS_PAUSE_PAIRED
    } else {
        POST_CREDS_PAUSE_UNPAIRED
    }
}

/// Deadline-driven timers serviced inside `cprx-control`'s existing `poll(2)` loop, replacing
/// polling watchdog and deferred-startup worker threads.
#[derive(Default)]
struct SessionTimers {
    coex_watchdog: Option<(u32, Instant)>,
    iap2_defer: Option<(u32, Instant)>,
}

impl SessionTimers {
    fn next_deadline(&self) -> Option<Instant> {
        match (self.coex_watchdog, self.iap2_defer) {
            (Some((_, a)), Some((_, b))) => Some(a.min(b)),
            (Some((_, a)), None) | (None, Some((_, a))) => Some(a),
            (None, None) => None,
        }
    }

    fn poll_timeout_ms(&self, now: Instant, base_ms: libc::c_int) -> Option<libc::c_int> {
        match self.next_deadline() {
            Some(deadline) if deadline <= now => None,
            Some(deadline) => {
                let rem_ms = deadline.saturating_duration_since(now).as_millis();
                Some(rem_ms.clamp(1, base_ms as u128) as libc::c_int)
            }
            None => Some(base_ms),
        }
    }

    fn take_due(&mut self, now: Instant) -> (Option<u32>, Option<u32>) {
        let coex = if self
            .coex_watchdog
            .is_some_and(|(_, deadline)| now >= deadline)
        {
            self.coex_watchdog.take().map(|(gen_id, _)| gen_id)
        } else {
            None
        };
        let iap2 = if self.iap2_defer.is_some_and(|(_, deadline)| now >= deadline) {
            self.iap2_defer.take().map(|(sess_gen, _)| sess_gen)
        } else {
            None
        };
        (coex, iap2)
    }
}

/// Outcome of coordinating Wi-Fi/BT radio handoff on `_carplay-ctrl._tcp` mDNS discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct MdnsCtrlHandoffAction {
    /// `true` when `mdns_ctrl_found` deferred `wifi_priority=true` and skipped duplicate
    /// ACL disconnect because Bluetooth bootstrap is actively finishing RFCOMM close / `LMP_DETACH`.
    pub deferred_for_post_creds_detach: bool,
    /// `Some(mac_opt)` when an async `disconnect_bt_acl_keep_cache(mac_opt)` was dispatched;
    /// `None` when skipped (deferred, throttled, BT disconnect disabled, or suppressed-peer guard).
    pub bt_acl_disconnect_dispatched: Option<Option<String>>,
}

fn wire_entity_str(v: u8) -> &'static str {
    match v {
        1 => "ctrl",
        2 => "acc",
        _ => "none",
    }
}

fn ipc_entity_str(e: Entity) -> &'static str {
    match e {
        Entity::Controller => "ctrl",
        Entity::Accessory => "acc",
    }
}

fn format_resource_transfer(tr: ResourceTransfer) -> String {
    let verb = match tr.transfer {
        ModeTransferType::Take => "take",
        ModeTransferType::Borrow => "borrow",
        ModeTransferType::Unborrow => "unborrow",
    };
    format!("{verb}:{}", ipc_entity_str(tr.entity))
}

/// Formats a compact single-line summary of inbound `WireModesState` ownership for `LIFE` logging.
pub(super) fn format_wire_modes_summary(m: &WireModesState) -> String {
    format!(
        "screen={}(perm={}) main_audio={}(perm={}) speech={}({}) call={} tbt={}",
        wire_entity_str(m.screen_entity),
        wire_entity_str(m.screen_permanent),
        wire_entity_str(m.main_audio_entity),
        wire_entity_str(m.main_audio_permanent),
        wire_entity_str(m.speech_entity),
        m.speech_mode,
        wire_entity_str(m.phone_call_entity),
        wire_entity_str(m.turn_by_turn_entity),
    )
}

/// Formats a compact single-line summary of an outbound host `ContinuityCommand::ChangeModes`.
pub(super) fn format_mode_change_request_summary(req: &ModeChangeRequest) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(s) = req.screen {
        parts.push(format!("screen={}", format_resource_transfer(s)));
    }
    if let Some(a) = req.main_audio {
        parts.push(format!("main_audio={}", format_resource_transfer(a)));
    }
    if let Some(sp) = req.speech {
        match sp {
            Some(s) => {
                let mode = match s.mode {
                    SpeechMode::Speaking => "speaking",
                    SpeechMode::Recognizing => "recognizing",
                };
                parts.push(format!("speech={}:{mode}", ipc_entity_str(s.entity)));
            }
            None => parts.push("speech=clear".to_string()),
        }
    }
    if let Some(call) = req.phone_call {
        let v = call.map(ipc_entity_str).unwrap_or("clear");
        parts.push(format!("call={v}"));
    }
    if let Some(tbt) = req.turn_by_turn {
        let v = tbt.map(ipc_entity_str).unwrap_or("clear");
        parts.push(format!("tbt={v}"));
    }
    if parts.is_empty() {
        "empty".to_string()
    } else {
        parts.join(" ")
    }
}

pub struct SharedRuntimeState {
    pub cfg: EnvConfig,
    #[allow(dead_code)]
    pub stop: Arc<AtomicBool>,
    pub wifi_mac_upper: Mutex<String>,
    pub wifi_bssid: Mutex<[u8; 6]>,
    pub bt_mac_upper: Mutex<String>,
    pub bt_mac_bytes: Mutex<[u8; 6]>,
    pub night_mode: AtomicBool,
    pub nav_gain_db: Mutex<f32>,
    pub nav_split: Mutex<(bool, bool)>,
    pub oem_label: Mutex<String>,
    pub oem_icons: Mutex<Vec<ValidatedOemIcon>>,
    pub oem_icons_gen: AtomicU32,
    pub info_cache: Mutex<Option<InfoCacheEntry>>,
    pub location_active: AtomicBool,
    pub location_mask: Mutex<LocationMask>,
    location_fwd: Mutex<LocationForwarder>,
    #[cfg(test)]
    pub(super) location_tx_hook: Mutex<Option<LocationTxHook>>,
    pub hid_wake: Option<Arc<WakeNotifier>>,
    pub hid_pulses: Arc<HidPulseQueue>,
    pub hid_session_reset: AtomicBool,
    hid_first_touch: AtomicBool,
    hid_first_knob: AtomicBool,
    hid_log_limits: Mutex<HidLogLimits>,
    pub screen_handle: Mutex<Option<ScreenStreamHandle>>,
    pub audio_mixer: Mutex<Option<AudioMixerHandle>>,
    pub audio_streams: Mutex<Vec<RtpAudioStreamHandle>>,
    pub session_ctl: ActiveSessionControl,
    #[cfg(test)]
    pub(super) mock_session_active: AtomicBool,
    #[cfg(test)]
    pub(super) mdns_boost_count: AtomicU32,
    pub session_gen: AtomicU32,
    pub continuity_out: ContinuityOutbox,
    pub store: Arc<Mutex<PairingStore>>,
    pub(super) last_bt_peer_mac: Mutex<Option<(String, Instant)>>,
    #[cfg(target_os = "linux")]
    pub mdns_ctl: Mutex<Option<cprx_rtsp::mdns::MdnsControl>>,
    pub ctrl_inviter: Mutex<Option<CarPlayCtrlInviter>>,
    /// Single-lock authoritative connection, pairing, call-hijack, and radio-priority policy.
    pub policy: Arc<ConnectionPolicy>,
    timers: Mutex<SessionTimers>,
    last_ctrl_bt_disc: Mutex<Option<Instant>>,
    last_detach_defer_log: Mutex<Option<Instant>>,
    active_session_peer: Mutex<Option<(String, IpAddr)>>,
    last_suppress_log: Mutex<Option<Instant>>,
    live_device_name: Mutex<Option<String>>,
    last_logged_modes: Mutex<Option<WireModesState>>,
    route_guidance_log: Mutex<RouteGuidanceLogState>,
    phone_time: Mutex<PhoneTimeTracker>,
    mfi_provider: Mutex<Option<Arc<dyn cprx_mfi::MfiProvider>>>,
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    pub bt_ctl: Mutex<Option<cprx_iap2::bluez::dbus_impl::BluezControl>>,
}

impl SharedRuntimeState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: EnvConfig,
        stop: Arc<AtomicBool>,
        wifi_mac_upper: String,
        wifi_bssid: [u8; 6],
        bt_mac_upper: String,
        bt_mac_bytes: [u8; 6],
        store: Arc<Mutex<PairingStore>>,
        session_ctl: ActiveSessionControl,
    ) -> Arc<Self> {
        let oem_label = cfg.oem_icon_label.clone();
        let init_nav_split = cfg.bose_nav_split;
        let init_audio_output_ready = !cfg.start_audio_output_unready;
        let hid_wake = match WakeNotifier::new() {
            Ok(w) => Some(Arc::new(w)),
            Err(e) => {
                cprx_err!("HID WakeNotifier init failed (falling back to poll): {e}");
                None
            }
        };
        let hid_pulses = Arc::new(HidPulseQueue::new(hid_wake.clone()));
        Arc::new(Self {
            cfg,
            stop,
            wifi_mac_upper: Mutex::new(wifi_mac_upper),
            wifi_bssid: Mutex::new(wifi_bssid),
            bt_mac_upper: Mutex::new(bt_mac_upper),
            bt_mac_bytes: Mutex::new(bt_mac_bytes),
            night_mode: AtomicBool::new(false),
            nav_gain_db: Mutex::new(0.0),
            nav_split: Mutex::new((init_nav_split, false)),
            oem_label: Mutex::new(oem_label),
            oem_icons: Mutex::new(Vec::new()),
            oem_icons_gen: AtomicU32::new(0),
            info_cache: Mutex::new(None),
            location_active: AtomicBool::new(false),
            location_mask: Mutex::new(LocationMask::default()),
            location_fwd: Mutex::new(LocationForwarder::default()),
            #[cfg(test)]
            location_tx_hook: Mutex::new(None),
            hid_wake,
            hid_pulses,
            hid_session_reset: AtomicBool::new(false),
            hid_first_touch: AtomicBool::new(false),
            hid_first_knob: AtomicBool::new(false),
            hid_log_limits: Mutex::new(HidLogLimits::default()),
            screen_handle: Mutex::new(None),
            audio_mixer: Mutex::new(None),
            audio_streams: Mutex::new(Vec::new()),
            session_ctl,
            #[cfg(test)]
            mock_session_active: AtomicBool::new(false),
            #[cfg(test)]
            mdns_boost_count: AtomicU32::new(0),
            session_gen: AtomicU32::new(0),
            continuity_out: ContinuityOutbox::new(),
            store,
            last_bt_peer_mac: Mutex::new(None),
            #[cfg(target_os = "linux")]
            mdns_ctl: Mutex::new(None),
            ctrl_inviter: Mutex::new(None),
            policy: Arc::new(ConnectionPolicy::new(init_audio_output_ready)),
            timers: Mutex::new(SessionTimers::default()),
            last_ctrl_bt_disc: Mutex::new(None),
            last_detach_defer_log: Mutex::new(None),
            active_session_peer: Mutex::new(None),
            last_suppress_log: Mutex::new(None),
            live_device_name: Mutex::new(None),
            last_logged_modes: Mutex::new(None),
            route_guidance_log: Mutex::new(RouteGuidanceLogState::default()),
            phone_time: Mutex::new(PhoneTimeTracker::default()),
            mfi_provider: Mutex::new(None),
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            bt_ctl: Mutex::new(None),
        })
    }

    pub fn set_mfi_provider(&self, mfi: Arc<dyn cprx_mfi::MfiProvider>) {
        if let Ok(mut g) = self.mfi_provider.lock() {
            *g = Some(mfi);
        }
    }

    /// Records an inbound `WireModesState` snapshot and returns `true` iff it represents a new
    /// session baseline or an actual mode transition (prevents duplicate `LIFE` log spam).
    pub(super) fn record_modes_transition(&self, modes: &WireModesState) -> bool {
        if let Ok(mut g) = self.last_logged_modes.lock() {
            if g.as_ref() == Some(modes) {
                return false;
            }
            *g = Some(modes.clone());
            true
        } else {
            false
        }
    }

    pub(super) fn clear_logged_modes(&self) {
        if let Ok(mut g) = self.last_logged_modes.lock() {
            *g = None;
        }
    }

    pub(super) fn reset_route_guidance_log(&self) {
        if let Ok(mut g) = self.route_guidance_log.lock() {
            g.reset();
        }
    }

    pub(super) fn should_log_route_guidance(
        &self,
        route_state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
        maneuver_raw_code: Option<u16>,
        junction_exit_angle_deg: Option<i16>,
        road_name: Option<&str>,
        current_road_name: Option<&str>,
    ) -> (bool, bool) {
        let sig = (
            route_state,
            maneuver,
            maneuver_raw_code,
            junction_exit_angle_deg,
            road_name.map(str::to_string),
            current_road_name.map(str::to_string),
        );
        self.route_guidance_log
            .lock()
            .map(|mut g| g.on_route_guidance(Instant::now(), sig))
            .unwrap_or((false, false))
    }

    pub(super) fn should_log_cached_route_maneuver(&self) -> bool {
        self.route_guidance_log
            .lock()
            .map(|mut g| g.on_cached_maneuver())
            .unwrap_or(false)
    }

    pub(super) fn should_log_unhandled_iap2_msg(&self, msg_id: u16) -> bool {
        self.route_guidance_log
            .lock()
            .map(|mut g| g.on_unhandled_msg(msg_id))
            .unwrap_or(false)
    }

    /// Lock-free fast-path retry to persist `mfi-cert.bin` once storage transitions from
    /// early-boot read-only (`EROFS`) to read-write. No-op once already persisted or cached.
    pub fn try_persist_mfi_cert_cache(&self) {
        let mfi = self.mfi_provider.lock().ok().and_then(|g| g.clone());
        if let Some(mfi) = mfi
            && mfi.try_persist_cert_cache()
        {
            cprx_life!("MFI_CERT_CACHE_SAVED", "path={:?}", self.cfg.mfi_cert_cache);
        }
    }

    /// Best-effort flush of deferred early-boot `EROFS` pairing store writes or legacy sidecar
    /// migration once persistent storage remounts read-write. Zero disk I/O when nothing pending.
    pub fn try_flush_pending_store(&self) {
        if let Ok(mut s) = self.store.lock() {
            match s.try_flush_pending() {
                Ok(true) => cprx_life!("PAIRING_STORE_FLUSHED", "path={:?}", s.path()),
                Ok(false) => {}
                Err(e) if is_read_only_fs_error(&e) => {}
                Err(e) => cprx_err!("PAIRING_STORE flush failed ({}): {e}", s.path().display()),
            }
        }
    }

    pub fn reset_hid_session_flags(&self) {
        self.hid_first_touch.store(false, Ordering::Release);
        self.hid_first_knob.store(false, Ordering::Release);
    }

    /// Synchronously cancels queued/in-flight synthetic HID pulses, flags `hid_session_reset` for
    /// worker-local touch/knob state, and immediately wakes the HID bridge thread via `eventfd`/pipe.
    pub fn mark_hid_session_reset(&self) {
        // Reset the pulse queue synchronously at the session boundary BEFORE setting
        // `hid_session_reset` so (a) stale pulses from the prior session cannot fire before the
        // worker wakes and (b) pulses enqueued for a newly connected session are never wiped by a
        // delayed worker-side reset.
        self.hid_pulses.reset();
        self.hid_session_reset.store(true, Ordering::Release);
        if let Some(ref w) = self.hid_wake {
            w.signal();
        }
    }

    /// Wakes all eventfd/pipe-blocked worker loops (`cprx-hid-dgram`, `cprx-control`,
    /// `cprx-alsa-mix`) immediately after `stop` is raised during shutdown.
    pub fn signal_shutdown_wakes(&self) {
        if let Some(ref w) = self.hid_wake {
            w.signal();
        }
        self.continuity_out.signal_wake();
        if let Some(m) = self.audio_mixer() {
            m.signal_wake();
        }
    }

    pub(super) fn arm_coex_watchdog(&self, gen_id: u32, dur: Duration) {
        // Lock order `timers -> policy` is strictly acyclic (`policy` is a leaf lock).
        // Checking `coex_gen()` under `timers` prevents a preempted older caller from
        // clobbering a newer generation's watchdog or resurrecting a cancelled one.
        let armed = self.timers.lock().is_ok_and(|mut t| {
            if self.policy.coex_gen() != gen_id {
                return false;
            }
            t.coex_watchdog = Some((gen_id, Instant::now() + dur));
            true
        });
        if armed {
            self.continuity_out.signal_wake();
        }
    }

    pub(super) fn cancel_coex_watchdog(&self) {
        if let Ok(mut t) = self.timers.lock() {
            t.coex_watchdog = None;
        }
    }

    pub(super) fn arm_iap2_defer(&self, sess_gen: u32, dur: Duration) {
        let armed = self.timers.lock().is_ok_and(|mut t| {
            if self.session_gen.load(Ordering::SeqCst) != sess_gen {
                return false;
            }
            t.iap2_defer = Some((sess_gen, Instant::now() + dur));
            true
        });
        if armed {
            self.continuity_out.signal_wake();
        }
    }

    pub(super) fn cancel_iap2_defer(&self) {
        if let Ok(mut t) = self.timers.lock() {
            t.iap2_defer = None;
        }
    }

    #[cfg(test)]
    pub(super) fn next_timer_deadline(&self) -> Option<Instant> {
        self.timers.lock().ok().and_then(|t| t.next_deadline())
    }

    /// Computes the `poll(2)` timeout in milliseconds capped to the earliest armed session timer
    /// deadline, or `None` if a deadline is already due and the loop should service timers immediately.
    pub(super) fn control_poll_timeout_ms(
        &self,
        now: Instant,
        has_wake: bool,
    ) -> Option<libc::c_int> {
        let base_ms: libc::c_int = if has_wake { 500 } else { 20 };
        self.timers
            .lock()
            .ok()
            .map_or(Some(base_ms), |t| t.poll_timeout_ms(now, base_ms))
    }

    pub(super) fn poll_session_timers(&self, now: Instant) {
        let (coex_due, iap2_due) = match self.timers.lock() {
            Ok(mut t) => t.take_due(now),
            Err(_) => return,
        };
        if let Some(my_gen) = coex_due
            && !self.stop.load(Ordering::SeqCst)
            && self
                .policy
                .restore_coex_if_gen(my_gen, "connect_watchdog", || self.is_session_active())
        {
            log::inc_coex_watchdog();
            self.emit_radio_priority(false);
        }
        if let Some(sess_gen) = iap2_due
            && !self.stop.load(Ordering::SeqCst)
            && self.session_gen.load(Ordering::SeqCst) == sess_gen
            && self.session_ctl.is_active()
        {
            self.session_ctl.start_wifi_iap2();
        }
    }

    /// Records the most recently active Bluetooth peer MAC so the subsequent HAP Pair-Verify
    /// can persist a 1:1 `bt_mac -> controller_id` mapping in unified `PairingStore`, AND arms
    /// the bounded BT handoff authorization window allowing `POST /pair-setup` for this phone.
    ///
    /// Defense-in-depth: if an explicit `TargetedConnect` is active for a *different* phone
    /// outside a pairing window, refuses to release the non-target phone or arm `pair-setup`.
    #[allow(dead_code)]
    pub fn record_bt_peer_mac(&self, peer_mac: &str) {
        let Some(norm) = normalize_mac(peer_mac) else {
            return;
        };
        let mapped_cid = self.lookup_controller_for_mac(&norm);
        if let Err(target_mac) =
            self.policy
                .on_bt_acl_connected(Instant::now(), &norm, mapped_cid.as_deref())
        {
            cprx_life!(
                "BT_PEER_MISMATCH_IGNORED",
                "peer_mac={norm} target_mac={target_mac} source=acl_connected"
            );
            return;
        }
        if let Ok(mut g) = self.last_bt_peer_mac.lock() {
            *g = Some((norm, Instant::now()));
        }
    }

    pub fn lookup_mac_for_controller(&self, controller_id: &str) -> Option<String> {
        let s = self.store.lock().ok()?;
        s.mac_for_controller(controller_id).map(ToOwned::to_owned)
    }

    pub fn lookup_controller_for_mac(&self, bt_mac: &str) -> Option<String> {
        let s = self.store.lock().ok()?;
        s.controller_for_mac(bt_mac).map(ToOwned::to_owned)
    }

    /// Returns `true` iff at least one paired controller in `PairingStore` is NOT currently
    /// suppressed (so displacing the sole paired phone via "Pair New Phone" leaves 0 eligible
    /// paired controllers until a fresh BT handoff arrives or the user explicitly reconnects it).
    pub fn has_eligible_paired_controllers(&self) -> bool {
        let cids = self
            .store
            .lock()
            .map(|s| s.controller_ids())
            .unwrap_or_default();
        self.policy.has_eligible_paired_controllers(&cids)
    }

    /// Returns `true` iff `POST /pair-setup` (creating a new HAP controller pairing) is authorized:
    /// requires an active fresh BT iAP2 handoff window and no active pairing/disconnect suppression.
    pub fn is_pair_setup_allowed(&self) -> bool {
        self.policy.is_pair_setup_allowed()
    }

    /// Returns `true` when `cprx-mdns` should actively advertise `_airplay._tcp` and browse for
    /// `_carplay-ctrl._tcp` peers: requires idle session, no global suppression, no pre-ACC
    /// active-call deferral, AND either at least one unsuppressed paired HAP controller or an
    /// active fresh BT iAP2 handoff window.
    #[allow(dead_code)]
    pub fn can_advertise_mdns(&self) -> bool {
        !self.session_ctl.is_active()
            && !self.policy.is_autoconnect_suppressed()
            && !self.policy.is_call_hijack_deferred()
            && (self.has_eligible_paired_controllers() || self.policy.is_pair_setup_allowed())
    }

    /// Returns `true` when `CarPlayCtrlInviter` MUST suppress outbound `/ctrl-int/1/connect`
    /// invitations (pairing/disconnect suppression, pre-ACC active-call deferral, or zero eligible
    /// paired controllers without a fresh BT handoff).
    #[allow(dead_code)]
    pub fn should_suppress_ctrl_invite(&self) -> bool {
        self.policy.is_autoconnect_suppressed()
            || self.policy.is_call_hijack_deferred()
            || (!self.has_eligible_paired_controllers() && !self.policy.is_pair_setup_allowed())
    }

    pub fn record_active_session_peer(&self, controller_id: &str, peer_ip: IpAddr) {
        if let Ok(mut g) = self.active_session_peer.lock() {
            *g = Some((controller_id.to_string(), normalize_ip(peer_ip)));
        }
    }

    pub fn active_session_peer(&self) -> Option<(String, IpAddr)> {
        self.active_session_peer.lock().ok().and_then(|g| g.clone())
    }

    /// Returns `(peer_ip, bt_mac)` for the active verified CarPlay session peer (head-unit-agnostic
    /// metadata surfaced in `SESSION_CONNECTED` and `ContinuityEvent::SessionState` so hosts can
    /// inspect active peer identity or clean up idle displaced Wi-Fi stations).
    pub fn active_session_peer_meta(&self) -> (Option<String>, Option<String>) {
        match self.active_session_peer() {
            Some((cid, ip)) => (Some(ip.to_string()), self.lookup_mac_for_controller(&cid)),
            None => (None, None),
        }
    }

    pub fn clear_active_session_peer(&self) {
        if let Ok(mut g) = self.active_session_peer.lock() {
            *g = None;
        }
    }

    #[cfg(test)]
    pub fn record_peer_disconnected(
        &self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        self.policy
            .record_peer_disconnected(bt_mac, controller_id, peer_ip);
    }

    #[cfg(test)]
    pub fn begin_targeted_connect(&self, norm_bt_mac: &str, mapped_cid: Option<&str>) {
        let _ =
            self.policy
                .begin_connect(Instant::now(), Some(norm_bt_mac), mapped_cid, &self.stop);
    }

    pub fn is_peer_ip_suppressed(&self, peer_ip: IpAddr) -> bool {
        self.policy.is_peer_ip_suppressed(peer_ip)
    }

    #[allow(dead_code)]
    pub fn has_suppressed_peers(&self) -> bool {
        self.policy.has_suppressed_peers()
    }

    #[allow(dead_code)]
    pub fn active_connect_target_bt_mac(&self) -> Option<String> {
        self.policy.active_connect_target_bt_mac()
    }

    /// Returns `true` iff `_carplay-ctrl._tcp` peer `peer` is permitted to trigger Wi-Fi coex
    /// transition and outbound `/ctrl-int/1/connect` invitation.
    #[allow(dead_code)]
    pub fn should_invite_mdns_peer(&self, peer: &CarPlayCtrlPeer) -> bool {
        let paired_cids = self
            .store
            .lock()
            .map(|s| s.controller_ids())
            .unwrap_or_default();
        self.policy
            .should_invite_mdns_peer(peer, &paired_cids, self.session_ctl.is_active())
    }

    /// Returns `true` when pre-auth RTSP radio switches (`bt_coex_state=0`, `pause_bt_paging`)
    /// MUST be deferred until `on_pair_verify_ok`.
    pub fn should_defer_preauth_rtsp_radio_switch(&self) -> bool {
        self.policy.should_defer_preauth_rtsp_radio_switch()
    }

    /// Validates a HAP Pair-Verify authenticated `controller_id` from `peer_ip` before M4 is sent.
    /// Rejects explicitly disconnected/forgotten controllers or non-target phones during a targeted
    /// `ConnectSession`, recording `peer_ip` as suppressed and restoring BT coex + paging if idle.
    pub fn should_allow_verified_controller(&self, controller_id: &str, peer_ip: IpAddr) -> bool {
        let norm_ip = normalize_ip(peer_ip);
        let mapped_mac = self.lookup_mac_for_controller(controller_id);
        if let Err(rej) = self.policy.should_allow_verified_controller(
            controller_id,
            mapped_mac.as_deref(),
            peer_ip,
        ) {
            cprx_life!(
                "PEER_RECONNECT_REJECTED",
                "controller_id={controller_id} peer_ip={norm_ip} mapped_mac={mapped_mac:?} target_mac={:?} mismatch_target={} suppressed_cid={} suppressed_mac={}",
                rej.target_mac,
                rej.mismatch_target,
                rej.suppressed_cid,
                rej.suppressed_mac
            );
            if !self.session_ctl.is_active() {
                self.restore_bt_coex("peer_suppressed");
                self.clear_bt_paging_pause();
            }
            return false;
        }
        true
    }

    /// Associates a HAP-verified `controller_id` with its Bluetooth peer MAC inside unified
    /// `PairingStore`.
    ///
    /// Uses a fresh (`<= 120 s`) BT ACL/iAP2 peer MAC when available, falling back to cached
    /// `last_bt_mac` ONLY when neither `controller_id` nor that cached MAC is already mapped
    /// to another phone (preventing cross-phone misattribution in multi-phone households).
    pub fn associate_verified_controller(&self, controller_id: &str) {
        let fresh_bt = self
            .last_bt_peer_mac
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .and_then(|(mac, ts)| (ts.elapsed() <= Duration::from_secs(120)).then_some(mac));

        let Ok(mut store) = self.store.lock() else {
            return;
        };
        let target_mac = if let Some(mac) = fresh_bt {
            Some(mac)
        } else if store.mac_for_controller(controller_id).is_none() {
            store
                .last_bt_mac()
                .filter(|mac| store.controller_for_mac(mac).is_none())
                .map(ToOwned::to_owned)
        } else {
            None
        };

        if let Some(mac) = target_mac {
            match store.associate_controller_mac(&mac, controller_id) {
                Ok(true) => cprx_life!(
                    "BT_CONTROLLER_MAP",
                    "action=upsert bt_mac={mac} controller_id={controller_id}"
                ),
                Ok(false) => {}
                Err(e) if is_read_only_fs_error(&e) => {}
                Err(e) => cprx_err!(
                    "BT_CONTROLLER_MAP save failed ({}): {e}",
                    store.path().display()
                ),
            }
        }
    }

    pub fn mark_screen_expect_teardown(&self) {
        if let Ok(g) = self.screen_handle.lock()
            && let Some(ref h) = *g
        {
            h.mark_expect_teardown();
        }
    }

    pub fn log_hid_drop_no_session(&self, kind: &str) {
        let suppressed = {
            let Ok(mut g) = self.hid_log_limits.lock() else {
                return;
            };
            if g.last_drop_no_session
                .is_some_and(|t| t.elapsed() < HID_WARN_LOG_INTERVAL)
            {
                g.suppressed_drops = g.suppressed_drops.saturating_add(1);
                return;
            }
            g.last_drop_no_session = Some(Instant::now());
            std::mem::take(&mut g.suppressed_drops)
        };
        cprx_life!("HID_DROP_NO_SESSION", "kind={kind} suppressed={suppressed}");
    }

    pub fn log_hid_parse_error(&self, raw: &[u8]) {
        let suppressed = {
            let Ok(mut g) = self.hid_log_limits.lock() else {
                return;
            };
            if g.last_parse_err
                .is_some_and(|t| t.elapsed() < HID_WARN_LOG_INTERVAL)
            {
                g.suppressed_parse_errs = g.suppressed_parse_errs.saturating_add(1);
                return;
            }
            g.last_parse_err = Some(Instant::now());
            std::mem::take(&mut g.suppressed_parse_errs)
        };
        let preview: String = raw
            .iter()
            .take(48)
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        cprx_life!(
            "HID_PARSE_ERR",
            "len={} preview={preview:?} suppressed={suppressed}",
            raw.len()
        );
    }

    #[allow(dead_code)]
    pub fn update_wifi_iface(&self, mac_upper: String, bssid: [u8; 6]) {
        if let Ok(mut g) = self.wifi_mac_upper.lock() {
            *g = mac_upper;
        }
        if let Ok(mut g) = self.wifi_bssid.lock() {
            *g = bssid;
        }
        if let Ok(mut c) = self.info_cache.lock() {
            *c = None;
        }
    }

    #[allow(dead_code)]
    pub fn update_bt_adapter_mac(&self, mac_upper: String, bytes: [u8; 6]) {
        if let Ok(mut g) = self.bt_mac_upper.lock() {
            *g = mac_upper;
        }
        if let Ok(mut g) = self.bt_mac_bytes.lock() {
            *g = bytes;
        }
        if let Ok(mut c) = self.info_cache.lock() {
            *c = None;
        }
    }

    pub fn boost_mdns_discovery(&self) {
        #[cfg(test)]
        self.mdns_boost_count.fetch_add(1, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.boost_discovery();
        }
    }

    pub fn send_mdns_goodbye(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.send_goodbye();
        }
    }

    pub fn clear_mdns_peer_cache(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_peer_cache();
        }
    }

    #[allow(dead_code)]
    pub fn set_ctrl_inviter(&self, inviter: CarPlayCtrlInviter) {
        if let Ok(mut g) = self.ctrl_inviter.lock() {
            *g = Some(inviter);
        }
    }

    pub fn clear_ctrl_inviter_peers(&self) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.clear_peers();
        }
    }

    pub fn pause_ctrl_inviter(&self, dur: Duration) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.pause_for(dur);
        }
    }

    pub fn clear_ctrl_inviter_pause(&self) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.clear_pause();
        }
    }

    pub fn pause_bt_paging(&self, dur: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.pause_paging_for(dur);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = dur;
    }

    pub fn pause_bt_paging_post_creds(&self, peer_mac: Option<&str>, dur: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.pause_paging_for_post_creds(peer_mac, dur);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = (peer_mac, dur);
    }

    pub fn clear_bt_paging_pause(&self) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_paging_pause();
        }
    }

    #[allow(dead_code)]
    pub fn disconnect_bt_acl_keep_cache(&self, peer_mac: Option<String>) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if self.cfg.bt_disable_on_iap2
            && let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.request_disconnect(peer_mac, false);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = peer_mac;
    }

    /// Returns `true` while a `post_wifi_creds` Bluetooth RFCOMM-close / ACL `LMP_DETACH`
    /// bootstrap teardown is actively finishing sequentially on `cprx-iap2-bt`.
    pub fn is_bt_bootstrap_in_flight(&self) -> bool {
        self.policy.is_bt_bootstrap_in_flight()
    }

    /// Touches the head-unit-agnostic `<run_dir>/carplay-incoming` wake hint file
    /// (best-effort, symlink-safe) so external video decoders can prewarm ~1.5 s ahead of
    /// `SCREEN_SETUP` without impacting idle no-phone boot latency.
    pub fn touch_carplay_incoming(&self) {
        let p = self.cfg.run_dir.join("carplay-incoming");
        if std::fs::symlink_metadata(&p).is_ok() {
            return;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let _ = opts.open(&p);
    }

    /// Removes `<run_dir>/carplay-incoming` when CarPlay disconnects or shuts down.
    pub fn clear_carplay_incoming(&self) {
        let _ = std::fs::remove_file(self.cfg.run_dir.join("carplay-incoming"));
    }

    fn emit_radio_priority(&self, wifi_priority: bool) {
        self.continuity_out
            .push(ContinuityEvent::RadioPriority { wifi_priority });
    }

    pub fn initial_control_events(&self) -> Vec<ContinuityEvent> {
        self.initial_control_events_inner(self.session_ctl.is_active())
    }

    pub fn reset_location_forwarder(&self) {
        if let Ok(mut g) = self.location_fwd.lock() {
            g.reset_session();
        }
    }

    fn dispatch_location_csm(&self, csm_bytes: &[u8]) -> Result<(), &'static str> {
        #[cfg(test)]
        if let Ok(g) = self.location_tx_hook.lock()
            && let Some(ref hook) = *g
        {
            return hook(csm_bytes);
        }
        self.session_ctl.send_wifi_iap2_csm(csm_bytes)
    }

    fn forward_nmea_batch(&self, source: &str, batch: cprx_iap2::nmea::NmeaBatchResult) {
        let now = Instant::now();
        if batch.rejected > 0 {
            let log_suppressed = self
                .location_fwd
                .lock()
                .ok()
                .and_then(|mut g| g.take_parse_err_log(now));
            if let Some(suppressed) = log_suppressed {
                cprx_err!(
                    "LOCATION_TX_ERR: source={source} reason=invalid_nmea rejected={} suppressed={suppressed}",
                    batch.rejected
                );
            }
        }
        if batch.forward.is_empty() {
            return;
        }
        let due = match self.location_fwd.lock() {
            Ok(g) => g.select_due(now, batch.forward),
            Err(_) => return,
        };
        if due.is_empty() {
            return;
        }
        let wire_sentences: Vec<String> = due.iter().map(|n| n.wire.clone()).collect();
        let csm =
            cprx_iap2::control::Iap2ControlSession::encode_location_information(&wire_sentences);
        match self.dispatch_location_csm(&csm) {
            Ok(()) => {
                let first = self
                    .location_fwd
                    .lock()
                    .map(|mut g| g.mark_sent(now, &due))
                    .unwrap_or(false);
                if first {
                    let kinds = format_nmea_kinds(&due);
                    cprx_life!(
                        "LOCATION_TX_ACTIVE",
                        "source={source} sentences={} kinds={kinds}",
                        due.len()
                    );
                }
            }
            Err(reason) => {
                let log_suppressed = self
                    .location_fwd
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take_tx_err_log(now));
                if let Some(suppressed) = log_suppressed {
                    cprx_err!(
                        "LOCATION_TX_ERR: source={source} reason={reason} suppressed={suppressed}"
                    );
                }
            }
        }
    }

    /// Validates, `$GN -> $GP`-normalizes, mask-filters, rate-limits (`<= 2 Hz` per kind), and
    /// forwards NMEA-0183 sentences from `ContinuityCommand::SendLocation` onto Wi-Fi iAP2
    /// `LocationInformation` (`0xFFFB`). Fails closed silently when `!location_active`.
    pub fn forward_nmea_sentences(&self, source: &str, sentences: &[String]) {
        if !self.location_active.load(Ordering::Acquire) {
            return;
        }
        let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
        let batch = cprx_iap2::nmea::parse_and_filter_nmea_batch(
            sentences.iter().map(String::as_str),
            mask,
        );
        self.forward_nmea_batch(source, batch);
    }

    /// Validates, `$GN -> $GP`-normalizes, mask-filters, rate-limits (`<= 2 Hz` per kind), and
    /// forwards a raw `/run/cprxd/gps.sock` NMEA-0183 datagram onto Wi-Fi iAP2
    /// `LocationInformation` (`0xFFFB`). Fails closed silently when `!location_active`.
    pub fn handle_gps_datagram(&self, raw: &[u8]) {
        if !self.location_active.load(Ordering::Acquire) {
            return;
        }
        let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
        let batch = cprx_iap2::nmea::parse_nmea_datagram(raw, mask).unwrap_or(
            cprx_iap2::nmea::NmeaBatchResult {
                forward: Vec::new(),
                ignored_valid: 0,
                rejected: 1,
            },
        );
        self.forward_nmea_batch("gps_sock", batch);
    }

    fn initial_control_events_inner(&self, session_active: bool) -> Vec<ContinuityEvent> {
        let mut evs = vec![ContinuityEvent::RadioPriority {
            wifi_priority: self.policy.is_wifi_priority(),
        }];
        if session_active {
            let device_name = self.live_device_name.lock().ok().and_then(|g| g.clone());
            let (peer_ip, bt_mac) = self.active_session_peer_meta();
            evs.push(ContinuityEvent::SessionState {
                connected: true,
                device_name,
                wireless: true,
                peer_ip,
                bt_mac,
            });
            if self.location_active.load(Ordering::Acquire) {
                let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
                evs.push(ContinuityEvent::LocationControl {
                    active: true,
                    mask: crate::ipc::NmeaSentenceMask {
                        gpgga: mask.gpgga,
                        gprmc: mask.gprmc,
                        gpvtg: false,
                        gphdt: mask.gphdt,
                    },
                });
            }
            if let Ok(pt) = self.phone_time.lock() {
                evs.extend(pt.replay_events());
            }
        }
        evs
    }

    /// Records a normalized wall-clock observation for one transport source and broadcasts it
    /// over `control.sock`. Never sets `CLOCK_REALTIME` or arbitrates across sources.
    #[allow(dead_code)]
    pub fn record_phone_time(&self, sample: PhoneTimeSample) {
        let evt = match self.phone_time.lock() {
            Ok(mut pt) => pt.record(sample),
            Err(_) => sample.to_event(),
        };
        cprx_life!(
            "PHONE_TIME",
            "source={:?} valid=true utc_ms={} utc_offset_min={:?} dst_offset_min={:?} uncertainty_ms={:?}",
            sample.source,
            sample.utc_ms,
            sample.utc_offset_min,
            sample.dst_offset_min,
            sample.uncertainty_ms
        );
        self.continuity_out.push(evt);
    }

    /// Invalidates a single phone-time source (e.g. RTCP TimeSync loss) and emits `valid: false`
    /// only if that source had previously reported a valid observation.
    #[allow(dead_code)]
    pub fn invalidate_phone_time_source(&self, source: TimeObservationSource) {
        let now_ms = log::mono_ms();
        let maybe_evt = self
            .phone_time
            .lock()
            .ok()
            .and_then(|mut pt| pt.invalidate_source(source, now_ms));
        if let Some(evt) = maybe_evt {
            cprx_life!("PHONE_TIME", "source={:?} valid=false", source);
            self.continuity_out.push(evt);
        }
    }

    /// Invalidates all active phone-time sources on CarPlay session teardown so downstream hosts
    /// never hold stale phone-time state after disconnect.
    pub fn clear_phone_time_on_session_end(&self) {
        let now_ms = log::mono_ms();
        let evs = self
            .phone_time
            .lock()
            .map(|mut pt| pt.invalidate_all(now_ms))
            .unwrap_or_default();
        for evt in evs {
            if let ContinuityEvent::TimeObservation { source, .. } = evt {
                cprx_life!(
                    "PHONE_TIME",
                    "source={:?} valid=false reason=session_ended",
                    source
                );
            }
            self.continuity_out.push(evt);
        }
    }

    /// Dumps the bounded 64 KiB flight recorder ring + counters to stderr, and when `emit_ipc` is
    /// true also publishes a bounded `ContinuityEvent::DiagDump` on `control.sock`.
    pub fn dump_diag(&self, emit_ipc: bool) {
        let (live_trims, live_xruns) = self
            .audio_mixer()
            .map(|m| {
                (
                    m.trim_count().min(u64::from(u32::MAX)) as u32,
                    m.xrun_count(),
                )
            })
            .unwrap_or((0, 0));
        log::dump_flight_recorder_to_stderr(live_trims, live_xruns);
        if emit_ipc {
            let snap = log::snapshot_diag(live_trims, live_xruns);
            self.continuity_out.push(ContinuityEvent::DiagDump {
                uptime_ms: snap.uptime_ms,
                errors: snap.errors,
                audio_trims: snap.audio_trims,
                alsa_xruns: snap.alsa_xruns,
                coex_watchdogs: snap.coex_watchdogs,
                sessions_connected: snap.sessions_connected,
                ring_bytes: snap.ring_bytes,
                truncated: snap.truncated,
                lines: snap.lines,
            });
        }
    }

    /// Always restores balanced Wi-Fi/BT coex (`wifi_priority=false`) and cancels any pending
    /// handoff or connect watchdog. Safe to call from any lifecycle exit or shutdown path.
    pub fn restore_bt_coex(&self, reason: &str) {
        let restored = self.policy.restore_coex_unconditional(reason);
        // Cancel AFTER `policy` advances `coex_gen` so a preempted older `arm_coex_watchdog`
        // either gets cleared here or sees the newer `coex_gen` and declines to arm.
        self.cancel_coex_watchdog();
        if restored {
            self.emit_radio_priority(false);
        }
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace).
    #[allow(dead_code)]
    pub fn set_bt_pairing_window(&self, active: bool) {
        let transition = self.policy.set_adapter_pairing(active, &self.stop);
        if active {
            self.cancel_coex_watchdog();
        }
        if let Some(wifi_priority) = transition {
            self.emit_radio_priority(wifi_priority);
        }
    }

    fn resolve_idle_bt_peer_mac(&self) -> Option<String> {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
            && let Some(mac) = ctl.resolve_peer_mac(None)
        {
            return Some(mac);
        }
        self.last_bt_peer_mac
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(m, _)| m.clone()))
            .or_else(|| {
                self.store
                    .lock()
                    .ok()
                    .and_then(|s| s.last_bt_mac().map(ToOwned::to_owned))
            })
    }

    /// Enters or exits explicit pairing mode (`SetPairingMode`) with a bounded safety `timeout`:
    /// - On `active == true`: disconnects any live CarPlay session, holds off incoming Wi-Fi RTSP /
    ///   mDNS / BT reconnects from already-paired phones for `timeout`, clears cached `_carplay-ctrl`
    ///   peers, sends an mDNS goodbye, and restores balanced radio coex.
    /// - On `active == false`: releases the bounded pairing hold and resumes discovery if idle and
    ///   no pre-existing indefinite `user_disconnected` hold is active.
    pub fn set_pairing_mode_for(&self, active: bool, timeout: Duration) {
        if active {
            cprx_life!(
                "SET_PAIRING_MODE",
                "active=true timeout_s={} pairing_mode=true: suppressing CarPlay auto-reconnect",
                timeout.as_secs()
            );
            // Record any currently active CarPlay peer as displaced BEFORE tearing down the
            // session so a premature `SetPairingMode(false)` (e.g. right after bare SSP Bonded=true)
            // cannot re-invite the old phone over mDNS and slam `BT_COEX: state=0` mid-SDP!
            let (displaced, displaced_mac) =
                if let Some((active_cid, active_ip)) = self.active_session_peer() {
                    let mapped_mac = self.lookup_mac_for_controller(&active_cid);
                    (
                        Some(DisplacedPeer {
                            bt_mac: mapped_mac.clone(),
                            controller_id: Some(active_cid),
                            peer_ip: Some(active_ip),
                            persist_after_pairing_exit: true,
                        }),
                        mapped_mac,
                    )
                } else if let Some(idle_mac) = self.resolve_idle_bt_peer_mac() {
                    (
                        Some(DisplacedPeer {
                            bt_mac: Some(idle_mac.clone()),
                            controller_id: None,
                            peer_ip: None,
                            persist_after_pairing_exit: false,
                        }),
                        Some(idle_mac),
                    )
                } else {
                    (None, None)
                };
            let transition = self.policy.enter_pairing_mode(
                Instant::now(),
                timeout,
                displaced,
                self.session_ctl.is_active(),
                &self.stop,
            );
            self.cancel_coex_watchdog();
            if let Some(wifi_priority) = transition {
                self.emit_radio_priority(wifi_priority);
            }
            self.clear_ctrl_inviter_peers();
            self.send_mdns_goodbye();
            self.session_ctl.disconnect_active();
            self.clear_carplay_incoming();
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = self.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.defer_paging(Duration::from_millis(500));
                ctl.request_disconnect(displaced_mac, false);
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = displaced_mac;
        } else {
            cprx_life!("SET_PAIRING_MODE", "active=false");
            if let Some(wifi_priority) = self.policy.exit_pairing_mode(&self.stop) {
                self.emit_radio_priority(wifi_priority);
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = self.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.resume_after_pairing_exit();
            }
            if !self.policy.is_autoconnect_suppressed() {
                self.clear_ctrl_inviter_pause();
                #[cfg(target_os = "linux")]
                if self.can_advertise_mdns() && !self.has_suppressed_peers() {
                    self.boost_mdns_discovery();
                }
            }
        }
    }

    /// Emits a rate-limited (`>= 1 s`) `LIFE` telemetry line whenever an incoming RTSP/mDNS
    /// CarPlay auto-reconnect is refused during pairing mode or explicit user disconnect.
    pub fn log_reconnect_suppressed(&self, source: &str, peer: &str) {
        let should_log = self
            .last_suppress_log
            .lock()
            .map(|mut g| {
                let allow = g.is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
                if allow {
                    *g = Some(Instant::now());
                }
                allow
            })
            .unwrap_or(true);
        if should_log {
            if self.policy.is_bt_pairing() {
                cprx_life!(
                    "PAIRING_MODE_SUPPRESS",
                    "pairing_mode=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else if self.policy.is_call_hijack_deferred() {
                cprx_life!(
                    "CALL_HIJACK_DEFER",
                    "audio_output_ready=false bt_call_active=true: deferring CarPlay connect source={source} peer={peer}"
                );
            } else if self.policy.is_user_disconnected() {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "user_disconnected=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "policy=peer_or_unpaired: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            }
        }
    }

    #[cfg(test)]
    pub fn is_user_disconnected(&self) -> bool {
        self.policy.is_user_disconnected()
    }

    #[cfg(test)]
    pub fn is_audio_output_ready(&self) -> bool {
        self.policy.is_audio_output_ready()
    }

    #[cfg(test)]
    pub fn is_bt_call_active(&self) -> bool {
        self.policy.is_bt_call_active()
    }

    /// Returns `true` when vehicle speakers/audio output are not ready (`!audio_output_ready`)
    /// AND Bluetooth iAP2 reported an active phone call (`bt_call_active`), deferring CarPlay
    /// Wi-Fi handoff (`ctrl_invite` / mDNS / incoming RTSP).
    pub fn is_call_hijack_deferred(&self) -> bool {
        self.policy.is_call_hijack_deferred()
    }

    fn handle_call_hijack_transition(&self, tr: CallHijackTransition, reason: &str) {
        match tr.edge {
            CallHijackEdge::Deferred => {
                cprx_life!(
                    "CALL_HIJACK_DEFER",
                    "reason={reason} audio_output_ready={} bt_call_active={}",
                    tr.audio_ready,
                    tr.bt_call_active
                );
            }
            CallHijackEdge::Released => {
                cprx_life!(
                    "CALL_HIJACK_RELEASED",
                    "reason={reason} audio_output_ready={} bt_call_active={}",
                    tr.audio_ready,
                    tr.bt_call_active
                );
                if !self.is_session_active() && !self.policy.is_autoconnect_suppressed() {
                    self.clear_ctrl_inviter_pause();
                    self.boost_mdns_discovery();
                }
            }
            CallHijackEdge::Unchanged => {}
        }
    }

    /// Updates `audio_output_ready` from `ContinuityCommand::SetAudioOutputReady`.
    /// Immediately releases any deferred `ctrl_invite` / mDNS discovery when transitioning to ready.
    pub fn set_audio_output_ready(&self, ready: bool) {
        let tr = self.policy.set_audio_output_ready(ready);
        if tr.audio_ready_changed {
            cprx_life!(
                "AUDIO_OUTPUT_READY",
                "ready={} bt_call_active={}",
                tr.audio_ready,
                tr.bt_call_active
            );
        }
        self.handle_call_hijack_transition(tr, "audio_output_ready");
    }

    /// Updates Bluetooth iAP2 active-call state (`0x4155 CallStateUpdate`).
    #[allow(dead_code)]
    pub fn set_bt_call_active(&self, active: bool) {
        let tr = self.policy.set_bt_call_active(active);
        self.handle_call_hijack_transition(
            tr,
            if active {
                "bt_call_active"
            } else {
                "bt_call_ended"
            },
        );
    }

    #[allow(dead_code)]
    pub fn clear_bt_call_active(&self) {
        self.policy.clear_bt_call_active();
    }

    /// Handles sequential Bluetooth bootstrap completion (`BtStatusEvent::BtBootstrapComplete`):
    /// atomically clears BT active-call state, consumes pending bootstrap generation, transitions
    /// `wifi_priority=true`, re-boosts mDNS into the clear 2.4 GHz radio, and arms the 10 s
    /// connect watchdog on `cprx-control`.
    #[allow(dead_code)]
    pub fn on_bt_bootstrap_complete(&self, wifi_creds_sent: bool) {
        let out = self
            .policy
            .on_bt_bootstrap_complete(wifi_creds_sent, &self.stop, || self.is_session_active());
        self.handle_call_hijack_transition(out.call_transition, "bt_rfcomm_closed");
        if out.coex_transitioned_to_true {
            self.emit_radio_priority(true);
        }
        if let Some(my_gen) = out.watchdog_gen {
            if !self.is_session_active() && !self.policy.is_autoconnect_suppressed() {
                self.boost_mdns_discovery();
            }
            self.arm_coex_watchdog(my_gen, POST_CREDS_CONNECT_WATCHDOG_DUR);
        }
    }

    /// Returns `true` when `_carplay-ctrl` auto-invites, incoming RTSP auto-reconnects, and
    /// `bt_coex_state=0` must be suppressed.
    pub fn is_mdns_autoconnect_suppressed(&self) -> bool {
        self.policy.is_autoconnect_suppressed()
    }

    #[cfg(test)]
    pub fn clear_mdns_autoconnect_suppression(&self) {
        self.policy.set_user_disconnected(false);
    }

    /// Coordinates Wi-Fi/BT radio handoff when mDNS discovers a `_carplay-ctrl._tcp` peer.
    #[allow(dead_code)]
    pub fn prepare_mdns_ctrl_handoff(
        self: &Arc<Self>,
        peer: &CarPlayCtrlPeer,
    ) -> MdnsCtrlHandoffAction {
        self.pause_bt_paging(Duration::from_secs(6));
        if self.is_bt_bootstrap_in_flight() {
            let should_log = self
                .last_detach_defer_log
                .lock()
                .map(|mut g| {
                    let allow = g.is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
                    if allow {
                        *g = Some(Instant::now());
                    }
                    allow
                })
                .unwrap_or(true);
            if should_log {
                let safe_peer: String = peer
                    .instance
                    .chars()
                    .take(64)
                    .map(|c| if c.is_ascii_graphic() { c } else { '.' })
                    .collect();
                cprx_life!(
                    "MDNS_CTRL_BT_HANDOFF_DEFERRED",
                    "peer={safe_peer} reason=post_wifi_creds_detach_in_flight"
                );
            }
            return MdnsCtrlHandoffAction {
                deferred_for_post_creds_detach: true,
                bt_acl_disconnect_dispatched: None,
            };
        }
        self.enter_wifi_coex_off("mdns_ctrl_found");
        let mut bt_acl_disconnect_dispatched = None;
        if self.cfg.bt_disable_on_iap2 {
            let disc_mac = peer
                .bt_id
                .as_deref()
                .and_then(normalize_mac)
                .or_else(|| self.active_connect_target_bt_mac());
            if disc_mac.is_some() || !self.has_suppressed_peers() {
                let should_disc = self
                    .last_ctrl_bt_disc
                    .lock()
                    .map(|mut last| {
                        let allow = last.is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                        if allow {
                            *last = Some(Instant::now());
                        }
                        allow
                    })
                    .unwrap_or(false);
                if should_disc {
                    self.disconnect_bt_acl_keep_cache(disc_mac.clone());
                    bt_acl_disconnect_dispatched = Some(disc_mac);
                }
            }
        }
        MdnsCtrlHandoffAction {
            deferred_for_post_creds_detach: false,
            bt_acl_disconnect_dispatched,
        }
    }

    /// Immediately sets `wifi_priority=true` (if not already set), emits `RadioPriority`, and arms
    /// an 8 s connect watchdog deadline on `cprx-control`. Defers cleanly while Bluetooth bootstrap
    /// is finishing `LMP_DETACH`.
    pub fn enter_wifi_coex_off(self: &Arc<Self>, reason: &str) {
        match self
            .policy
            .enter_coex_off_if_needed(reason, &self.stop, || self.session_ctl.is_active())
        {
            CoexEnterOutcome::DeferredForBootstrap => {
                cprx_life!(
                    "BT_COEX_DEFERRED",
                    "reason={reason} detail=post_wifi_creds_detach_in_flight"
                );
            }
            CoexEnterOutcome::Unchanged => {}
            CoexEnterOutcome::Entered { watchdog_gen } => {
                self.emit_radio_priority(true);
                if let Some(my_gen) = watchdog_gen {
                    self.arm_coex_watchdog(my_gen, CONNECT_WATCHDOG_DUR);
                }
            }
        }
    }

    fn is_session_active(&self) -> bool {
        #[cfg(test)]
        if self.mock_session_active.load(Ordering::Acquire) {
            return true;
        }
        self.session_ctl.is_active()
    }

    /// Applies `wifi_priority=true` for `my_gen` immediately after Bluetooth bootstrap finishes.
    #[cfg(test)]
    pub(crate) fn apply_post_creds_coex_off(&self, my_gen: u32) -> bool {
        let (run_wd, transitioned) =
            self.policy
                .apply_post_creds_coex_off(my_gen, &self.stop, || self.is_session_active());
        if transitioned {
            self.emit_radio_priority(true);
        }
        run_wd
    }

    /// Completes the post-`WifiCredentialsSent` transition to `wifi_priority=true` and re-boosts
    /// mDNS discovery into the now-clear wireless radio when idle.
    #[cfg(test)]
    pub(crate) fn finish_post_creds_coex_off(&self, my_gen: u32) -> bool {
        if !self.apply_post_creds_coex_off(my_gen) {
            return false;
        }
        if !self.is_session_active() && !self.policy.is_autoconnect_suppressed() {
            self.boost_mdns_discovery();
        }
        true
    }

    /// Starts the sequential post-`WifiCredentialsSent` handoff without spawning a coordination
    /// thread: validates multi-phone target affinity, pauses outbound BT paging, clears pairing /
    /// autoconnect suppression, boosts mDNS, and arms `pending_bootstrap_gen` under `policy`.
    #[allow(dead_code)]
    pub fn begin_post_creds_handoff(&self, peer_mac: Option<String>) -> Option<u32> {
        let norm_mac = peer_mac.as_deref().and_then(normalize_mac);
        let mapped_cid = norm_mac
            .as_deref()
            .and_then(|m| self.lookup_controller_for_mac(m));
        let my_gen = match self.policy.begin_post_creds_handoff(
            Instant::now(),
            norm_mac.as_deref(),
            mapped_cid.as_deref(),
        ) {
            Ok(gen_id) => gen_id,
            Err(target_mac) => {
                if let Some(ref m) = norm_mac {
                    cprx_life!(
                        "BT_PEER_MISMATCH_IGNORED",
                        "peer_mac={m} target_mac={target_mac} source=wifi_creds_sent"
                    );
                }
                return None;
            }
        };
        let is_hap_paired = mapped_cid.is_some();
        let pause_dur = post_creds_paging_pause_duration(is_hap_paired);
        self.pause_bt_paging_post_creds(norm_mac.as_deref(), pause_dur);
        self.boost_mdns_discovery();
        Some(my_gen)
    }

    pub fn set_audio_mixer(&self, mixer: AudioMixerHandle) {
        if let Ok(gain_db) = self.nav_gain_db.lock()
            && *gain_db != 0.0
        {
            mixer.set_nav_gain_db(*gain_db);
        }
        if let Ok(split) = self.nav_split.lock() {
            mixer.set_nav_split(split.0, split.1);
        }
        if let Ok(mut g) = self.audio_mixer.lock() {
            *g = Some(mixer);
        }
    }

    pub fn audio_mixer(&self) -> Option<AudioMixerHandle> {
        self.audio_mixer.lock().ok().and_then(|g| g.clone())
    }

    pub fn request_keyframe(&self) {
        if let Ok(g) = self.screen_handle.lock()
            && let Some(ref h) = *g
        {
            h.request_sps_pps_prepend();
        }
        if let Some(tx) = self.session_ctl.event_sender()
            && !tx.send_force_keyframe(DISPLAY_MAIN_UUID)
        {
            cprx_err!("REQUEST_KEYFRAME_DROP: reverse event channel closed");
        }
    }

    pub fn handle_continuity_command(self: &Arc<Self>, cmd: ContinuityCommand) {
        continuity::handle_continuity_command(self, cmd);
    }

    #[cfg(target_os = "linux")]
    pub fn log_ctrl_invite_event(ev: CtrlInviteEvent, invite_logged: &AtomicBool) {
        match ev {
            CtrlInviteEvent::Invited {
                peer,
                addr,
                dev_id,
                status,
                accepted,
            } => {
                if accepted && !invite_logged.swap(true, Ordering::Relaxed) {
                    log::emit_boot_stage("ctrl_invite_ok", None);
                }
                cprx_life!(
                    "CARPLAY_CTRL_INVITE",
                    "peer={peer} addr={addr} dev_id={dev_id} status={status:?}"
                );
            }
            CtrlInviteEvent::Error { peer, addr, error } => {
                if let Some(addr) = addr {
                    cprx_err!("CARPLAY_CTRL_INVITE_ERR: peer={peer} addr={addr} err={error}");
                } else {
                    cprx_err!("CARPLAY_CTRL_INVITE_ERR: peer={peer} err={error}");
                }
            }
            CtrlInviteEvent::StalePortEvicted { peer, port } => {
                cprx_life!(
                    "CARPLAY_CTRL_STALE_PORT",
                    "peer={peer} port={port} action=evict_and_refresh_mdns"
                );
            }
        }
    }
}
