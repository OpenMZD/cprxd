// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure logical Wi-Fi/BT radio priority state machine (`RadioCoexState`), owned directly inside
//! [`super::policy::ConnectionPolicy`] so pairing state and radio priority never split-brain.

use crate::cprx_life;
use std::sync::atomic::{AtomicBool, Ordering};

/// Logical Wi-Fi/BT radio priority state (hardware TDM policy is delegated to the host
/// supervisor via `ContinuityEvent::RadioPriority` on `control.sock`).
///
/// Embedded directly inside `ConnectionPolicy`'s single mutex so `wifi_priority`, `gen_id`,
/// `session_live`, `pending_bootstrap_gen`, and pairing windows share ONE lock with zero
/// duplicate flags and zero TOCTOU windows.
#[derive(Debug, Default)]
pub(super) struct RadioCoexState {
    wifi_priority: bool,
    gen_id: u32,
    session_live: bool,
    pending_bootstrap_gen: Option<u32>,
}

impl RadioCoexState {
    pub(super) fn current_gen(&self) -> u32 {
        self.gen_id
    }

    pub(super) fn is_wifi_priority(&self) -> bool {
        self.wifi_priority
    }

    pub(super) fn is_bootstrap_in_flight(&self) -> bool {
        self.pending_bootstrap_gen.is_some()
    }

    #[cfg(test)]
    pub(super) fn clear_pending_bootstrap(&mut self) {
        self.pending_bootstrap_gen = None;
    }

    pub(super) fn take_pending_bootstrap(&mut self) -> Option<u32> {
        self.pending_bootstrap_gen.take()
    }

    /// Allocates a new handoff generation and marks BT bootstrap teardown as in flight.
    pub(super) fn begin_bootstrap_handoff(&mut self) -> u32 {
        self.gen_id = self.gen_id.wrapping_add(1);
        self.pending_bootstrap_gen = Some(self.gen_id);
        self.gen_id
    }

    /// Applies a pairing-window transition:
    /// - Entering pairing (`entering == true`): cancels pending bootstrap, bumps `gen_id`, and
    ///   restores balanced coex (`wifi_priority=false`).
    /// - Leaving pairing (`!pairing_active`): re-applies `wifi_priority=true` ONLY when a CarPlay
    ///   session is still live and daemon shutdown is not active.
    pub(super) fn on_pairing_changed(
        &mut self,
        pairing_active: bool,
        entering: bool,
        stop: &AtomicBool,
    ) -> Option<bool> {
        if entering {
            self.pending_bootstrap_gen = None;
            self.gen_id = self.gen_id.wrapping_add(1);
            if self.wifi_priority {
                self.wifi_priority = false;
                cprx_life!(
                    "BT_COEX",
                    "state=1 wifi_priority=false reason=bt_pairing mode=delegated"
                );
                return Some(false);
            }
            return None;
        }
        if !pairing_active
            && self.session_live
            && !self.wifi_priority
            && !stop.load(Ordering::SeqCst)
        {
            self.wifi_priority = true;
            cprx_life!(
                "BT_COEX",
                "state=0 wifi_priority=true reason=bt_pairing_end mode=delegated"
            );
            return Some(true);
        }
        None
    }

    /// Sets `wifi_priority=true` under `expected_gen`. Returns `(run_watchdog, transitioned)`:
    /// - `run_watchdog == true` whenever `wifi_priority` is now `true` under `expected_gen` AND
    ///   no RTSP session is installed yet (`!is_active()`).
    /// - `transitioned == true` ONLY on an actual `false -> true` edge (triggers `RadioPriority`).
    pub(super) fn set_off_for_handoff(
        &mut self,
        expected_gen: u32,
        reason: &str,
        pairing_active: bool,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (bool, bool) {
        if stop.load(Ordering::SeqCst)
            || pairing_active
            || self.pending_bootstrap_gen.is_some()
            || self.gen_id != expected_gen
        {
            return (false, false);
        }
        let active = is_active();
        if self.wifi_priority {
            return (!active, false);
        }
        self.wifi_priority = true;
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason={reason} mode=delegated"
        );
        (!active, true)
    }

    /// Immediately sets `wifi_priority=true` ONLY on an actual `false -> true` transition (never
    /// disturbing an active connect watchdog if already `true`, and never while a BT pairing window
    /// is open). Returns `(watchdog_gen_opt, transitioned_to_true)`.
    pub(super) fn enter_off_if_needed(
        &mut self,
        reason: &str,
        pairing_active: bool,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (Option<u32>, bool) {
        if stop.load(Ordering::SeqCst) || pairing_active || self.wifi_priority {
            return (None, false);
        }
        self.wifi_priority = true;
        self.gen_id = self.gen_id.wrapping_add(1);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason={reason} mode=delegated"
        );
        let wd_gen = if is_active() { None } else { Some(self.gen_id) };
        (wd_gen, true)
    }

    /// Atomically supersedes every pending connect watchdog and ensures `wifi_priority=true` for a
    /// live CarPlay session. Returns `true` if logical state transitioned `false -> true`.
    pub(super) fn enter_session_live(&mut self, pairing_active: bool, stop: &AtomicBool) -> bool {
        self.session_live = true;
        self.gen_id = self.gen_id.wrapping_add(1);
        if stop.load(Ordering::SeqCst) || pairing_active || self.wifi_priority {
            return false;
        }
        self.wifi_priority = true;
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason=session_live mode=delegated"
        );
        true
    }

    /// Restores `wifi_priority=false` ONLY if `expected_gen` is still current AND no CarPlay
    /// session is active.
    pub(super) fn restore_if_gen(
        &mut self,
        expected_gen: u32,
        reason: &str,
        is_active: impl FnOnce() -> bool,
    ) -> bool {
        if self.gen_id != expected_gen || is_active() {
            return false;
        }
        if self.wifi_priority {
            self.wifi_priority = false;
            self.gen_id = self.gen_id.wrapping_add(1);
            cprx_life!(
                "BT_COEX",
                "state=1 wifi_priority=false reason={reason} mode=delegated"
            );
            true
        } else {
            false
        }
    }

    /// Unconditionally cancels all pending watchdogs and bootstrap handoffs, restoring
    /// `wifi_priority=false` if set.
    pub(super) fn restore_unconditional(&mut self, reason: &str) -> bool {
        self.pending_bootstrap_gen = None;
        self.session_live = false;
        self.gen_id = self.gen_id.wrapping_add(1);
        if self.wifi_priority {
            self.wifi_priority = false;
            cprx_life!(
                "BT_COEX",
                "state=1 wifi_priority=false reason={reason} mode=delegated"
            );
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_coex_prevents_orphaned_watchdog_and_overlapping_handoff_races() {
        let stop = AtomicBool::new(false);
        let mut coex = RadioCoexState::default();

        let (g1_opt, t1) = coex.enter_off_if_needed("mdns_ctrl_found", false, &stop, || false);
        let g1 = g1_opt.expect("false->true transition must return watchdog gen");
        assert!(t1);
        assert!(coex.is_wifi_priority());

        // Second enter_off_if_needed while already active must NOT disturb g1.
        assert_eq!(
            coex.enter_off_if_needed("rtsp_accept", false, &stop, || false),
            (None, false)
        );
        assert_eq!(coex.current_gen(), g1);

        // Overlapping post-creds handoff allocates g2, blocks until bootstrap completes, then arms wd.
        let g2 = coex.begin_bootstrap_handoff();
        assert_ne!(g1, g2);
        assert!(coex.is_bootstrap_in_flight());
        assert_eq!(
            coex.set_off_for_handoff(g2, "too_early", false, &stop, || false),
            (false, false)
        );
        assert_eq!(coex.take_pending_bootstrap(), Some(g2));
        assert_eq!(
            coex.set_off_for_handoff(g2, "post_wifi_creds", false, &stop, || false),
            (true, false)
        );
        assert!(!coex.restore_if_gen(g1, "stale_wd", || false));
        assert!(coex.is_wifi_priority());
        assert!(coex.restore_if_gen(g2, "connect_watchdog", || false));
        assert!(!coex.is_wifi_priority());

        // Active authenticated RTSP session transitions wifi_priority with run_wd=false.
        let g_act = coex.begin_bootstrap_handoff();
        assert_eq!(coex.take_pending_bootstrap(), Some(g_act));
        assert_eq!(
            coex.set_off_for_handoff(g_act, "post_wifi_creds", false, &stop, || true),
            (false, true)
        );
        assert!(coex.is_wifi_priority());
        assert!(coex.restore_unconditional("test_active_end"));
        assert!(!coex.is_wifi_priority());
    }

    #[test]
    fn radio_coex_honors_session_live_pairing_and_shutdown_invariants() {
        let stop = AtomicBool::new(false);
        let mut coex = RadioCoexState::default();

        let (g3_opt, t3) = coex.enter_off_if_needed("rtsp_accept", false, &stop, || false);
        let g3 = g3_opt.expect("must transition false->true");
        assert!(t3);
        assert!(!coex.restore_if_gen(g3, "connect_watchdog", || true));
        assert!(coex.is_wifi_priority());
        assert!(!coex.enter_session_live(false, &stop));
        assert!(!coex.restore_if_gen(g3, "connect_watchdog", || false));
        assert!(coex.is_wifi_priority());

        // Live session + pairing window restores balanced coex and re-applies on exit.
        assert_eq!(coex.on_pairing_changed(true, true, &stop), Some(false));
        assert!(!coex.is_wifi_priority());
        assert_eq!(
            coex.enter_off_if_needed("mdns_during_pair", true, &stop, || false),
            (None, false)
        );
        assert_eq!(coex.on_pairing_changed(false, false, &stop), Some(true));
        assert!(coex.is_wifi_priority());

        // Shutdown sets stop=true BEFORE restore_unconditional; subsequent set_off is blocked.
        stop.store(true, Ordering::SeqCst);
        assert!(coex.restore_unconditional("shutdown"));
        assert!(!coex.is_wifi_priority());
        assert_eq!(
            coex.enter_off_if_needed("late_mdns", false, &stop, || false),
            (None, false)
        );
        assert!(!coex.enter_session_live(false, &stop));
        assert!(!coex.is_wifi_priority());
    }
}
