// SPDX-License-Identifier: GPL-3.0-or-later
//! Background-initialized, non-poisoning single-flight lazy recovery [`MfiProvider`].

use crate::{MfiChipInfo, MfiError, MfiProvider};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Default minimum interval between lazy recovery attempts after a startup/recovery failure.
/// Long enough that back-to-back calls within one failed handshake (`chip_info` + `sign_challenge`
/// or `certificate_der`) share the cached error without hammering the bus, yet short enough that a
/// CarPlay session connecting shortly after early-boot I2C recovery succeeds on the first try.
pub const DEFAULT_LAZY_RETRY_COOLDOWN: Duration = Duration::from_millis(500);

type LazyInitFn = dyn Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync;
type LazyDoneFn = dyn Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync;

struct LazyInitState {
    in_flight: bool,
    attempt_gen: u32,
    last_error: Option<String>,
    last_attempt_at: Option<Instant>,
}

struct InFlightGuard<'a> {
    state: &'a (Mutex<LazyInitState>, Condvar),
    disarmed: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let (lock, cv) = self.state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            st.in_flight = false;
            st.attempt_gen = st.attempt_gen.wrapping_add(1);
            st.last_attempt_at = Some(Instant::now());
            if st.last_error.is_none() {
                st.last_error = Some("MFi initialization aborted".to_string());
            }
            cv.notify_all();
        }
    }
}

/// Background-initialized MFi provider that hides the ~325 ms GPIO wake + I2C cert read
/// off the cold-boot critical path while transparently blocking callers only if MFi is
/// actually needed before initialization completes.
///
/// Once initialization succeeds, the provider is stored permanently in a lock-free `OnceLock`.
/// If background startup fails transiently (e.g. early-boot `EAGAIN` on `/dev/i2c-2`), the
/// provider is **not** permanently poisoned: subsequent session calls perform single-flight,
/// cooldown-bounded lazy re-initialization until MFi succeeds.
pub struct LazyMfiProvider {
    ready: Arc<OnceLock<Arc<dyn MfiProvider>>>,
    state: Arc<(Mutex<LazyInitState>, Condvar)>,
    init_fn: Arc<LazyInitFn>,
    on_done: Arc<LazyDoneFn>,
    retry_cooldown: Duration,
}

impl LazyMfiProvider {
    pub fn spawn<FInit, FDone>(init_fn: FInit, on_done: FDone) -> Arc<Self>
    where
        FInit: Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync + 'static,
        FDone: Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync + 'static,
    {
        Self::spawn_with_cooldown(init_fn, on_done, DEFAULT_LAZY_RETRY_COOLDOWN)
    }

    pub fn spawn_with_cooldown<FInit, FDone>(
        init_fn: FInit,
        on_done: FDone,
        retry_cooldown: Duration,
    ) -> Arc<Self>
    where
        FInit: Fn() -> Result<Arc<dyn MfiProvider>, String> + Send + Sync + 'static,
        FDone: Fn(&Result<Arc<dyn MfiProvider>, String>) + Send + Sync + 'static,
    {
        let provider = Arc::new(Self {
            ready: Arc::new(OnceLock::new()),
            state: Arc::new((
                Mutex::new(LazyInitState {
                    in_flight: true,
                    attempt_gen: 0,
                    last_error: None,
                    last_attempt_at: None,
                }),
                Condvar::new(),
            )),
            init_fn: Arc::new(init_fn),
            on_done: Arc::new(on_done),
            retry_cooldown,
        });

        let bg = Arc::clone(&provider);
        if let Err(e) = thread::Builder::new()
            .name("cprx-mfi-init".into())
            .spawn(move || bg.run_attempt())
        {
            let err_msg = format!("spawn cprx-mfi-init failed: {e}");
            let res: Result<Arc<dyn MfiProvider>, String> = Err(err_msg.clone());
            (provider.on_done)(&res);
            let (lock, cv) = &*provider.state;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            st.in_flight = false;
            st.last_error = Some(err_msg);
            // Leave `last_attempt_at = None` so the first caller can immediately initialize inline.
            st.last_attempt_at = None;
            cv.notify_all();
        }

        provider
    }

    fn run_attempt(&self) {
        let mut guard = InFlightGuard {
            state: &self.state,
            disarmed: false,
        };
        let res = (self.init_fn)();
        if let Ok(ref p) = res {
            let _ = self.ready.set(Arc::clone(p));
        }
        (self.on_done)(&res);

        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.in_flight = false;
        st.attempt_gen = st.attempt_gen.wrapping_add(1);
        st.last_attempt_at = Some(Instant::now());
        st.last_error = res.err();
        guard.disarmed = true;
        cv.notify_all();
    }

    fn ensure_ready(&self) -> Result<&Arc<dyn MfiProvider>, String> {
        if let Some(p) = self.ready.get() {
            return Ok(p);
        }

        let (lock, cv) = &*self.state;
        let should_run = {
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(p) = self.ready.get() {
                return Ok(p);
            }
            if st.in_flight {
                let observed_gen = st.attempt_gen;
                while st.in_flight {
                    st = cv.wait(st).unwrap_or_else(|p| p.into_inner());
                }
                if let Some(p) = self.ready.get() {
                    return Ok(p);
                }
                if st.attempt_gen != observed_gen {
                    return Err(st
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "MFi initialization failed".to_string()));
                }
            }
            if let Some(last) = st.last_attempt_at
                && last.elapsed() < self.retry_cooldown
            {
                return Err(st
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "MFi initialization failed".to_string()));
            }
            st.in_flight = true;
            true
        };

        if should_run {
            self.run_attempt();
        }

        if let Some(p) = self.ready.get() {
            Ok(p)
        } else {
            let st = lock.lock().unwrap_or_else(|p| p.into_inner());
            Err(st
                .last_error
                .clone()
                .unwrap_or_else(|| "MFi initialization failed".to_string()))
        }
    }
}

impl MfiProvider for LazyMfiProvider {
    fn chip_info(&self) -> MfiChipInfo {
        match self.ensure_ready() {
            Ok(p) => p.chip_info(),
            Err(_) => MfiChipInfo {
                device_version: 0,
                firmware_version: 0,
                proto_major: 0,
                proto_minor: 0,
                device_id: 0,
                cert_len: 0,
            },
        }
    }

    fn certificate_der(&self) -> &[u8] {
        match self.ensure_ready() {
            Ok(p) => p.certificate_der(),
            Err(_) => &[],
        }
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        match self.ensure_ready() {
            Ok(p) => p.sign_challenge(challenge),
            Err(msg) => Err(MfiError::Io(msg)),
        }
    }

    fn try_persist_cert_cache(&self) -> bool {
        // Non-blocking: only persist if MFi startup has already finished cleanly.
        self.ready.get().is_some_and(|p| p.try_persist_cert_cache())
    }
}
