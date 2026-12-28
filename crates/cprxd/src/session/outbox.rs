// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe outbound Continuity event queue backed by a pollable wakeup notifier.

use crate::cprx_err;
use crate::ipc::ContinuityEvent;
use cprx_hid::wake::WakeNotifier;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Thread-safe outbound Continuity event queue flushed by the event-driven Control IPC thread.
#[derive(Clone)]
pub struct ContinuityOutbox {
    queue: Arc<Mutex<VecDeque<ContinuityEvent>>>,
    wake: Option<Arc<WakeNotifier>>,
}

impl Default for ContinuityOutbox {
    fn default() -> Self {
        Self::new()
    }
}

impl ContinuityOutbox {
    pub fn new() -> Self {
        let wake = match WakeNotifier::new() {
            Ok(w) => Some(Arc::new(w)),
            Err(e) => {
                cprx_err!("ContinuityOutbox WakeNotifier init failed (falling back to poll): {e}");
                None
            }
        };
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            wake,
        }
    }

    pub fn push(&self, evt: ContinuityEvent) {
        if let Ok(mut q) = self.queue.lock() {
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(evt);
        }
        if let Some(ref w) = self.wake {
            w.signal();
        }
    }

    pub fn drain_all(&self) -> Vec<ContinuityEvent> {
        self.queue
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.lock().map(|q| q.is_empty()).unwrap_or(true)
    }

    pub fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        self.wake.clone()
    }

    pub fn signal_wake(&self) {
        if let Some(ref w) = self.wake {
            w.signal();
        }
    }
}
