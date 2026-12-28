// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared STOP-START I2C retry, bus-busy backoff, and register re-select state machine.

use crate::{MfiBus, MfiError};
use std::io;
use std::thread;
use std::time::Duration;

const MAX_NACK_RETRIES: usize = 150;
const NACK_RETRY_SLEEP: Duration = Duration::from_millis(1);
pub(crate) const SELECT_TO_READ_DELAY: Duration = Duration::from_micros(500);
const READ_RESELECT_AFTER_NACKS: usize = 4;
pub(crate) const MAX_REG_SLEEP_BUDGET: Duration = Duration::from_millis(600);

fn is_bus_busy_err(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ResourceBusy
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        err.raw_os_error(),
        Some(code) if code == libc::EAGAIN || code == libc::EBUSY || code == libc::ETIMEDOUT
    ) {
        return true;
    }
    #[cfg(not(target_os = "linux"))]
    if matches!(err.raw_os_error(), Some(11 | 16 | 110)) {
        return true;
    }
    false
}

/// Computes the next retry delay for a failed I2C transaction:
/// - Normal CP 2.0C sleep NACK (`ENXIO`/`EREMOTEIO`/`EIO`): fast `1 ms` sleep.
/// - Bus-busy / arbitration loss (`EAGAIN`/`EBUSY`/`ETIMEDOUT`):
///   stepped backoff `2 ms -> 5 ms -> 10 ms` so we do not saturate a recovering bus.
fn retry_delay_for_err(err: &io::Error, busy_streak: &mut usize) -> Duration {
    if is_bus_busy_err(err) {
        *busy_streak = busy_streak.saturating_add(1);
        match *busy_streak {
            1..=2 => Duration::from_millis(2),
            3..=6 => Duration::from_millis(5),
            _ => Duration::from_millis(10),
        }
    } else {
        *busy_streak = 0;
        NACK_RETRY_SLEEP
    }
}

/// Low-level single-message STOP-START I2C transport (real Linux `I2C_RDWR` or deterministic mock).
pub(crate) trait RawI2cTransport: Send {
    fn xfer_write(&mut self, buf: &mut [u8]) -> io::Result<()>;
    fn xfer_read(&mut self, buf: &mut [u8]) -> io::Result<()>;
    fn sleep(&mut self, dur: Duration) {
        thread::sleep(dur);
    }
    fn sign_wait(&self, dur: Duration) {
        thread::sleep(dur);
    }
}

/// Shared STOP-START retry, bus-busy backoff, and register re-select state machine over any
/// [`RawI2cTransport`]. Used directly by [`crate::linux::LinuxMfiI2c`] and unit-tested deterministically.
pub(crate) struct RetryingI2cBus<T: RawI2cTransport> {
    pub(crate) raw: T,
}

impl<T: RawI2cTransport> RetryingI2cBus<T> {
    pub(crate) fn new(raw: T) -> Self {
        Self { raw }
    }
}

impl<T: RawI2cTransport> MfiBus for RetryingI2cBus<T> {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        let mut payload = Vec::with_capacity(1 + data.len());
        payload.push(reg);
        payload.extend_from_slice(data);

        let mut busy_streak: usize = 0;
        let mut slept = Duration::ZERO;
        let mut attempts: usize = 0;
        let mut last_err;

        loop {
            attempts += 1;
            match self.raw.xfer_write(&mut payload) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let delay = retry_delay_for_err(&e, &mut busy_streak);
                    last_err = e;
                    let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(slept);
                    if attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
                        break;
                    }
                    let sleep_for = delay.min(remaining);
                    self.raw.sleep(sleep_for);
                    slept = slept.saturating_add(sleep_for);
                }
            }
        }

        Err(MfiError::Io(format!(
            "write reg 0x{reg:02x} failed after {attempts} attempts ({} ms): {last_err}",
            slept.as_millis()
        )))
    }

    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
        let mut need_select = true;
        let mut read_nacks_since_select: usize = 0;
        let mut busy_streak: usize = 0;
        let mut slept = Duration::ZERO;
        let mut attempts: usize = 0;
        let mut last_stage;
        let mut last_err;

        loop {
            attempts += 1;
            if need_select {
                last_stage = "select";
                let mut reg_b = [reg];
                match self.raw.xfer_write(&mut reg_b) {
                    Ok(()) => {
                        need_select = false;
                        read_nacks_since_select = 0;
                        // MFi 2.0C needs ~500 us turnaround after register select to ACK on try #1
                        self.raw.sleep(SELECT_TO_READ_DELAY);
                    }
                    Err(e) => {
                        let delay = retry_delay_for_err(&e, &mut busy_streak);
                        last_err = e;
                        let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(slept);
                        if attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
                            break;
                        }
                        let sleep_for = delay.min(remaining);
                        self.raw.sleep(sleep_for);
                        slept = slept.saturating_add(sleep_for);
                        continue;
                    }
                }
            }

            last_stage = "read";
            match self.raw.xfer_read(buf) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let busy = is_bus_busy_err(&e);
                    let delay = retry_delay_for_err(&e, &mut busy_streak);
                    last_err = e;
                    if busy {
                        // On EAGAIN/EBUSY/ETIMEDOUT (bus busy or arbitration loss), re-select `reg`
                        // before retrying I2C_M_RD so CP 2.0C's register pointer is never stale.
                        need_select = true;
                    } else {
                        read_nacks_since_select += 1;
                        if read_nacks_since_select >= READ_RESELECT_AFTER_NACKS {
                            need_select = true;
                        }
                    }
                    let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(slept);
                    if attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
                        break;
                    }
                    let sleep_for = delay.min(remaining);
                    self.raw.sleep(sleep_for);
                    slept = slept.saturating_add(sleep_for);
                }
            }
        }

        Err(MfiError::Io(format!(
            "{last_stage} reg 0x{reg:02x} failed after {attempts} attempts ({} ms): {last_err}",
            slept.as_millis()
        )))
    }

    fn sign_wait(&self, dur: Duration) {
        self.raw.sign_wait(dur);
    }
}
