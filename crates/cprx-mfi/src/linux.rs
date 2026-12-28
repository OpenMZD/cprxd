// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux `/dev/i2c-*` `I2C_RDWR` ioctl transport and sysfs GPIO wake pulse for MFi 2.0C.

use crate::i2c::{RawI2cTransport, RetryingI2cBus};
use crate::{
    CachedMfi, MAX_OPEN_INIT_ATTEMPTS, MFI_I2C_ADDR, MfiBus, MfiError,
    open_cached_with_retries_and_cert_cache,
};
use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::thread;
use std::time::Duration;

const I2C_RDWR: libc::c_ulong = 0x0707;
const I2C_M_RD: u16 = 0x0001;

#[repr(C)]
struct I2cMsg {
    addr: u16,
    flags: u16,
    len: u16,
    buf: *mut u8,
}

#[repr(C)]
struct I2cRdwr {
    msgs: *mut I2cMsg,
    nmsgs: u32,
}

struct LinuxRawI2c {
    file: std::fs::File,
    addr: u16,
}

impl LinuxRawI2c {
    fn xfer_one(&self, flags: u16, buf: &mut [u8]) -> io::Result<()> {
        let mut msg = I2cMsg {
            addr: self.addr,
            flags,
            len: buf.len() as u16,
            buf: buf.as_mut_ptr(),
        };
        let mut rdwr = I2cRdwr {
            msgs: &mut msg,
            nmsgs: 1,
        };
        // SAFETY: `self.file` is an open Linux i2c-dev fd, `&mut rdwr` points to a valid
        // `i2c_rdwr_ioctl_data` whose single `i2c_msg` references the live `buf` slice of `len` bytes.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), I2C_RDWR as _, &mut rdwr) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl RawI2cTransport for LinuxRawI2c {
    fn xfer_write(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.xfer_one(0, buf)
    }

    fn xfer_read(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.xfer_one(I2C_M_RD, buf)
    }
}

pub struct LinuxMfiI2c {
    inner: RetryingI2cBus<LinuxRawI2c>,
}

impl LinuxMfiI2c {
    /// Exact `GPIO1_IO16` wake pulse: LOW 30 ms -> HIGH 35 ms.
    pub fn wake_gpio_pulse(gpio: u32) {
        let _ = std::fs::write("/sys/class/gpio/export", format!("{gpio}\n"));
        let base = format!("/sys/class/gpio/gpio{gpio}");
        let _ = std::fs::write(format!("{base}/direction"), "out\n");
        let _ = std::fs::write(format!("{base}/value"), "0\n");
        thread::sleep(Duration::from_millis(30));
        let _ = std::fs::write(format!("{base}/value"), "1\n");
        thread::sleep(Duration::from_millis(35));
    }

    pub fn open(dev: &str, addr: u16) -> Result<Self, MfiError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev)
            .map_err(|e| MfiError::Io(format!("open {dev}: {e}")))?;
        Ok(Self {
            inner: RetryingI2cBus::new(LinuxRawI2c { file, addr }),
        })
    }

    /// Opens MFi 2.0C, pulsing `GPIO1_IO16` first if wake is enabled, and returns a
    /// boot-once cached provider. Retries up to [`MAX_OPEN_INIT_ATTEMPTS`] times with a
    /// fresh wake pulse on transient boot/bus failures (zero extra delay when try #1 wins).
    pub fn open_cached(dev: &str, wake_gpio: Option<u32>) -> Result<CachedMfi<Self>, MfiError> {
        Self::open_cached_with_cert_cache(dev, wake_gpio, None)
    }

    /// Variant of [`Self::open_cached`] with optional verified disk-cached factory DER cert
    /// (cuts steady-state cold-boot `mfi_ready` from ~348 ms down to ~75–85 ms).
    pub fn open_cached_with_cert_cache(
        dev: &str,
        wake_gpio: Option<u32>,
        cert_cache_path: Option<&Path>,
    ) -> Result<CachedMfi<Self>, MfiError> {
        open_cached_with_retries_and_cert_cache(
            MAX_OPEN_INIT_ATTEMPTS,
            cert_cache_path,
            |_| {
                if let Some(gpio) = wake_gpio {
                    Self::wake_gpio_pulse(gpio);
                }
            },
            |_| Self::open(dev, MFI_I2C_ADDR),
            thread::sleep,
        )
    }
}

impl MfiBus for LinuxMfiI2c {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        self.inner.write_reg(reg, data)
    }

    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
        self.inner.read_reg(reg, buf)
    }
}
