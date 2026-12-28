// SPDX-License-Identifier: GPL-3.0-or-later
//! MFi 2.0C register protocol: metadata probing, certificate page reads, RSA signing, and retries.

use crate::cert_cache::{load_cached_mfi_cert, save_cached_mfi_cert};
use crate::{
    MFI_CERT_MAX_BYTES, MFI_CERT_MIN_BYTES, MFI_CERT_PAGE_BYTES, MFI_CHALLENGE_MAX_BYTES,
    MFI_SIG_MAX_BYTES, MfiBus, MfiChipInfo, MfiError, MfiProvider, REG_AUTH_CTRL_STATUS,
    REG_AUTH_PROTO_MAJOR, REG_CERT_DATA_LEN, REG_CERT_DATA_PAGE0, REG_CHALLENGE_DATA,
    REG_CHALLENGE_LEN, REG_CHALLENGE_RESP_DATA, REG_CHALLENGE_RESP_LEN, REG_DEVICE_ID,
    REG_DEVICE_VERSION, REG_ERROR_CODE,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_OPEN_INIT_ATTEMPTS: usize = 3;
const OPEN_RETRY_BACKOFFS: [Duration; 2] = [Duration::from_millis(50), Duration::from_millis(150)];

pub(crate) const SIGN_INITIAL_WAIT: Duration = Duration::from_millis(15);
const SIGN_FAST_POLLS: usize = 10;
const SIGN_MID_POLLS_END: usize = 22;
const SIGN_HOT_POLLS_END: usize = 42;
const SIGN_FAST_POLL_INTERVAL: Duration = Duration::from_millis(5);
const SIGN_HOT_POLL_INTERVAL: Duration = Duration::from_millis(4);
const SIGN_STEADY_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// 15 ms initial + 10 × 5 ms fast (`15..65 ms`) + 12 × 10 ms mid (`65..185 ms`)
/// + 20 × 4 ms hot (`185..265 ms`, right across `ver=0x03` ~220 ms RSA completion)
/// + 89 × 10 ms steady (`265..1,155 ms`) = 1,155 ms poll budget (>= 1,000 ms).
pub(crate) const SIGN_MAX_POLLS: usize = 132;
const SIGN_MAX_CONSECUTIVE_IO_ERRORS: usize = 3;

/// Boot-once cached, mutex-serialized MFi 2.0C driver.
pub struct CachedMfi<B: MfiBus> {
    pub(crate) bus: Mutex<B>,
    info: MfiChipInfo,
    cert_der: Vec<u8>,
    cert_from_disk_cache: bool,
    cert_cache_path: Option<PathBuf>,
    cert_cache_persisted: AtomicBool,
}

impl<B: MfiBus> CachedMfi<B> {
    /// Probes chip metadata and reads + caches the factory DER X.509 certificate once.
    pub fn init(bus: B) -> Result<Self, MfiError> {
        Self::init_with_cert_cache(bus, None)
    }

    /// Probes chip metadata (~10 ms) and either reuses the verified disk-cached factory DER cert
    /// (skipping the ~236 ms 8-page I2C read on steady-state cold boots!) or reads all pages over
    /// I2C and persists them best-effort (tolerating read-only boot filesystems cleanly, and
    /// arming lock-free lazy retry via [`MfiProvider::try_persist_cert_cache`] once storage is RW).
    pub fn init_with_cert_cache(
        mut bus: B,
        cert_cache_path: Option<&Path>,
    ) -> Result<Self, MfiError> {
        let info = probe_chip_info(&mut bus)?;
        if let Some(cache_path) = cert_cache_path
            && let Some(cert_der) = load_cached_mfi_cert(cache_path, &info)
        {
            return Ok(Self {
                bus: Mutex::new(bus),
                info,
                cert_der,
                cert_from_disk_cache: true,
                cert_cache_path: Some(cache_path.to_path_buf()),
                cert_cache_persisted: AtomicBool::new(true),
            });
        }
        let cert_der = read_certificate_pages(&mut bus, info.cert_len)?;
        let persisted = match cert_cache_path {
            Some(cache_path) => save_cached_mfi_cert(cache_path, &info, &cert_der).is_ok(),
            None => true,
        };
        Ok(Self {
            bus: Mutex::new(bus),
            info,
            cert_der,
            cert_from_disk_cache: false,
            cert_cache_path: cert_cache_path.map(Path::to_path_buf),
            cert_cache_persisted: AtomicBool::new(persisted),
        })
    }

    pub fn cert_from_disk_cache(&self) -> bool {
        self.cert_from_disk_cache
    }

    pub fn cert_cache_persisted(&self) -> bool {
        self.cert_cache_persisted.load(Ordering::Acquire)
    }

    pub fn into_shared(self) -> Arc<dyn MfiProvider>
    where
        B: 'static,
    {
        Arc::new(self)
    }
}

impl<B: MfiBus> MfiProvider for CachedMfi<B> {
    fn chip_info(&self) -> MfiChipInfo {
        self.info.clone()
    }

    fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        if challenge.is_empty() || challenge.len() > MFI_CHALLENGE_MAX_BYTES {
            return Err(MfiError::InvalidChallengeLength(challenge.len()));
        }
        let sig = {
            let mut bus = self
                .bus
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sign_challenge_on_bus(&mut *bus, challenge)?
        };
        // Opportunistically persist deferred cert cache if startup hit early-boot EROFS.
        let _ = self.try_persist_cert_cache();
        Ok(sig)
    }

    fn try_persist_cert_cache(&self) -> bool {
        if self.cert_cache_persisted.load(Ordering::Acquire) {
            return false;
        }
        let Some(ref cache_path) = self.cert_cache_path else {
            self.cert_cache_persisted.store(true, Ordering::Release);
            return false;
        };
        match save_cached_mfi_cert(cache_path, &self.info, &self.cert_der) {
            Ok(wrote) => {
                self.cert_cache_persisted.store(true, Ordering::Release);
                wrote
            }
            Err(_) => false,
        }
    }
}

/// Reads MFi 2.0C metadata registers (`0x00..=0x04` and `0x30`).
///
/// Silicon quirk (`ver=0x03` Apple MFi 2.0C): issuing a standalone 1-byte `I2C_M_RD` on
/// `REG_FIRMWARE_VERSION` (`0x01`) deterministically drives `SDA` LOW and wedges the I2C bus in
/// `-EAGAIN` until the next reset pulse. Reading `(0x00, 2 B)` (`[device_version, firmware_version]`)
/// and `(0x02, 2 B)` (`[proto_major, proto_minor]`) avoids standalone `0x01`/`0x03` 1-byte reads
/// completely and succeeds on attempt #1.
fn probe_chip_info<B: MfiBus>(bus: &mut B) -> Result<MfiChipInfo, MfiError> {
    let mut ver = [0u8; 2];
    bus.read_reg(REG_DEVICE_VERSION, &mut ver)?;
    let device_version = ver[0];
    let firmware_version = ver[1];
    let mut proto = [0u8; 2];
    bus.read_reg(REG_AUTH_PROTO_MAJOR, &mut proto)?;
    let proto_major = proto[0];
    let proto_minor = proto[1];
    let mut dev_id = [0u8; 4];
    bus.read_reg(REG_DEVICE_ID, &mut dev_id)?;
    let device_id = u32::from_be_bytes(dev_id);
    let mut clen = [0u8; 2];
    bus.read_reg(REG_CERT_DATA_LEN, &mut clen)?;
    let cert_len = u16::from_be_bytes(clen);
    Ok(MfiChipInfo {
        device_version,
        firmware_version,
        proto_major,
        proto_minor,
        device_id,
        cert_len,
    })
}

fn read_certificate_pages<B: MfiBus>(bus: &mut B, cert_len: u16) -> Result<Vec<u8>, MfiError> {
    let total = usize::from(cert_len);
    if !(MFI_CERT_MIN_BYTES..=MFI_CERT_MAX_BYTES).contains(&total) {
        return Err(MfiError::InvalidCertificateLength(total));
    }
    let mut cert = vec![0u8; total];
    let mut offset = 0usize;
    let mut page: u8 = 0;
    while offset < total {
        let chunk = (total - offset).min(MFI_CERT_PAGE_BYTES);
        let reg = REG_CERT_DATA_PAGE0 + page;
        bus.read_reg(reg, &mut cert[offset..offset + chunk])?;
        offset += chunk;
        page += 1;
    }
    Ok(cert)
}

#[inline]
pub(crate) fn sign_poll_wait(poll_idx: usize) -> Duration {
    if poll_idx < SIGN_FAST_POLLS {
        SIGN_FAST_POLL_INTERVAL
    } else if poll_idx < SIGN_MID_POLLS_END {
        SIGN_STEADY_POLL_INTERVAL
    } else if poll_idx < SIGN_HOT_POLLS_END {
        SIGN_HOT_POLL_INTERVAL
    } else {
        SIGN_STEADY_POLL_INTERVAL
    }
}

fn sign_challenge_on_bus<B: MfiBus>(bus: &mut B, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
    let clen = (challenge.len() as u16).to_be_bytes();
    bus.write_reg(REG_CHALLENGE_LEN, &clen)?;
    bus.write_reg(REG_CHALLENGE_DATA, challenge)?;
    bus.write_reg(REG_AUTH_CTRL_STATUS, &[0x01])?;

    // Fast CP 2.0C/3.0 revisions finish in 15-35 ms; `ver=0x03` CP 2.0C completes around ~220 ms.
    bus.sign_wait(SIGN_INITIAL_WAIT);

    let mut last_status = 0u8;
    let mut consecutive_io_errs: usize = 0;
    for poll_idx in 0..SIGN_MAX_POLLS {
        let mut status = [0u8; 1];
        match bus.read_reg(REG_AUTH_CTRL_STATUS, &mut status) {
            Ok(()) => {
                consecutive_io_errs = 0;
            }
            Err(MfiError::Io(msg)) => {
                consecutive_io_errs += 1;
                if consecutive_io_errs >= SIGN_MAX_CONSECUTIVE_IO_ERRORS {
                    return Err(MfiError::Io(msg));
                }
                if poll_idx + 1 < SIGN_MAX_POLLS {
                    bus.sign_wait(sign_poll_wait(poll_idx));
                }
                continue;
            }
            Err(other) => return Err(other),
        }
        last_status = status[0];
        if (last_status & 0x80) != 0 {
            let mut err = [0u8; 1];
            let _ = bus.read_reg(REG_ERROR_CODE, &mut err);
            return Err(MfiError::CoprocessorError {
                status: last_status,
                error_code: err[0],
            });
        }
        let proc_result = (last_status >> 4) & 0x07;
        if proc_result == 0x01 {
            let mut rlen_b = [0u8; 2];
            bus.read_reg(REG_CHALLENGE_RESP_LEN, &mut rlen_b)?;
            let rlen = usize::from(u16::from_be_bytes(rlen_b));
            if rlen == 0 || rlen > MFI_SIG_MAX_BYTES {
                return Err(MfiError::InvalidSignatureLength(rlen));
            }
            let mut sig = vec![0u8; rlen];
            bus.read_reg(REG_CHALLENGE_RESP_DATA, &mut sig)?;
            return Ok(sig);
        }
        if poll_idx + 1 < SIGN_MAX_POLLS {
            bus.sign_wait(sign_poll_wait(poll_idx));
        }
    }

    Err(MfiError::SignTimeout { last_status })
}

/// Runs bounded full MFi initialization retries (re-pulsing wake GPIO between attempts on
/// failure), adding zero extra delay when attempt #1 succeeds.
pub fn open_cached_with_retries<B, FWake, FOpen, FSleep>(
    max_attempts: usize,
    wake_fn: FWake,
    open_fn: FOpen,
    sleep_fn: FSleep,
) -> Result<CachedMfi<B>, MfiError>
where
    B: MfiBus,
    FWake: FnMut(usize),
    FOpen: FnMut(usize) -> Result<B, MfiError>,
    FSleep: FnMut(Duration),
{
    open_cached_with_retries_and_cert_cache(max_attempts, None, wake_fn, open_fn, sleep_fn)
}

/// Variant of [`open_cached_with_retries`] that optionally reuses/persists a verified
/// disk-cached factory DER certificate keyed by `(device_version, firmware_version, proto,
/// device_id, cert_len)`.
pub fn open_cached_with_retries_and_cert_cache<B, FWake, FOpen, FSleep>(
    max_attempts: usize,
    cert_cache_path: Option<&Path>,
    mut wake_fn: FWake,
    mut open_fn: FOpen,
    mut sleep_fn: FSleep,
) -> Result<CachedMfi<B>, MfiError>
where
    B: MfiBus,
    FWake: FnMut(usize),
    FOpen: FnMut(usize) -> Result<B, MfiError>,
    FSleep: FnMut(Duration),
{
    let attempts = max_attempts.max(1);
    let mut last_err = MfiError::Io("MFi initialization failed".to_string());
    for attempt in 0..attempts {
        if attempt > 0 {
            let backoff = OPEN_RETRY_BACKOFFS
                .get(attempt - 1)
                .copied()
                .unwrap_or(Duration::from_millis(150));
            sleep_fn(backoff);
        }
        wake_fn(attempt);
        match open_fn(attempt).and_then(|bus| CachedMfi::init_with_cert_cache(bus, cert_cache_path))
        {
            Ok(mfi) => return Ok(mfi),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}
