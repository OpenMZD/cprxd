// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::i2c::{MAX_REG_SLEEP_BUDGET, RawI2cTransport, RetryingI2cBus, SELECT_TO_READ_DELAY};
use crate::protocol::{SIGN_INITIAL_WAIT, SIGN_MAX_POLLS, sign_poll_wait};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct FakeMfiBus {
    device_version: u8,
    cert: Vec<u8>,
    challenge: Vec<u8>,
    sig: Vec<u8>,
    status_polls_before_ready: usize,
    status_io_errors_before_ok: usize,
    inject_error: Option<u8>,
    cert_page_reads: usize,
    read_log: Vec<(u8, usize)>,
    sign_waits: Mutex<Vec<Duration>>,
}

impl FakeMfiBus {
    fn new(cert_len: usize) -> Self {
        let cert: Vec<u8> = (0..cert_len).map(|i| (i * 31 + 7) as u8).collect();
        let sig: Vec<u8> = (0..128).map(|i| (0xA0u8).wrapping_add(i as u8)).collect();
        Self {
            device_version: 0x05,
            cert,
            challenge: Vec::new(),
            sig,
            status_polls_before_ready: 1,
            status_io_errors_before_ok: 0,
            inject_error: None,
            cert_page_reads: 0,
            read_log: Vec::new(),
            sign_waits: Mutex::new(Vec::new()),
        }
    }
}

impl MfiBus for FakeMfiBus {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        match reg {
            REG_CHALLENGE_LEN => assert_eq!(data.len(), 2),
            REG_CHALLENGE_DATA => self.challenge = data.to_vec(),
            REG_AUTH_CTRL_STATUS => assert_eq!(data, &[0x01]),
            _ => return Err(MfiError::Io(format!("unexpected write reg 0x{reg:02x}"))),
        }
        Ok(())
    }

    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
        self.read_log.push((reg, buf.len()));
        match reg {
            REG_DEVICE_VERSION => {
                assert_eq!(buf.len(), 2, "must read 0x00 as 2-byte block");
                buf.copy_from_slice(&[self.device_version, 0x01]);
            }
            REG_FIRMWARE_VERSION => {
                return Err(MfiError::Io(
                    "standalone read of reg 0x01 wedges ver=0x03 SDA".into(),
                ));
            }
            REG_AUTH_PROTO_MAJOR => {
                assert_eq!(buf.len(), 2, "must read 0x02 as 2-byte block");
                buf.copy_from_slice(&[0x02, 0x00]);
            }
            REG_AUTH_PROTO_MINOR => {
                return Err(MfiError::Io(
                    "standalone read of reg 0x03 must not be issued".into(),
                ));
            }
            REG_DEVICE_ID => buf.copy_from_slice(&0x0000_0200u32.to_be_bytes()),
            REG_CERT_DATA_LEN => buf.copy_from_slice(&(self.cert.len() as u16).to_be_bytes()),
            REG_ERROR_CODE => buf[0] = self.inject_error.unwrap_or(0),
            REG_AUTH_CTRL_STATUS => {
                if self.status_io_errors_before_ok > 0 {
                    self.status_io_errors_before_ok -= 1;
                    return Err(MfiError::Io("transient busy NACK on 0x10".into()));
                }
                if self.inject_error.is_some() {
                    buf[0] = 0x80;
                } else if self.status_polls_before_ready > 0 {
                    self.status_polls_before_ready -= 1;
                    buf[0] = 0x00;
                } else {
                    buf[0] = 0x10;
                }
            }
            REG_CHALLENGE_RESP_LEN => {
                buf.copy_from_slice(&(self.sig.len() as u16).to_be_bytes());
            }
            REG_CHALLENGE_RESP_DATA => buf.copy_from_slice(&self.sig[..buf.len()]),
            r if (REG_CERT_DATA_PAGE0..=0x3A).contains(&r) => {
                self.cert_page_reads += 1;
                let page = usize::from(r - REG_CERT_DATA_PAGE0);
                let start = page * MFI_CERT_PAGE_BYTES;
                buf.copy_from_slice(&self.cert[start..start + buf.len()]);
            }
            _ => return Err(MfiError::Io(format!("unexpected read reg 0x{reg:02x}"))),
        }
        Ok(())
    }

    fn sign_wait(&self, dur: Duration) {
        self.sign_waits.lock().unwrap().push(dur);
    }
}

#[test]
fn caches_multipage_certificate_once_and_signs_challenge() {
    let bus = FakeMfiBus::new(932);
    let expected_cert = bus.cert.clone();
    let expected_sig = bus.sig.clone();

    let mfi = CachedMfi::init(bus).expect("init MFi");
    assert_eq!(mfi.chip_info().device_version, 0x05);
    assert_eq!(mfi.chip_info().proto_major, 0x02);
    assert_eq!(mfi.chip_info().device_id, 0x0000_0200);
    assert_eq!(mfi.certificate_der(), expected_cert.as_slice());

    // 932 bytes = ceil(932/128) = 8 page reads, cached forever.
    assert_eq!(mfi.bus.lock().unwrap().cert_page_reads, 8);
    let _ = mfi.certificate_der();
    assert_eq!(mfi.bus.lock().unwrap().cert_page_reads, 8);

    let challenge = [0x42u8; 20];
    let sig = mfi.sign_challenge(&challenge).expect("sign challenge");
    assert_eq!(sig, expected_sig);
    assert_eq!(mfi.bus.lock().unwrap().challenge, challenge);
}

#[test]
fn rejects_invalid_cert_and_challenge_lengths_and_coprocessor_error() {
    let bad_cert = FakeMfiBus::new(32);
    assert!(matches!(
        CachedMfi::init(bad_cert),
        Err(MfiError::InvalidCertificateLength(32))
    ));

    let mut err_bus = FakeMfiBus::new(256);
    err_bus.inject_error = Some(0x04);
    let mfi = CachedMfi::init(err_bus).unwrap();
    assert!(matches!(
        mfi.sign_challenge(&[]),
        Err(MfiError::InvalidChallengeLength(0))
    ));
    assert!(matches!(
        mfi.sign_challenge(&[0x11; 20]),
        Err(MfiError::CoprocessorError {
            status: 0x80,
            error_code: 0x04
        })
    ));
}

#[test]
fn lazy_mfi_provider_resolves_background_init_without_blocking_spawn() {
    let cert = vec![0x30u8; 256];
    let sig = vec![0x99u8; 128];
    let cert_c = cert.clone();
    let sig_c = sig.clone();
    let lazy = LazyMfiProvider::spawn(
        move || {
            thread::sleep(Duration::from_millis(10));
            Ok(
                Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                    as Arc<dyn MfiProvider>,
            )
        },
        |_| {},
    );
    assert_eq!(lazy.certificate_der(), cert.as_slice());
    assert_eq!(lazy.sign_challenge(&[0xAA; 20]).unwrap(), sig);
}

struct MockRawI2c {
    cert: Vec<u8>,
    selected_reg: Option<u8>,
    select_counts: [usize; 64],
    sleeps: Vec<Duration>,
    eagain_reg: Option<u8>,
    eagain_remaining: usize,
    nack_reg: Option<u8>,
    nack_remaining: usize,
    always_eagain: bool,
}

impl MockRawI2c {
    fn new(cert_len: usize) -> Self {
        let cert: Vec<u8> = (0..cert_len).map(|i| (i * 19 + 3) as u8).collect();
        Self {
            cert,
            selected_reg: None,
            select_counts: [0; 64],
            sleeps: Vec::new(),
            eagain_reg: None,
            eagain_remaining: 0,
            nack_reg: None,
            nack_remaining: 0,
            always_eagain: false,
        }
    }
}

impl RawI2cTransport for MockRawI2c {
    fn xfer_write(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if self.always_eagain {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Resource temporarily unavailable",
            ));
        }
        if buf.len() == 1 {
            let reg = buf[0];
            self.selected_reg = Some(reg);
            if usize::from(reg) < self.select_counts.len() {
                self.select_counts[usize::from(reg)] += 1;
            }
        }
        Ok(())
    }

    fn xfer_read(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if self.always_eagain {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Resource temporarily unavailable",
            ));
        }
        let Some(reg) = self.selected_reg else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "missing register select after bus glitch",
            ));
        };
        if self.eagain_reg == Some(reg) && self.eagain_remaining > 0 {
            self.eagain_remaining -= 1;
            self.selected_reg = None;
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Resource temporarily unavailable",
            ));
        }
        if self.nack_reg == Some(reg) && self.nack_remaining > 0 {
            self.nack_remaining -= 1;
            return Err(io::Error::other("I2C NACK"));
        }
        match reg {
            REG_DEVICE_VERSION => {
                if buf.len() == 2 {
                    buf.copy_from_slice(&[0x03, 0x01]);
                } else {
                    buf[0] = 0x03;
                }
            }
            REG_FIRMWARE_VERSION => {
                self.always_eagain = true;
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Resource temporarily unavailable (reg 0x01 SDA wedge)",
                ));
            }
            REG_AUTH_PROTO_MAJOR => {
                if buf.len() == 2 {
                    buf.copy_from_slice(&[0x02, 0x00]);
                } else {
                    buf[0] = 0x02;
                }
            }
            REG_DEVICE_ID => buf.copy_from_slice(&0x0000_0200u32.to_be_bytes()),
            REG_CERT_DATA_LEN => buf.copy_from_slice(&(self.cert.len() as u16).to_be_bytes()),
            r if (REG_CERT_DATA_PAGE0..=0x3A).contains(&r) => {
                let page = usize::from(r - REG_CERT_DATA_PAGE0);
                let start = page * MFI_CERT_PAGE_BYTES;
                buf.copy_from_slice(&self.cert[start..start + buf.len()]);
            }
            _ => return Err(io::Error::other(format!("unexpected reg 0x{reg:02x}"))),
        }
        Ok(())
    }

    fn sleep(&mut self, dur: Duration) {
        self.sleeps.push(dur);
    }

    fn sign_wait(&self, _dur: Duration) {}
}

#[test]
fn probe_chip_info_uses_2byte_block_reads_and_never_reads_reg_0x01_directly() {
    let mut bus = FakeMfiBus::new(908);
    bus.device_version = 0x03;
    let expected_cert = bus.cert.clone();

    let mfi = CachedMfi::init(bus).expect("2-byte block probe must succeed on ver=0x03");
    let info = mfi.chip_info();
    assert_eq!(info.device_version, 0x03);
    assert_eq!(info.firmware_version, 0x01);
    assert_eq!(info.proto_major, 0x02);
    assert_eq!(info.proto_minor, 0x00);
    assert_eq!(info.device_id, 0x0000_0200);
    assert_eq!(info.cert_len, 908);
    assert_eq!(mfi.certificate_der(), expected_cert.as_slice());

    let inner = mfi.bus.lock().unwrap();
    assert_eq!(
        &inner.read_log[..4],
        &[
            (REG_DEVICE_VERSION, 2),
            (REG_AUTH_PROTO_MAJOR, 2),
            (REG_DEVICE_ID, 4),
            (REG_CERT_DATA_LEN, 2),
        ]
    );
    assert!(
        !inner
            .read_log
            .iter()
            .any(|&(r, _)| r == REG_FIRMWARE_VERSION || r == REG_AUTH_PROTO_MINOR),
        "probe_chip_info must NEVER issue direct reads of 0x01 or 0x03: {:?}",
        inner.read_log
    );
}

#[test]
fn sign_challenge_poll_budget_exceeds_one_second_and_tolerates_slow_rsa() {
    let mut slow_bus = FakeMfiBus::new(908);
    slow_bus.device_version = 0x03;
    slow_bus.status_polls_before_ready = 30;
    slow_bus.status_io_errors_before_ok = 1;
    let expected_sig = slow_bus.sig.clone();

    let mfi = CachedMfi::init(slow_bus).unwrap();
    let sig = mfi
        .sign_challenge(&[0x5A; 20])
        .expect("slow ~265 ms ver=0x03 RSA sign must succeed cleanly");
    assert_eq!(sig, expected_sig);

    let mut timeout_bus = FakeMfiBus::new(256);
    timeout_bus.status_polls_before_ready = usize::MAX;
    let mfi_to = CachedMfi::init(timeout_bus).unwrap();
    assert!(matches!(
        mfi_to.sign_challenge(&[0x5B; 20]),
        Err(MfiError::SignTimeout { last_status: 0x00 })
    ));
    let total_wait: Duration = mfi_to
        .bus
        .lock()
        .unwrap()
        .sign_waits
        .lock()
        .unwrap()
        .iter()
        .copied()
        .sum();
    assert!(
        total_wait >= Duration::from_millis(1_000),
        "sign poll budget must cover >= 1,000 ms, got {total_wait:?}"
    );
}

#[test]
fn read_reg_reselects_and_recovers_after_transient_eagain_with_wider_backoff() {
    let mut raw = MockRawI2c::new(256);
    let expected_cert = raw.cert.clone();
    raw.eagain_reg = Some(REG_AUTH_PROTO_MAJOR);
    raw.eagain_remaining = 8;

    let mfi = CachedMfi::init(RetryingI2cBus::new(raw))
        .expect("transient EAGAIN on reg 0x02 must recover via re-select + backoff");
    assert_eq!(mfi.chip_info().device_version, 0x03);
    assert_eq!(mfi.chip_info().firmware_version, 0x01);
    assert_eq!(mfi.chip_info().proto_major, 0x02);
    assert_eq!(mfi.chip_info().proto_minor, 0x00);
    assert_eq!(mfi.certificate_der(), expected_cert.as_slice());

    let bus = mfi.bus.lock().unwrap();
    assert_eq!(bus.raw.select_counts[usize::from(REG_DEVICE_VERSION)], 1);
    assert_eq!(bus.raw.select_counts[usize::from(REG_FIRMWARE_VERSION)], 0);
    assert_eq!(
        bus.raw.select_counts[usize::from(REG_AUTH_PROTO_MAJOR)],
        1 + 8
    );
    let retry_sleeps: Vec<Duration> = bus
        .raw
        .sleeps
        .iter()
        .copied()
        .filter(|&d| d != SELECT_TO_READ_DELAY)
        .collect();
    assert_eq!(
        retry_sleeps,
        vec![
            Duration::from_millis(2),
            Duration::from_millis(2),
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(10),
        ]
    );
}

#[test]
fn read_reg_reselects_after_persistent_nacks_and_bounds_sleep_budget() {
    let mut raw = MockRawI2c::new(128);
    raw.nack_reg = Some(REG_AUTH_PROTO_MAJOR);
    raw.nack_remaining = 5;
    let mut bus = RetryingI2cBus::new(raw);
    let mut proto = [0u8; 2];
    bus.read_reg(REG_AUTH_PROTO_MAJOR, &mut proto)
        .expect("persistent NACK should recover after re-select");
    assert_eq!(proto, [0x02, 0x00]);
    assert_eq!(bus.raw.select_counts[usize::from(REG_AUTH_PROTO_MAJOR)], 2);
    let retry_sleeps: Vec<Duration> = bus
        .raw
        .sleeps
        .iter()
        .copied()
        .filter(|&d| d != SELECT_TO_READ_DELAY)
        .collect();
    assert_eq!(retry_sleeps, vec![Duration::from_millis(1); 5]);

    let mut wedged = MockRawI2c::new(128);
    wedged.always_eagain = true;
    let mut wedged_bus = RetryingI2cBus::new(wedged);
    let err = wedged_bus
        .read_reg(REG_AUTH_PROTO_MAJOR, &mut proto)
        .expect_err("wedged bus must fail cleanly");
    assert!(err.to_string().contains("select reg 0x02 failed"));
    let total_slept: Duration = wedged_bus.raw.sleeps.iter().copied().sum();
    assert_eq!(total_slept, MAX_REG_SLEEP_BUDGET);
}

#[test]
fn open_cached_retries_with_fresh_wake_pulse_on_transient_init_failure() {
    let mut healthy_wakes = Vec::new();
    let mut healthy_sleeps = Vec::new();
    let ok = open_cached_with_retries(
        MAX_OPEN_INIT_ATTEMPTS,
        |attempt| healthy_wakes.push(attempt),
        |_| Ok(FakeMfiBus::new(128)),
        |d| healthy_sleeps.push(d),
    )
    .expect("healthy open_cached should succeed immediately");
    assert_eq!(ok.chip_info().device_version, 0x05);
    assert_eq!(healthy_wakes, vec![0]);
    assert!(healthy_sleeps.is_empty());

    let mut retry_wakes = Vec::new();
    let mut retry_sleeps = Vec::new();
    let recovered = open_cached_with_retries(
        MAX_OPEN_INIT_ATTEMPTS,
        |attempt| retry_wakes.push(attempt),
        |attempt| {
            let mut raw = MockRawI2c::new(256);
            if attempt == 0 {
                raw.always_eagain = true;
            }
            Ok(RetryingI2cBus::new(raw))
        },
        |d| retry_sleeps.push(d),
    )
    .expect("open_cached should recover on attempt #1 after fresh wake pulse");
    assert_eq!(recovered.chip_info().firmware_version, 0x01);
    assert_eq!(recovered.certificate_der().len(), 256);
    assert_eq!(retry_wakes, vec![0, 1]);
    assert_eq!(retry_sleeps, vec![Duration::from_millis(50)]);
}

#[test]
fn lazy_mfi_provider_recovers_after_transient_startup_failure_and_respects_cooldown() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let cert = vec![0x30u8; 256];
    let sig = vec![0x77u8; 128];
    let cert_c = cert.clone();
    let sig_c = sig.clone();
    let init_calls = Arc::new(AtomicUsize::new(0));
    let init_calls_c = Arc::clone(&init_calls);
    let done_outcomes: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let done_outcomes_c = Arc::clone(&done_outcomes);

    let lazy = LazyMfiProvider::spawn_with_cooldown(
        move || {
            let n = init_calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err("transient EAGAIN on reg 0x01".to_string())
            } else {
                Ok(
                    Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                        as Arc<dyn MfiProvider>,
                )
            }
        },
        move |res| {
            done_outcomes_c.lock().unwrap().push(res.is_ok());
        },
        Duration::from_millis(40),
    );

    for _ in 0..50 {
        if !done_outcomes.lock().unwrap().is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(*done_outcomes.lock().unwrap(), vec![false]);
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    assert!(lazy.certificate_der().is_empty());
    assert!(lazy.sign_challenge(&[0x11; 20]).is_err());
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    thread::sleep(Duration::from_millis(55));
    assert_eq!(lazy.certificate_der(), cert.as_slice());
    assert_eq!(lazy.chip_info().device_version, 0x05);
    assert_eq!(lazy.sign_challenge(&[0x22; 20]).unwrap(), sig);
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    assert_eq!(*done_outcomes.lock().unwrap(), vec![false, true]);

    thread::sleep(Duration::from_millis(55));
    assert_eq!(lazy.certificate_der(), cert.as_slice());
    assert_eq!(lazy.sign_challenge(&[0x33; 20]).unwrap(), sig);
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn lazy_mfi_provider_deduplicates_concurrent_recovery_attempts() {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let cert = vec![0x30u8; 192];
    let sig = vec![0x55u8; 128];
    let cert_c = cert.clone();
    let sig_c = sig.clone();
    let init_calls = Arc::new(AtomicUsize::new(0));
    let init_calls_c = Arc::clone(&init_calls);
    let done_count = Arc::new(AtomicUsize::new(0));
    let done_count_c = Arc::clone(&done_count);

    let lazy = LazyMfiProvider::spawn_with_cooldown(
        move || {
            let n = init_calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err("startup EAGAIN".to_string())
            } else {
                thread::sleep(Duration::from_millis(25));
                Ok(
                    Arc::new(MockMfiProvider::new(cert_c.clone(), sig_c.clone()))
                        as Arc<dyn MfiProvider>,
                )
            }
        },
        move |_| {
            done_count_c.fetch_add(1, Ordering::SeqCst);
        },
        Duration::from_millis(10),
    );

    for _ in 0..50 {
        if done_count.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    thread::sleep(Duration::from_millis(20));

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let l = Arc::clone(&lazy);
        let b = Arc::clone(&barrier);
        let exp_cert = cert.clone();
        let exp_sig = sig.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            assert_eq!(l.certificate_der(), exp_cert.as_slice());
            assert_eq!(l.sign_challenge(&[0xAB; 20]).unwrap(), exp_sig);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
}

fn assert_same_inode(a: &fs::Metadata, b: &fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(a.ino(), b.ino());
    }
    #[cfg(not(unix))]
    let _ = (a, b);
}

fn verify_cert_cache_symlink_rejection(dir: &Path, info: &MfiChipInfo, cert: &[u8]) {
    #[cfg(unix)]
    {
        let target = dir.join("symlink-target.bin");
        fs::write(&target, b"keep").unwrap();
        let sym = dir.join("mfi-cert-sym.bin");
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        assert!(load_cached_mfi_cert(&sym, info).is_none());
        assert!(save_cached_mfi_cert(&sym, info, cert).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
    }
    #[cfg(not(unix))]
    let _ = (dir, info, cert);
}

fn verify_sign_poll_schedule() {
    assert_eq!(sign_poll_wait(0), Duration::from_millis(5));
    assert_eq!(sign_poll_wait(10), Duration::from_millis(10));
    assert_eq!(sign_poll_wait(22), Duration::from_millis(4));
    assert_eq!(sign_poll_wait(41), Duration::from_millis(4));
    assert_eq!(sign_poll_wait(42), Duration::from_millis(10));
    let total_budget: Duration = SIGN_INITIAL_WAIT
        + (0..SIGN_MAX_POLLS - 1)
            .map(sign_poll_wait)
            .sum::<Duration>();
    assert!(total_budget >= Duration::from_millis(1_000));
}

fn verify_deferred_cert_cache_persist(dir: &Path, cert: &[u8]) {
    let ro_slot = dir.join("deferred-parent");
    fs::write(&ro_slot, b"blocker").unwrap();
    let deferred_cache = ro_slot.join("mfi-cert.bin");
    let mut bus = FakeMfiBus::new(cert.len());
    bus.cert = cert.to_vec();
    let mfi_def = CachedMfi::init_with_cert_cache(bus, Some(&deferred_cache)).unwrap();
    assert!(!mfi_def.cert_from_disk_cache());
    assert!(!mfi_def.cert_cache_persisted());
    assert!(!mfi_def.try_persist_cert_cache());
    assert!(!mfi_def.cert_cache_persisted());

    fs::remove_file(&ro_slot).unwrap();
    fs::create_dir_all(&ro_slot).unwrap();
    assert!(mfi_def.try_persist_cert_cache());
    assert!(mfi_def.cert_cache_persisted());
    assert!(deferred_cache.exists());
    let def_meta1 = fs::metadata(&deferred_cache).unwrap();

    assert!(!mfi_def.try_persist_cert_cache());
    let def_meta2 = fs::metadata(&deferred_cache).unwrap();
    assert_same_inode(&def_meta1, &def_meta2);
    assert_eq!(
        load_cached_mfi_cert(&deferred_cache, &mfi_def.chip_info()).as_deref(),
        Some(cert)
    );
}

#[test]
fn cert_disk_cache_skips_i2c_pages_on_hit_and_rejects_mismatch_or_corrupt() {
    let dir = std::env::temp_dir().join(format!("cprx-mfi-cert-cache-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cache_path = dir.join("mfi-cert.bin");

    let mut cert = vec![0x30u8; 908];
    cert[1] = 0x82;
    cert[2] = 0x03;
    cert[3] = 0x88;

    let make_bus = || {
        let mut bus = FakeMfiBus::new(cert.len());
        bus.cert = cert.clone();
        bus
    };

    // 1) Cold boot (cache miss): reads all 8 I2C cert pages and saves verified cache atomically
    let mfi1 = CachedMfi::init_with_cert_cache(make_bus(), Some(&cache_path)).unwrap();
    assert!(!mfi1.cert_from_disk_cache());
    assert_eq!(mfi1.certificate_der(), cert.as_slice());
    assert!(cache_path.exists());
    let meta1 = fs::metadata(&cache_path).unwrap();

    // 2) Second boot (cache hit): skips all 0x31..=0x38 I2C reads & preserves inode
    let mfi2 = CachedMfi::init_with_cert_cache(make_bus(), Some(&cache_path)).unwrap();
    assert!(mfi2.cert_from_disk_cache());
    assert_eq!(mfi2.certificate_der(), cert.as_slice());
    let bus2_reads = mfi2.bus.lock().unwrap().read_log.clone();
    assert!(
        bus2_reads.iter().all(|(reg, _)| *reg < REG_CERT_DATA_PAGE0),
        "cache hit must skip all 0x31..=0x38 I2C cert page reads, got: {bus2_reads:?}"
    );
    assert_same_inode(&meta1, &fs::metadata(&cache_path).unwrap());

    // 3) Corrupt CRC -> falls back to I2C page reads and refreshes cache cleanly
    let mut raw = fs::read(&cache_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    fs::write(&cache_path, &raw).unwrap();
    let mfi3 = CachedMfi::init_with_cert_cache(make_bus(), Some(&cache_path)).unwrap();
    assert!(!mfi3.cert_from_disk_cache());
    assert_eq!(mfi3.certificate_der(), cert.as_slice());

    // 4) Chip metadata mismatch -> rejected cleanly
    let mut wrong_info = mfi3.chip_info();
    wrong_info.device_id ^= 1;
    assert!(load_cached_mfi_cert(&cache_path, &wrong_info).is_none());

    verify_cert_cache_symlink_rejection(&dir, &mfi3.chip_info(), &cert);
    verify_sign_poll_schedule();
    verify_deferred_cert_cache_persist(&dir, &cert);

    let _ = fs::remove_dir_all(&dir);
}
