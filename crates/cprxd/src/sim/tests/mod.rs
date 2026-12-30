// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit and integration test harness for `cprxd --sim`.

mod audio_unready;
mod dsl_and_unit;
mod lifecycle;
mod location_and_regressions;

use crate::config::EnvConfig;
use crate::log;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::io::RawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

pub(super) fn temp_sim_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cprxd-sim-{label}-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

pub(super) fn sim_cfg(dir: &Path) -> EnvConfig {
    let mut cfg = EnvConfig::from_env();
    cfg.sim.enabled = true;
    cfg.run_dir = dir.to_path_buf();
    cfg.control_sock = dir.join("control.sock");
    cfg.hid_sock = dir.join("hid.sock");
    cfg.gps_sock = dir.join("gps.sock");
    cfg.vpu_stream_sock = dir.join("vpu-stream.sock");
    cfg
}

pub(super) fn wait_for_path(path: &Path) {
    for _ in 0..200 {
        if path.exists() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for socket {}", path.display());
}

pub(super) fn connect_control_with_retry(path: &Path) -> UnixStream {
    let mut last_err = None;
    for _ in 0..200 {
        match UnixStream::connect(path) {
            Ok(s) => return s,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                ) =>
            {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("connect {} failed: {e}", path.display()),
        }
    }
    panic!(
        "timed out connecting to {} (last_err={last_err:?})",
        path.display()
    );
}

pub(super) fn read_event(reader: &mut BufReader<UnixStream>) -> serde_json::Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read NDJSON event line");
    assert!(n > 0, "unexpected EOF waiting for simulator event");
    serde_json::from_str(&line).expect("valid JSON event")
}

pub(super) fn send_cmd(stream: &mut UnixStream, cmd_json: &str) {
    let line = format!("{{\"v\":1,\"ts_ms\":1000,\"cmd\":{cmd_json}}}\n");
    stream.write_all(line.as_bytes()).unwrap();
    stream.flush().unwrap();
}

pub(super) fn mk_nmea(body: &str) -> String {
    format!("${body}*{:02X}", cprx_iap2::nmea::nmea_xor_checksum(body))
}

/// Owned POSIX pipe endpoints with deterministic close-on-drop for interactive simulator tests.
pub(super) struct PipeEnd {
    fd: RawFd,
}

impl PipeEnd {
    pub(super) fn raw_fd(&self) -> RawFd {
        self.fd
    }

    pub(super) fn write_all(&self, bytes: &[u8]) {
        let mut off = 0usize;
        while off < bytes.len() {
            // SAFETY: `self.fd` is an open pipe write fd owned by `self`, and `&bytes[off..]`
            // is a valid readable slice of length `bytes.len() - off`.
            let rc = unsafe {
                libc::write(
                    self.fd,
                    bytes[off..].as_ptr().cast::<libc::c_void>(),
                    bytes.len() - off,
                )
            };
            assert!(rc > 0, "pipe write failed");
            off += rc as usize;
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is an open pipe fd uniquely owned by `self` and closed exactly once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

pub(super) fn make_pipe() -> (PipeEnd, PipeEnd) {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid mutable 2-element `c_int` array populated by `libc::pipe`.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    (PipeEnd { fd: fds[0] }, PipeEnd { fd: fds[1] })
}
