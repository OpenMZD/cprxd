// SPDX-License-Identifier: GPL-3.0-or-later
//! Unix `SOCK_DGRAM` (`/run/cprxd/hid.sock`, mode `0660`) HID bridge parser and
//! event-driven touch, knob, and synthetic pulse worker (`docs/IPC_V1.md` §§4–6).

#[cfg(test)]
mod tests;
mod worker;

pub use worker::spawn_hid_bridge;

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};
use crate::knob::KnobButtons;
use crate::pulse::HidPulseStep;
use crate::touch::TouchContact;
use crate::wake::WakeNotifier;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;

pub const MAX_HID_DATAGRAM_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidDatagram {
    Touch(Vec<TouchContact>),
    Knob { buttons: KnobButtons, wheel: i8 },
}

fn parse_01(tok: &str) -> Option<bool> {
    match tok {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to `(max_x, max_y)` (fail-closed on oversized/control chars).
pub fn parse_hid_datagram_bounds(raw: &str, max_x: u16, max_y: u16) -> Option<HidDatagram> {
    if raw.len() > MAX_HID_DATAGRAM_BYTES {
        return None;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    match *parts.first()? {
        "T" => {
            if parts.len() != 4 {
                return None;
            }
            let down = parse_01(parts[1])?;
            let x = parts[2].parse::<u16>().ok()?;
            let y = parts[3].parse::<u16>().ok()?;
            if x > max_x || y > max_y {
                return None;
            }
            Some(HidDatagram::Touch(vec![TouchContact {
                slot: 0,
                down,
                x,
                y,
            }]))
        }
        "MT" => {
            if parts.len() < 6 {
                return None;
            }
            let count = parts[1].parse::<usize>().ok()?;
            if !(1..=4).contains(&count) || parts.len() != 2 + count * 4 {
                return None;
            }
            let mut contacts = Vec::with_capacity(count);
            for i in 0..count {
                let base = 2 + i * 4;
                let slot = parts[base].parse::<u8>().ok()?;
                let down = parse_01(parts[base + 1])?;
                let x = parts[base + 2].parse::<u16>().ok()?;
                let y = parts[base + 3].parse::<u16>().ok()?;
                if slot >= 4 || x > max_x || y > max_y {
                    return None;
                }
                contacts.push(TouchContact { slot, down, x, y });
            }
            Some(HidDatagram::Touch(contacts))
        }
        "K" => {
            if parts.len() != 7 {
                return None;
            }
            let select = parse_01(parts[1])?;
            let back = parse_01(parts[2])?;
            let home = parse_01(parts[3])?;
            let dpad_x = parts[4].parse::<i8>().ok()?;
            let dpad_y = parts[5].parse::<i8>().ok()?;
            let wheel = parts[6].parse::<i8>().ok()?;
            Some(HidDatagram::Knob {
                buttons: KnobButtons {
                    select,
                    home,
                    back,
                    dpad_x,
                    dpad_y,
                },
                wheel,
            })
        }
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to the default `800x480` geometry.
pub fn parse_hid_datagram(raw: &str) -> Option<HidDatagram> {
    parse_hid_datagram_bounds(raw, DISPLAY_WIDTH, DISPLAY_HEIGHT)
}

/// Sink trait delivering touch, knob, and synthetic pulse reports to the AirPlay session.
pub trait HidOutputSink: Send + 'static {
    /// Queues a touch HID report onto an active session channel.
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_touch_report(&self, report: &[u8]) -> bool;
    /// Queues a 4-byte rotary knob HID report onto an active session channel.
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_knob_report(&self, report: &[u8; 4]) -> bool;
    /// Dispatches one synthetic pulse edge (`down` or `up`) from [`crate::pulse::HidPulseQueue`].
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_pulse_step(
        &self,
        _step: &HidPulseStep,
        _label: &'static str,
        _edge: &'static str,
    ) -> bool {
        false
    }
    /// Returns true if the session was reset since last check (resets worker-local touch and knob
    /// state; callers reset [`crate::pulse::HidPulseQueue`] synchronously at the reset boundary).
    fn take_session_reset(&self) -> bool;
    /// Called when an incoming HID datagram fails UTF-8 or grammar/bounds validation.
    fn on_parse_error(&self, _raw: &[u8]) {}
    /// Optional pollable wakeup handle signaled on synthetic pulse enqueue, session reset, or
    /// shutdown so `hid_bridge` blocks in `poll`/`ppoll` with zero idle polling overhead.
    fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        None
    }
}

#[cfg(test)]
pub(super) fn mono_us() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `&mut ts` is a valid writable `libc::timespec` pointer for `clock_gettime`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 {
        return (ts.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000);
    }
    0
}

fn ensure_parent_dir_safe(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "HID socket parent is not a real directory: {}",
                        dir.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    if !matches!(dir.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run")) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    }
    Ok(())
}

/// Binds a Unix `SOCK_DGRAM` socket at `path` with mode `0660`, refusing to follow symlinked
/// parent directories or unlink symlinks/non-socket files (symlink-safe).
pub fn bind_unix_dgram_safe(path: &Path) -> io::Result<UnixDatagram> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_parent_dir_safe(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to unlink non-socket HID path: {}", path.display()),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let sock = UnixDatagram::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}
