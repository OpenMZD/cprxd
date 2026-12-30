// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for the BlueZ policy, paging, ownership, disconnect, and RFCOMM modules.

mod auth_storm;
mod pager_and_dbus;
mod policy;
mod stale_acl_and_pairing_cancel;
#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
mod stale_acl_linux;
mod switching_and_glare;
#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
mod unpaired_hold;
