// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux `AF_BLUETOOTH` kernel MGMT and direct RFCOMM socket transport.

mod mgmt;
mod rfcomm;

pub use mgmt::{ensure_hci_ready_for_direct_rfcomm, mgmt_disconnect_acl};
pub use rfcomm::{connect_direct_rfcomm, get_rfcomm_peer_channel};

use std::os::unix::io::RawFd;

pub(super) const AF_BLUETOOTH: libc::c_int = 31;

pub(super) struct OwnedFdGuard(pub(super) RawFd);

impl OwnedFdGuard {
    pub(super) fn into_raw_fd(mut self) -> RawFd {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}

impl Drop for OwnedFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned open fd not yet transferred via `into_raw_fd`.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}
