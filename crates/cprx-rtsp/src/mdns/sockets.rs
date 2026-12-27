// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux multicast UDP (`224.0.0.251` / `ff02::fb`) and `NETLINK_ROUTE` socket setup helpers.

use super::netlink::{NetlinkRouteWake, parse_netlink_route_events};
use super::{MDNS_MCAST_V4, MDNS_MCAST_V6, MDNS_PORT};
use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

fn bind_socket_to_device(fd: RawFd, iface: &str) {
    if let Ok(c_iface) = CString::new(iface) {
        // SAFETY: `fd` is a valid open socket descriptor and `c_iface` is a valid NUL-terminated
        // C string whose byte length (including NUL) is passed to `SO_BINDTODEVICE`.
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_iface.as_ptr().cast(),
                c_iface.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
    }
}

pub(super) fn bind_mdns_v4(iface: &str, if_index: u32, ipv4: Ipv4Addr) -> io::Result<UdpSocket> {
    // SAFETY: Standard Linux `AF_INET` `SOCK_DGRAM | SOCK_CLOEXEC` socket creation.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `libc::socket` (>= 0) and is exclusively owned here.
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: `sock` owns a valid AF_INET socket; `&one` points to a live `c_int`.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    bind_socket_to_device(sock.as_raw_fd(), iface);

    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: MDNS_PORT.to_be(),
        sin_addr: libc::in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    // SAFETY: `addr` is a properly initialized `sockaddr_in` with matching byte size.
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mreq = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from(MDNS_MCAST_V4).to_be(),
        },
        imr_address: libc::in_addr {
            s_addr: u32::from(ipv4).to_be(),
        },
        imr_ifindex: if_index as libc::c_int,
    };
    let ttl: libc::c_int = 255;
    // SAFETY: `mreq` and `ttl` are properly aligned, live structs with exact sizes for IPv4 multicast opts.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_ADD_MEMBERSHIP,
            (&raw const mreq).cast(),
            std::mem::size_of::<libc::ip_mreqn>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            (&raw const mreq).cast(),
            std::mem::size_of::<libc::ip_mreqn>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_TTL,
            (&raw const ttl).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

pub(super) fn bind_mdns_v6(iface: &str, if_index: u32) -> io::Result<UdpSocket> {
    // SAFETY: Standard Linux `AF_INET6` `SOCK_DGRAM | SOCK_CLOEXEC` socket creation.
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `libc::socket` (>= 0) and is exclusively owned here.
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: `sock` owns a valid AF_INET6 socket; `&one` points to a live `c_int`.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&raw const one).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    bind_socket_to_device(sock.as_raw_fd(), iface);

    // SAFETY: `sockaddr_in6` is a plain C struct safe to zero-initialize before setting fields.
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = MDNS_PORT.to_be();
    // SAFETY: `addr` is a properly initialized `sockaddr_in6` with matching byte size.
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mreq = libc::ipv6_mreq {
        ipv6mr_multiaddr: libc::in6_addr {
            s6_addr: MDNS_MCAST_V6.octets(),
        },
        ipv6mr_interface: if_index,
    };
    let hops: libc::c_int = 255;
    let idx: libc::c_uint = if_index;
    // SAFETY: `mreq`, `idx`, and `hops` are live, aligned values matching their IPv6 sockopt types.
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_ADD_MEMBERSHIP,
            (&raw const mreq).cast(),
            std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            (&raw const idx).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            (&raw const hops).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

pub(super) struct OwnedNlFd(pub RawFd);

impl OwnedNlFd {
    /// Drains all currently queued `NETLINK_ROUTE` datagrams without blocking.
    pub(super) fn drain_route_events(&self, cur_if_index: u32) -> NetlinkRouteWake {
        let mut nl_wake = NetlinkRouteWake::default();
        let mut nl_buf = [0u8; 4096];
        loop {
            // SAFETY: `self.0` is an open non-blocking `AF_NETLINK` fd; `nl_buf` is valid for writes.
            let n = unsafe {
                libc::recv(
                    self.0,
                    nl_buf.as_mut_ptr().cast(),
                    nl_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    nl_wake.iface_addr_changed = true;
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            nl_wake.merge(parse_netlink_route_events(
                &nl_buf[..n as usize],
                cur_if_index,
            ));
        }
        nl_wake
    }
}

/// Polls IPv6 UDP, IPv4 UDP, and `NETLINK_ROUTE` descriptors for `POLLIN`, returning the
/// Netlink `revents` bitmask. Any `-1` descriptor is ignored by POSIX `poll(2)`.
pub(super) fn poll_mdns_and_netlink(
    v6_fd: RawFd,
    v4_fd: RawFd,
    nl_fd: RawFd,
    poll_ms: libc::c_int,
) -> libc::c_short {
    let mut pfds = [
        libc::pollfd {
            fd: v6_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: v4_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: nl_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: `pfds` is a valid stack array of 3 `pollfd` entries with live or `-1` descriptors.
    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), 3, poll_ms) };
    pfds[2].revents
}

impl Drop for OwnedNlFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an open `AF_NETLINK` descriptor exclusively owned by `OwnedNlFd`.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

pub(super) fn open_netlink_route_monitor() -> Option<OwnedNlFd> {
    // SAFETY: Standard Linux `AF_NETLINK` `NETLINK_ROUTE` non-blocking cloexec socket creation.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return None;
    }
    let guard = OwnedNlFd(fd);
    // SAFETY: `sockaddr_nl` is a plain C struct safe to zero-initialize before setting fields.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups =
        (libc::RTMGRP_NEIGH | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as u32;
    // SAFETY: `fd` is owned by `guard` and `sa` is a valid `sockaddr_nl` of exact size.
    let rc = unsafe {
        libc::bind(
            fd,
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return None;
    }
    Some(guard)
}
