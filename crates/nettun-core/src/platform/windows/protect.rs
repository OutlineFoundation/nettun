// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Socket protection by interface binding: `IP_UNICAST_IF` / `IPV6_UNICAST_IF` pin
//! a socket to a physical interface, so its route lookup never sees the device
//! routes. Must be applied before the socket connects or binds, which is how every
//! transport in this workspace uses [`DialContext::protect`](crate::transport::DialContext::protect).
//!
//! Which interface: the one the routing table gives for the socket's destination
//! once the device is left out of it, so that a server on a second network, or
//! behind another VPN, is reached through the interface that leads there. A socket
//! protected without a destination goes to the default route's interface.

use std::io;
use std::net::IpAddr;

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SO_PROTOCOL_INFOW,
    SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAPROTOCOL_INFOW, getsockopt, setsockopt,
};

use crate::platform::{RawFd, SocketProtector};

use super::sys;

/// Binds sockets to the physical interface that routes to their destination (the
/// default route's when none is given), skipping
/// the device nettun created (`tun_luid`, 0 when the session has none).
pub(crate) struct InterfaceProtector {
    pub tun_luid: u64,
}

fn socket_family(socket: SOCKET) -> io::Result<i32> {
    let mut info = WSAPROTOCOL_INFOW::default();
    let mut len = i32::try_from(size_of::<WSAPROTOCOL_INFOW>()).unwrap_or(i32::MAX);
    // SAFETY: `info` is a live struct of exactly `len` bytes; the socket handle is
    // caller-supplied and Winsock rejects an invalid one with WSAENOTSOCK.
    let rc = unsafe {
        getsockopt(
            socket,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(info.iAddressFamily)
}

fn set_u32(socket: SOCKET, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: the option value is a u32 read from a live stack variable of the
    // right size; Winsock validates the socket handle.
    let rc = unsafe { setsockopt(socket, level, name, (&raw const value).cast(), 4) };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn physical_index(family: u16, tun_luid: u64) -> io::Result<u32> {
    match sys::default_route(family, tun_luid)? {
        Some(route) => Ok(route.index),
        None => Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no physical default route to bind the socket to",
        )),
    }
}

/// The interface for a socket of `family`: the one that routes to `destination`
/// when it is of that family, the default route's otherwise.
fn index_for(family: u16, destination: Option<IpAddr>, tun_luid: u64) -> io::Result<u32> {
    let towards = destination.filter(|d| d.is_ipv4() == (family == AF_INET));
    if let Some(dest) = towards {
        return sys::interface_towards(dest, tun_luid)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("no physical route to {dest} to bind the socket to"),
            )
        });
    }
    physical_index(family, tun_luid)
}

impl SocketProtector for InterfaceProtector {
    fn protect(&self, socket: RawFd, destination: Option<IpAddr>) -> io::Result<()> {
        let destination = destination.map(|d| d.to_canonical());
        // Loopback never enters the device, and a socket bound to a physical
        // interface would not reach it.
        if destination.is_some_and(|d| d.is_loopback()) {
            return Ok(());
        }
        // std's SOCKET is u64, Winsock's is usize; both are the same handle.
        #[allow(clippy::cast_possible_truncation)]
        let socket = socket as SOCKET;
        let family = socket_family(socket)?;
        if family == i32::from(AF_INET) {
            // IPv4 takes the index in network byte order; IPv6 in host order.
            let index = index_for(AF_INET, destination, self.tun_luid)?;
            set_u32(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be())
        } else if family == i32::from(AF_INET6) {
            // A dual-stack socket sends both families. The side the destination
            // is on must bind; the other one is bound when it has a route.
            let v4_only = destination.is_some_and(|d| d.is_ipv4());
            match index_for(AF_INET6, destination, self.tun_luid) {
                Ok(index) => set_u32(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index)?,
                Err(_) if v4_only => {}
                Err(e) => return Err(e),
            }
            match index_for(AF_INET, destination, self.tun_luid) {
                Ok(v4) => {
                    let bound = set_u32(socket, IPPROTO_IP, IP_UNICAST_IF, v4.to_be());
                    if v4_only {
                        bound?;
                    }
                }
                Err(e) if v4_only => return Err(e),
                Err(_) => {}
            }
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot protect a socket of address family {family}"),
            ))
        }
    }
}
