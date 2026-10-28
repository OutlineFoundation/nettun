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
//! a socket to the physical default-route interface, so its route lookup never sees
//! the device routes. Must be applied before the socket connects or binds, which is
//! how every transport in this workspace uses [`DialContext::protect`](crate::transport::DialContext::protect).

use std::io;

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SO_PROTOCOL_INFOW,
    SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAPROTOCOL_INFOW, getsockopt, setsockopt,
};

use crate::platform::{RawFd, SocketProtector};

use super::sys;

/// Binds sockets to the physical interface that carries the default route, skipping
/// the device nettun created (`tun_luid`, 0 when the session has none).
pub(crate) struct InterfaceProtector {
    pub tun_luid: u64,
}

fn socket_family(socket: SOCKET) -> io::Result<i32> {
    let mut info = WSAPROTOCOL_INFOW::default();
    let mut len = std::mem::size_of::<WSAPROTOCOL_INFOW>() as i32;
    // SAFETY: `info` is a live struct of exactly `len` bytes; the socket handle is
    // caller-supplied and Winsock rejects an invalid one with WSAENOTSOCK.
    let rc = unsafe {
        getsockopt(
            socket,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            (&mut info as *mut WSAPROTOCOL_INFOW).cast(),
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
    let rc = unsafe {
        setsockopt(
            socket,
            level,
            name,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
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

impl SocketProtector for InterfaceProtector {
    fn protect(&self, socket: RawFd) -> io::Result<()> {
        // std's SOCKET is u64, Winsock's is usize; both are the same handle.
        let socket = socket as SOCKET;
        let family = socket_family(socket)?;
        if family == i32::from(AF_INET) {
            // IPv4 takes the index in network byte order; IPv6 in host order.
            let index = physical_index(AF_INET, self.tun_luid)?;
            set_u32(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be())
        } else if family == i32::from(AF_INET6) {
            let index = physical_index(AF_INET6, self.tun_luid)?;
            set_u32(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index)?;
            // A dual-stack socket also sends IPv4; bind that side when there is one.
            if let Ok(v4) = physical_index(AF_INET, self.tun_luid) {
                let _ = set_u32(socket, IPPROTO_IP, IP_UNICAST_IF, v4.to_be());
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
