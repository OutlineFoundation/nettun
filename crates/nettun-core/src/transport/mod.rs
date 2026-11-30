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
//! Where captured traffic goes.
//!
//! A [`Transport`] is one of three shapes, and the relay adapts to it:
//!
//! - [`Transport::Dialers`]: proxy-shaped. nettun runs a userspace TCP/IP stack and
//!   asks a [`StreamDialer`] for every TCP connection and a [`PacketListener`] for
//!   every UDP flow. Shadowsocks, SOCKS, Xray, Hysteria, Tor, the Outline SDK.
//! - [`Transport::Packets`]: VPN-shaped. Raw IP packets are pumped both ways and the
//!   netstack is bypassed, so ICMP works. WireGuard-family engines, `OpenVPN`.
//! - [`Transport::DeviceHandoff`]: the engine drives the device itself. nettun only
//!   does routes, DNS, protection and lifecycle. wireguard-go, amneziawg-go,
//!   anything built around owning a TUN.
//!
//! The traits mirror the Outline SDK's `StreamDialer` and `PacketListener` on purpose.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::platform::{RawFd, SocketProtector};

/// A boxed, sendable future; what the transport traits return so they stay object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a transport needs from the tunnel when it opens sockets.
pub struct DialContext {
    /// Keeps a socket out of the tunnel. Every socket a transport opens must go
    /// through this, or its traffic loops back into the device it serves.
    pub protector: Arc<dyn SocketProtector>,
}

impl DialContext {
    /// A context around the session's protector.
    pub fn new(protector: Arc<dyn SocketProtector>) -> Self {
        Self { protector }
    }

    /// Protect a `socket2` socket that is about to connect to `destination` (see
    /// [`SocketProtector::protect`]; `None` for a socket with no single peer).
    /// Convenience over [`SocketProtector::protect`].
    pub fn protect(
        &self,
        socket: &socket2::Socket,
        destination: Option<std::net::IpAddr>,
    ) -> io::Result<()> {
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
        #[cfg(windows)]
        let fd = std::os::windows::io::AsRawSocket::as_raw_socket(socket);
        self.protector.protect(fd, destination)
    }
}

/// Where a stream goes: an address, or a name the transport resolves itself. A
/// name reaches a transport only with split tunneling by name, for names routed
/// through the tunnel: a proxy-shaped transport then resolves it at its far end,
/// where the traffic exits. Formats as `host:port` or `[v6]:port`, which is how
/// it crosses the C ABI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// A socket address.
    Ip(SocketAddr),
    /// A host name and port.
    Name {
        /// The name, as the application asked for it.
        host: String,
        /// The port.
        port: u16,
    },
}

impl Destination {
    /// The destination port.
    pub fn port(&self) -> u16 {
        match self {
            Destination::Ip(a) => a.port(),
            Destination::Name { port, .. } => *port,
        }
    }
}

impl From<SocketAddr> for Destination {
    fn from(addr: SocketAddr) -> Self {
        Destination::Ip(addr)
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Destination::Ip(a) => write!(f, "{a}"),
            Destination::Name { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// A connected, bidirectional byte stream to one destination.
pub trait StreamConn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> StreamConn for T {}

/// An unconnected datagram socket. Each `send_to` is one datagram; each `recv_from`
/// returns one whole datagram (truncated if `buf` is too small) and its source.
pub trait PacketConn: Send + Sync {
    /// Send one datagram to `dst`.
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>>;
    /// Receive one datagram into `buf`; returns its length and source.
    fn recv_from<'a>(&'a self, buf: &'a mut [u8])
    -> BoxFuture<'a, io::Result<(usize, SocketAddr)>>;
}

/// Opens TCP connections to arbitrary destinations.
pub trait StreamDialer: Send + Sync + 'static {
    /// Connect to `dst`, protecting every socket through `ctx`.
    fn dial_stream<'a>(
        &'a self,
        ctx: &'a DialContext,
        dst: Destination,
    ) -> BoxFuture<'a, io::Result<Box<dyn StreamConn>>>;
}

/// Opens unconnected UDP sockets.
pub trait PacketListener: Send + Sync + 'static {
    /// Open an unconnected datagram socket for one flow, protected through `ctx`.
    fn listen_packet<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>>;
}

/// Moves raw IP packets. `send` takes a packet leaving the device, `recv` yields one
/// to be written to it.
pub trait PacketTransport: Send + Sync + 'static {
    /// Take one IP packet leaving the device.
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;
    /// Produce one IP packet to be written to the device; returns its length.
    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
}

/// The device as handed to a [`DeviceConsumer`].
#[derive(Debug)]
#[non_exhaustive]
pub enum DeviceHandle {
    /// A file descriptor (or Windows handle) speaking raw IP packets. Owned by nettun:
    /// valid until [`DeviceConsumer::detach`] returns, never close it.
    Fd(RawFd),
}

/// An engine that reads and writes the device itself.
pub trait DeviceConsumer: Send + Sync + 'static {
    /// Start driving `device`. Called once the device, routes and DNS are in place.
    fn attach(&self, device: DeviceHandle, ctx: &DialContext) -> io::Result<()>;
    /// Stop using the device. It is closed after this returns.
    fn detach(&self);
}

/// How captured traffic leaves the tunnel. See the module docs for the three shapes.
#[derive(Clone)]
pub enum Transport {
    /// Proxy-shaped: nettun's TCP/IP stack dials per flow.
    Dialers {
        /// Opens the TCP connections.
        stream: Arc<dyn StreamDialer>,
        /// Opens the UDP sockets.
        packet: Arc<dyn PacketListener>,
    },
    /// VPN-shaped: raw IP packets both ways.
    Packets(Arc<dyn PacketTransport>),
    /// The engine drives the device itself.
    DeviceHandoff(Arc<dyn DeviceConsumer>),
}

impl Transport {
    /// Both dialers from one object, the common case.
    pub fn dialers<T: StreamDialer + PacketListener>(t: Arc<T>) -> Self {
        Transport::Dialers {
            stream: t.clone(),
            packet: t,
        }
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Transport::Dialers { .. } => "dialers",
            Transport::Packets(_) => "packets",
            Transport::DeviceHandoff(_) => "device_handoff",
        }
    }
}
