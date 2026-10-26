//! Where captured traffic goes.
//!
//! A [`Transport`] is one of three shapes, and the relay adapts to it:
//!
//! - [`Transport::Dialers`]: proxy-shaped. nettun runs a userspace TCP/IP stack and
//!   asks a [`StreamDialer`] for every TCP connection and a [`PacketListener`] for
//!   every UDP flow. Shadowsocks, SOCKS, Xray, Hysteria, Tor, the Outline SDK.
//! - [`Transport::Packets`]: VPN-shaped. Raw IP packets are pumped both ways and the
//!   netstack is bypassed, so ICMP works. WireGuard-family engines, OpenVPN.
//! - [`Transport::DeviceHandoff`]: the engine drives the device itself. nettun only
//!   does routes, DNS, protection and lifecycle. wireguard-go, amneziawg-go,
//!   anything built around owning a TUN.
//!
//! The traits mirror the Outline SDK's `StreamDialer` and `PacketListener` on purpose.

pub mod socks5;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::platform::{RawFd, SocketProtector};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a transport needs from the tunnel when it opens sockets.
pub struct DialContext {
    /// Keeps a socket out of the tunnel. Every socket a transport opens must go
    /// through this, or its traffic loops back into the device it serves.
    pub protector: Arc<dyn SocketProtector>,
}

impl DialContext {
    pub fn new(protector: Arc<dyn SocketProtector>) -> Self {
        Self { protector }
    }

    /// Protect a `socket2` socket. Convenience over [`SocketProtector::protect`].
    pub fn protect(&self, socket: &socket2::Socket) -> io::Result<()> {
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
        #[cfg(windows)]
        let fd = std::os::windows::io::AsRawSocket::as_raw_socket(socket);
        self.protector.protect(fd)
    }
}

/// A connected, bidirectional byte stream to one destination.
pub trait StreamConn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> StreamConn for T {}

/// An unconnected datagram socket. Each `send_to` is one datagram; each `recv_from`
/// returns one whole datagram (truncated if `buf` is too small) and its source.
pub trait PacketConn: Send + Sync {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>>;
    fn recv_from<'a>(&'a self, buf: &'a mut [u8])
    -> BoxFuture<'a, io::Result<(usize, SocketAddr)>>;
}

/// Opens TCP connections to arbitrary destinations.
pub trait StreamDialer: Send + Sync + 'static {
    fn dial_stream<'a>(
        &'a self,
        ctx: &'a DialContext,
        dst: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Box<dyn StreamConn>>>;
}

/// Opens unconnected UDP sockets.
pub trait PacketListener: Send + Sync + 'static {
    fn listen_packet<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>>;
}

/// Moves raw IP packets. `send` takes a packet leaving the device, `recv` yields one
/// to be written to it.
pub trait PacketTransport: Send + Sync + 'static {
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;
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
    Dialers {
        stream: Arc<dyn StreamDialer>,
        packet: Arc<dyn PacketListener>,
    },
    Packets(Arc<dyn PacketTransport>),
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

    /// The built-in SOCKS5 client, local or remote, with optional username/password.
    pub fn socks5(proxy: SocketAddr, auth: Option<(String, String)>) -> Self {
        Self::dialers(Arc::new(socks5::Socks5Transport::new(proxy, auth)))
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Transport::Dialers { .. } => "dialers",
            Transport::Packets(_) => "packets",
            Transport::DeviceHandoff(_) => "device_handoff",
        }
    }
}
