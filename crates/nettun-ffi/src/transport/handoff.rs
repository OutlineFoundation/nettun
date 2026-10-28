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
//! Socket handoff: the host returns connected sockets or descriptors and nettun
//! drives them with tokio. No extra threads.

use std::io;
use std::net::SocketAddr;

use nettun_core::transport::{BoxFuture, PacketConn};

#[cfg(unix)]
use nettun_core::RawFd;

#[cfg(unix)]
pub(super) fn adopt_tcp(fd: i64) -> io::Result<tokio::net::TcpStream> {
    use std::os::fd::FromRawFd;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("fd out of range"))?;
    // SAFETY: the host handed us ownership of a connected socket.
    let std = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

#[cfg(windows)]
pub(super) fn adopt_tcp(fd: i64) -> io::Result<tokio::net::TcpStream> {
    use std::os::windows::io::FromRawSocket;
    let socket = u64::try_from(fd).map_err(|_| io::Error::other("negative socket handle"))?;
    // SAFETY: the host handed us ownership of a connected socket.
    let std = unsafe { std::net::TcpStream::from_raw_socket(socket) };
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

#[cfg(unix)]
pub(super) fn adopt_udp(fd: i64) -> io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("fd out of range"))?;
    // SAFETY: the host handed us ownership of a bound UDP socket.
    let std = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    std.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std)
}

#[cfg(windows)]
pub(super) fn adopt_udp(fd: i64) -> io::Result<tokio::net::UdpSocket> {
    use std::os::windows::io::FromRawSocket;
    let socket = u64::try_from(fd).map_err(|_| io::Error::other("negative socket handle"))?;
    // SAFETY: the host handed us ownership of a bound UDP socket.
    let std = unsafe { std::net::UdpSocket::from_raw_socket(socket) };
    std.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std)
}

/// A host-provided UDP socket.
pub(super) struct FdPacket(pub(super) tokio::net::UdpSocket);

impl PacketConn for FdPacket {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.send_to(buf, dst).await.map(|_| ()) })
    }
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move { self.0.recv_from(buf).await })
    }
}
