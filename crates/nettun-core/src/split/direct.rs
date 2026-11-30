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
//! The direct path: connections over the physical network from protected sockets,
//! and name resolution on that path.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::transport::{BoxFuture, Destination, DialContext, PacketConn, StreamConn, StreamDialer};

use super::dns;

/// How long a direct resolution is reused, whatever the record's TTL: short, so
/// a name moving between addresses is followed, long enough to spare the resolver
/// a query per connection.
const CACHE_TTL: Duration = Duration::from_secs(60);
/// Names kept at most. Reaching it drops the expired ones, and everything if none
/// has expired: a lost entry costs one query.
const CACHE_NAMES: usize = 4096;

pub(crate) struct DirectDialer {
    upstream: Vec<SocketAddr>,
    cache: Mutex<HashMap<String, (IpAddr, Instant)>>,
}

impl DirectDialer {
    pub fn new(upstream: Vec<SocketAddr>) -> Self {
        Self {
            upstream,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn upstreams(&self) -> &[SocketAddr] {
        &self.upstream
    }

    /// Resolve `host` through the direct upstream resolvers, cached briefly.
    pub async fn resolve(&self, ctx: &DialContext, host: &str) -> io::Result<IpAddr> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some((ip, at)) = self.cache.lock().get(&key).copied()
            && at.elapsed() < CACHE_TTL
        {
            return Ok(ip);
        }
        let ip = dns::resolve_a(self, ctx, &self.upstream, &key).await?;
        let mut cache = self.cache.lock();
        if cache.len() >= CACHE_NAMES {
            cache.retain(|_, (_, at)| at.elapsed() < CACHE_TTL);
            if cache.len() >= CACHE_NAMES {
                cache.clear();
            }
        }
        cache.insert(key, (ip, Instant::now()));
        Ok(ip)
    }

    /// A connected TCP stream to `addr`, protected before it connects.
    pub async fn connect(&self, ctx: &DialContext, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        ctx.protect(&socket, Some(addr.ip()))?;
        socket.set_nonblocking(true)?;
        let socket = TcpSocket::from_std_stream(socket.into());
        let stream = socket.connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    /// An unconnected UDP socket of `addr`'s family, protected before it binds.
    pub async fn packet_conn(
        &self,
        ctx: &DialContext,
        addr: SocketAddr,
    ) -> io::Result<Box<dyn PacketConn>> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        ctx.protect(&socket, Some(addr.ip()))?;
        socket.set_nonblocking(true)?;
        let any: SocketAddr = match addr {
            SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        socket.bind(&any.into())?;
        Ok(Box::new(DirectPacket(UdpSocket::from_std(socket.into())?)))
    }
}

impl StreamDialer for DirectDialer {
    fn dial_stream<'a>(
        &'a self,
        ctx: &'a DialContext,
        dst: Destination,
    ) -> BoxFuture<'a, io::Result<Box<dyn StreamConn>>> {
        Box::pin(async move {
            let addr = match dst {
                Destination::Ip(addr) => addr,
                Destination::Name { host, port } => {
                    SocketAddr::new(self.resolve(ctx, &host).await?, port)
                }
            };
            Ok(Box::new(self.connect(ctx, addr).await?) as Box<dyn StreamConn>)
        })
    }
}

struct DirectPacket(UdpSocket);

impl PacketConn for DirectPacket {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.send_to(buf, dst).await.map(|_| ()) })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(self.0.recv_from(buf))
    }
}
