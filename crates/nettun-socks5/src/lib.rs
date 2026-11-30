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
//! SOCKS5 client transport for nettun (RFC 1928, RFC 1929): CONNECT for streams,
//! UDP ASSOCIATE for packets. Kept dependency-free so the wire format stays auditable.
//!
//! This is the reference [`Dialers`](Transport::Dialers) implementation and the
//! universal fallback: any engine in any language can expose a local SOCKS5 port.
//! It lives outside `nettun-core` on purpose; the core contains no protocol code.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use std::sync::Arc;

use nettun_core::transport::{
    BoxFuture, Destination, DialContext, PacketConn, PacketListener, StreamConn, StreamDialer,
    Transport,
};

const VERSION: u8 = 0x05;
const METHOD_NONE: u8 = 0x00;
const METHOD_USERPASS: u8 = 0x02;
const METHOD_UNACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_V4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_V6: u8 = 0x04;
/// RSV(2) + FRAG(1) + ATYP(1) + IPv6(16) + PORT(2)
const UDP_HEADER_MAX: usize = 22;

/// A SOCKS5 client: TCP through CONNECT, UDP through UDP ASSOCIATE.
pub struct Socks5Transport {
    proxy: SocketAddr,
    auth: Option<(String, String)>,
}

impl Socks5Transport {
    /// A client for the proxy at `proxy`, with optional username/password authentication.
    pub fn new(proxy: SocketAddr, auth: Option<(String, String)>) -> Self {
        Self { proxy, auth }
    }

    /// Wrap as a [`Transport::Dialers`].
    pub fn into_transport(self) -> Transport {
        Transport::dialers(Arc::new(self))
    }

    async fn tcp_to_proxy(&self, ctx: &DialContext) -> io::Result<TcpStream> {
        let socket = Socket::new(
            Domain::for_address(self.proxy),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        ctx.protect(&socket, Some(self.proxy.ip()))?;
        socket.set_nonblocking(true)?;
        let socket = TcpSocket::from_std_stream(socket.into());
        let stream = socket.connect(self.proxy).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    async fn udp_socket(&self, ctx: &DialContext, relay: SocketAddr) -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::for_address(relay), Type::DGRAM, Some(Protocol::UDP))?;
        ctx.protect(&socket, Some(relay.ip()))?;
        socket.set_nonblocking(true)?;
        let any = unspecified_for(relay);
        socket.bind(&any.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        socket.connect(relay).await?;
        Ok(socket)
    }

    async fn handshake(&self, stream: &mut TcpStream) -> io::Result<()> {
        let methods: &[u8] = match self.auth {
            Some(_) => &[METHOD_NONE, METHOD_USERPASS],
            None => &[METHOD_NONE],
        };
        // At most two methods are offered.
        let mut greeting = vec![VERSION, u8::try_from(methods.len()).unwrap_or(u8::MAX)];
        greeting.extend_from_slice(methods);
        stream.write_all(&greeting).await?;

        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        if reply[0] != VERSION {
            return Err(proto_err("bad version in method reply"));
        }
        match reply[1] {
            METHOD_NONE => Ok(()),
            METHOD_USERPASS => {
                let Some((user, pass)) = &self.auth else {
                    return Err(proto_err("proxy demands auth but none configured"));
                };
                let ulen = u8::try_from(user.len())
                    .map_err(|_| proto_err("username longer than 255 bytes"))?;
                let plen = u8::try_from(pass.len())
                    .map_err(|_| proto_err("password longer than 255 bytes"))?;
                let mut msg = vec![0x01, ulen];
                msg.extend_from_slice(user.as_bytes());
                msg.push(plen);
                msg.extend_from_slice(pass.as_bytes());
                stream.write_all(&msg).await?;
                let mut r = [0u8; 2];
                stream.read_exact(&mut r).await?;
                if r[1] != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "socks5 authentication rejected",
                    ));
                }
                Ok(())
            }
            METHOD_UNACCEPTABLE => Err(proto_err("proxy accepted none of our auth methods")),
            m => Err(proto_err(format!("proxy chose unknown method {m:#x}"))),
        }
    }

    async fn request(
        &self,
        stream: &mut TcpStream,
        cmd: u8,
        addr: &Destination,
    ) -> io::Result<SocketAddr> {
        let mut req = vec![VERSION, cmd, 0x00];
        encode_addr(&mut req, addr)?;
        stream.write_all(&req).await?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != VERSION {
            return Err(proto_err("bad version in reply"));
        }
        if head[1] != 0 {
            return Err(io::Error::new(
                reply_kind(head[1]),
                format!("socks5 reply {}", reply_text(head[1])),
            ));
        }
        let ip = match head[3] {
            ATYP_V4 => {
                let mut b = [0u8; 4];
                stream.read_exact(&mut b).await?;
                IpAddr::from(b)
            }
            ATYP_V6 => {
                let mut b = [0u8; 16];
                stream.read_exact(&mut b).await?;
                IpAddr::from(b)
            }
            ATYP_DOMAIN => {
                let len = stream.read_u8().await? as usize;
                let mut b = vec![0u8; len];
                stream.read_exact(&mut b).await?;
                return Err(proto_err("proxy returned a hostname as bound address"));
            }
            t => return Err(proto_err(format!("unknown address type {t:#x} in reply"))),
        };
        let port = stream.read_u16().await?;
        Ok(SocketAddr::new(ip, port))
    }
}

impl StreamDialer for Socks5Transport {
    fn dial_stream<'a>(
        &'a self,
        ctx: &'a DialContext,
        dst: Destination,
    ) -> BoxFuture<'a, io::Result<Box<dyn StreamConn>>> {
        Box::pin(async move {
            let mut stream = self.tcp_to_proxy(ctx).await?;
            self.handshake(&mut stream).await?;
            self.request(&mut stream, CMD_CONNECT, &dst).await?;
            Ok(Box::new(stream) as Box<dyn StreamConn>)
        })
    }
}

impl PacketListener for Socks5Transport {
    fn listen_packet<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            let mut control = self.tcp_to_proxy(ctx).await?;
            self.handshake(&mut control).await?;
            let unspecified = unspecified_for(self.proxy);
            let mut relay = self
                .request(
                    &mut control,
                    CMD_UDP_ASSOCIATE,
                    &Destination::Ip(unspecified),
                )
                .await?;
            // Proxies frequently answer with 0.0.0.0: the relay lives at the proxy's address.
            if relay.ip().is_unspecified() {
                relay.set_ip(self.proxy.ip());
            }
            let socket = self.udp_socket(ctx, relay).await?;
            Ok(Box::new(Socks5Packet {
                _control: control,
                socket,
            }) as Box<dyn PacketConn>)
        })
    }
}

/// One UDP association. Dropping it closes the control connection, which tells the
/// proxy to release the relay.
struct Socks5Packet {
    _control: TcpStream,
    socket: UdpSocket,
}

impl PacketConn for Socks5Packet {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut pkt = Vec::with_capacity(buf.len() + UDP_HEADER_MAX);
            pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV, FRAG=0
            encode_addr(&mut pkt, &Destination::Ip(dst))?;
            pkt.extend_from_slice(buf);
            self.socket.send(&pkt).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let mut raw = vec![0u8; buf.len() + UDP_HEADER_MAX];
            loop {
                let n = self.socket.recv(&mut raw).await?;
                let Some((src, payload)) = decode_udp(&raw[..n]) else {
                    continue; // malformed, fragmented, or hostname-addressed: drop it
                };
                let len = payload.len().min(buf.len());
                buf[..len].copy_from_slice(&payload[..len]);
                return Ok((len, src));
            }
        })
    }
}

fn encode_addr(out: &mut Vec<u8>, dst: &Destination) -> io::Result<()> {
    match dst {
        Destination::Ip(addr) => match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(ATYP_V4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(ATYP_V6);
                out.extend_from_slice(&ip.octets());
            }
        },
        Destination::Name { host, .. } => {
            let len = u8::try_from(host.len())
                .ok()
                .filter(|&l| l > 0)
                .ok_or_else(|| proto_err("host name must be 1 to 255 bytes"))?;
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&dst.port().to_be_bytes());
    Ok(())
}

/// Strip the SOCKS5 UDP header, returning the source address and payload.
fn decode_udp(raw: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if raw.len() < 4 || raw[2] != 0 {
        return None;
    }
    let (ip, addr_len) = match raw[3] {
        ATYP_V4 => (IpAddr::from(<[u8; 4]>::try_from(raw.get(4..8)?).ok()?), 4),
        ATYP_V6 => (
            IpAddr::from(<[u8; 16]>::try_from(raw.get(4..20)?).ok()?),
            16,
        ),
        _ => return None,
    };
    let port_at = 4 + addr_len;
    let port = u16::from_be_bytes([*raw.get(port_at)?, *raw.get(port_at + 1)?]);
    Some((SocketAddr::new(ip, port), raw.get(port_at + 2..)?))
}

fn proto_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("socks5: {}", msg.into()),
    )
}

fn reply_kind(code: u8) -> io::ErrorKind {
    match code {
        0x02 => io::ErrorKind::PermissionDenied,
        0x03 | 0x04 => io::ErrorKind::NetworkUnreachable,
        0x05 => io::ErrorKind::ConnectionRefused,
        0x06 => io::ErrorKind::TimedOut,
        0x07 | 0x08 => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::Other,
    }
}

fn reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "general failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "ttl expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown",
    }
}

/// The unspecified address of `addr`'s family, port 0.
fn unspecified_for(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use nettun_core::platform::NoopProtector;
    use tokio::net::TcpListener;

    use super::*;

    fn ctx() -> DialContext {
        DialContext::new(Arc::new(NoopProtector))
    }

    #[test]
    fn udp_header_roundtrip() {
        let dst: SocketAddr = "1.2.3.4:53".parse().unwrap();
        let mut pkt = vec![0, 0, 0];
        encode_addr(&mut pkt, &Destination::Ip(dst)).unwrap();
        pkt.extend_from_slice(b"hello");
        assert_eq!(decode_udp(&pkt), Some((dst, &b"hello"[..])));
        assert_eq!(decode_udp(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]), None); // fragment
        assert_eq!(decode_udp(&[0, 0]), None);
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut pkt = vec![0, 0, 0];
        encode_addr(&mut pkt, &Destination::Ip(v6)).unwrap();
        assert_eq!(decode_udp(&pkt), Some((v6, &b""[..])));
    }

    /// Fake proxy that accepts CONNECT to anything and echoes the stream.
    #[tokio::test]
    async fn tcp_connect_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[5, 1, 0, 1]);
            assert_eq!(&req[4..8], &[9, 9, 9, 9]);
            assert_eq!(u16::from_be_bytes([req[8], req[9]]), 443);
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let t = Socks5Transport::new(proxy_addr, None);
        let mut conn = t
            .dial_stream(&ctx(), Destination::Ip("9.9.9.9:443".parse().unwrap()))
            .await
            .unwrap();
        conn.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        conn.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
    }

    #[tokio::test]
    async fn rejects_refused_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let t = Socks5Transport::new(proxy_addr, None);
        let err = t
            .dial_stream(&ctx(), Destination::Ip("9.9.9.9:443".parse().unwrap()))
            .await
            .err()
            .expect("must fail");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// Fake proxy: UDP ASSOCIATE, then echo datagrams back with the header intact.
    #[tokio::test]
    async fn udp_associate_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);
            let p = relay_port.to_be_bytes();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, p[0], p[1]])
                .await
                .unwrap();
            let mut buf = [0u8; 1500];
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            relay.send_to(&buf[..n], from).await.unwrap();
            let _ = s.read_u8().await; // hold the control connection open until the client drops it
        });

        let t = Socks5Transport::new(proxy_addr, None);
        let conn = t.listen_packet(&ctx()).await.unwrap();
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        conn.send_to(b"query", dst).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, src) = conn.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"query");
        assert_eq!(src, dst);
    }
}
