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
//! The relay between the device and the transport.
//!
//! Two modes. For [`Transport::Dialers`] the device feeds `ipstack`, a userspace
//! TCP/IP implementation, and every TCP connection and UDP flow is handed to the
//! dialers. ICMP echo requests to the gateway addresses are answered locally, so
//! `ping 10.85.0.1` proves the path into the relay; every other ICMP packet is
//! dropped rather than faked, so `ping` to the world reports the truth. For
//! [`Transport::Packets`] raw IP packets are pumped both ways and nothing is
//! interpreted.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use ipstack::{
    IpNumber, IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream,
    IpStackUnknownTransport,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, trace};

use crate::device::DeviceIo;
use crate::error::{Error, Result};
use crate::split::{Decision, DirectDialer, Path, Resolver, Split};
use crate::stats::Counters;
use crate::transport::{
    Destination, DialContext, PacketConn, PacketListener, PacketTransport, StreamDialer, Transport,
};

const UDP_TIMEOUT: Duration = Duration::from_secs(60);
/// A UDP flow that has not received a single datagram back by then is closed: a
/// query to a dead resolver, or discovery chatter, should not hold transport
/// resources for the full idle timeout. The next outgoing datagram starts a new flow.
const UDP_UNANSWERED_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_TIMEOUT: Duration = Duration::from_secs(300);
const UDP_BUF: usize = 65535;
/// Upper bound on graceful closes that depend on the device still answering.
const GRACEFUL_CLOSE: Duration = Duration::from_secs(2);
/// How often a pending device-side close is polled again; see [`close_device_side`].
const CLOSE_POLL: Duration = Duration::from_millis(50);

pub(crate) struct Relay {
    pub device: DeviceIo,
    pub mtu: u16,
    /// Addresses whose ICMP echo requests are answered locally (dialers mode).
    pub echo_addrs: Vec<IpAddr>,
    /// Destinations dropped instead of dialed, on top of multicast and the limited
    /// broadcast: the device subnet's directed broadcast (`NetBIOS`, SSDP replies).
    pub drop_addrs: Vec<IpAddr>,
    pub transport: Transport,
    /// Split tunneling by name, when configured (dialers mode only).
    pub split: Option<Arc<Split>>,
    pub ctx: Arc<DialContext>,
    pub counters: Arc<Counters>,
    pub cancel: CancellationToken,
    /// Per-connection relay tasks. Teardown cancels them and waits here, so no task
    /// is left to be dropped by a runtime that is already shutting down: ipstack's
    /// stream `Drop` parks on the runtime, which deadlocks at that point.
    pub sessions: TaskTracker,
}

impl Relay {
    /// Runs until cancelled or until the device fails. Consumes the device.
    pub async fn run(self) -> Result<()> {
        let result = match self.transport {
            Transport::Dialers { stream, packet } => {
                run_dialers(
                    self.device,
                    self.mtu,
                    self.echo_addrs,
                    self.drop_addrs,
                    stream,
                    packet,
                    self.split,
                    self.ctx,
                    self.counters,
                    self.cancel,
                    self.sessions,
                )
                .await
            }
            Transport::Packets(t) => {
                run_packets(self.device, self.mtu, t, self.counters, self.cancel).await
            }
            Transport::DeviceHandoff(_) => {
                return Err(Error::Internal(
                    "relay started for a device-handoff transport".into(),
                ));
            }
        };
        debug!("relay stopped");
        result
    }
}

/// Multicast and broadcast destinations: nothing on the far side of a transport
/// can answer them, so they are dropped instead of dialed.
fn is_group_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_dialers(
    device: DeviceIo,
    mtu: u16,
    echo_addrs: Vec<IpAddr>,
    drop_addrs: Vec<IpAddr>,
    stream: Arc<dyn StreamDialer>,
    packet: Arc<dyn PacketListener>,
    split: Option<Arc<Split>>,
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
    sessions: TaskTracker,
) -> Result<()> {
    // nettun's resolver on the gateway address, when splitting by name.
    let resolver = split.as_ref().map(|s| {
        Arc::new(Resolver {
            split: s.clone(),
            tunnel: stream.clone(),
            ctx: ctx.clone(),
        })
    });
    let mut cfg = IpStackConfig::default();
    cfg.mtu(mtu)
        .map_err(|e| Error::InvalidConfig(e.to_string()))?;
    cfg.udp_timeout(UDP_TIMEOUT);
    let mut tcp = ipstack::TcpConfig::default();
    tcp.timeout = TCP_TIMEOUT;
    cfg.with_tcp_config(tcp);
    let mut stack = IpStack::new(cfg, device);

    loop {
        let accepted = tokio::select! {
            () = cancel.cancelled() => break,
            r = stack.accept() => r.map_err(|e| Error::Tun(format!("netstack: {e}")))?,
        };
        match accepted {
            IpStackStream::Tcp(tcp)
                if is_group_address(tcp.peer_addr().ip())
                    || drop_addrs.contains(&tcp.peer_addr().ip()) =>
            {
                trace!(dst = %tcp.peer_addr(), "dropping tcp to a group address");
            }
            IpStackStream::Tcp(tcp) => {
                let dst = tcp.peer_addr();
                let (dialer, target): (Arc<dyn StreamDialer>, Destination) = match &split {
                    None => (stream.clone(), Destination::Ip(dst)),
                    Some(split) if split.is_dns(dst) => {
                        let resolver = resolver.clone().expect("resolver exists with split");
                        sessions.spawn(crate::split::serve_tcp(tcp, resolver, cancel.clone()));
                        continue;
                    }
                    Some(split) => match split.decide(dst) {
                        Decision::Tunnel(target) => (stream.clone(), target),
                        Decision::Direct(target) => (split.direct.clone(), target),
                        Decision::Refuse => {
                            debug!(%dst, "refusing a connection to an unmapped synthetic address");
                            let mut tcp = tcp;
                            sessions.spawn(async move { close_device_side(&mut tcp, dst).await });
                            continue;
                        }
                    },
                };
                counters.tcp_sessions.fetch_add(1, Ordering::Relaxed);
                sessions.spawn(relay_tcp(
                    tcp,
                    dialer,
                    target,
                    ctx.clone(),
                    counters.clone(),
                    cancel.clone(),
                ));
            }
            // Discovery chatter (mDNS, LLMNR, SSDP) has no peer behind a transport;
            // dialing it costs a failed round trip per packet, and with blocking host
            // callbacks a thread each, enough to starve real dials.
            IpStackStream::Udp(udp)
                if is_group_address(udp.peer_addr().ip())
                    || drop_addrs.contains(&udp.peer_addr().ip()) =>
            {
                trace!(dst = %udp.peer_addr(), "dropping udp to a group address");
            }
            IpStackStream::Udp(udp) => {
                let dst = udp.peer_addr();
                let (path, target) = match &split {
                    None => (UdpPath::Tunnel(packet.clone()), Destination::Ip(dst)),
                    Some(split) if split.is_dns(dst) => {
                        let resolver = resolver.clone().expect("resolver exists with split");
                        sessions.spawn(crate::split::serve_udp(udp, resolver, cancel.clone()));
                        continue;
                    }
                    Some(split) => match split.decide(dst) {
                        Decision::Tunnel(target) => (UdpPath::Tunnel(packet.clone()), target),
                        Decision::Direct(target) => (UdpPath::Direct(split.direct.clone()), target),
                        Decision::Refuse => {
                            debug!(%dst, "dropping a datagram to an unmapped synthetic address");
                            continue;
                        }
                    },
                };
                counters.udp_sessions.fetch_add(1, Ordering::Relaxed);
                sessions.spawn(relay_udp(
                    udp,
                    path,
                    target,
                    split.as_ref().map(|s| (s.clone(), stream.clone())),
                    ctx.clone(),
                    counters.clone(),
                    cancel.clone(),
                ));
            }
            IpStackStream::UnknownTransport(u) => {
                if echo_addrs.contains(&u.dst_addr()) && answer_echo(&u) {
                    trace!(src = %u.src_addr(), dst = %u.dst_addr(), "answered icmp echo");
                } else {
                    trace!(proto = ?u.ip_protocol(), dst = %u.dst_addr(), "dropping non tcp/udp packet");
                }
            }
            IpStackStream::UnknownNetwork(p) => {
                trace!(len = p.len(), "dropping unknown network packet");
            }
        }
    }
    // Let the per-connection tasks close while the stack is still alive to answer
    // them; whatever is left gets dropped with the stack.
    sessions.close();
    let _ = tokio::time::timeout(GRACEFUL_CLOSE, sessions.wait()).await;
    Ok(())
}

/// Turn an ICMP or `ICMPv6` echo request into a reply sent back through the stack,
/// which swaps the IP addresses itself. Returns false for anything else.
fn answer_echo(u: &IpStackUnknownTransport) -> bool {
    let payload = u.payload();
    if payload.len() < 8 {
        return false;
    }
    match (u.src_addr(), u.dst_addr(), u.ip_protocol()) {
        (IpAddr::V4(_), IpAddr::V4(_), IpNumber::ICMP) if payload[0] == 8 && payload[1] == 0 => {
            let mut reply = payload.to_vec();
            reply[0] = 0; // echo reply
            reply[2..4].copy_from_slice(&[0, 0]);
            let sum = ones_complement(&reply, 0);
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            u.send(reply).is_ok()
        }
        (IpAddr::V6(src), IpAddr::V6(dst), IpNumber::IPV6_ICMP)
            if payload[0] == 128 && payload[1] == 0 =>
        {
            let mut reply = payload.to_vec();
            reply[0] = 129; // echo reply
            reply[2..4].copy_from_slice(&[0, 0]);
            // Pseudo-header of the reply: from the pinged address back to the sender.
            let mut acc = 0u32;
            for chunk in dst.octets().chunks(2).chain(src.octets().chunks(2)) {
                acc += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            let len = u32::try_from(reply.len()).unwrap_or(u32::MAX);
            acc += (len >> 16) + (len & 0xffff) + u32::from(IpNumber::IPV6_ICMP.0);
            let sum = ones_complement(&reply, acc);
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            u.send(reply).is_ok()
        }
        _ => false,
    }
}

/// Internet checksum of `data` starting from `acc`.
fn ones_complement(data: &[u8], mut acc: u32) -> u16 {
    for chunk in data.chunks(2) {
        acc += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    // The loop above folded the carries; the low 16 bits are the sum.
    !(u16::try_from(acc & 0xffff).unwrap_or(0))
}

/// Raw packet pump. One task per direction; the device is split in two halves.
async fn run_packets(
    device: DeviceIo,
    mtu: u16,
    transport: Arc<dyn PacketTransport>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(device);
    let buf_len = usize::from(mtu) + 64;

    let outbound = {
        let transport = transport.clone();
        let counters = counters.clone();
        async move {
            let mut buf = vec![0u8; buf_len];
            loop {
                let n = rd.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<(), io::Error>(());
                }
                transport.send(&buf[..n]).await?;
                counters.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    };
    let inbound = async move {
        let mut buf = vec![0u8; buf_len];
        loop {
            let n = transport.recv(&mut buf).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            wr.write_all(&buf[..n]).await?;
            counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };

    tokio::select! {
        () = cancel.cancelled() => Ok(()),
        r = outbound => r.map_err(|e| Error::Transport(format!("packet transport send: {e}"))),
        r = inbound => r.map_err(|e| Error::Transport(format!("packet transport recv: {e}"))),
    }
}

struct SessionGuard(Arc<Counters>);

impl SessionGuard {
    fn new(c: Arc<Counters>) -> Self {
        c.active_sessions.fetch_add(1, Ordering::Relaxed);
        Self(c)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn relay_tcp(
    mut local: IpStackTcpStream,
    dialer: Arc<dyn StreamDialer>,
    target: Destination,
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
) {
    let _guard = SessionGuard::new(counters.clone());
    let dst = local.peer_addr();
    let remote = tokio::select! {
        () = cancel.cancelled() => {
            close_device_side(&mut local, dst).await;
            return;
        }
        r = dialer.dial_stream(&ctx, target) => match r {
            Ok(r) => r,
            Err(e) => {
                debug!(%dst, error = %e, "stream dial failed");
                close_device_side(&mut local, dst).await;
                return;
            }
        },
    };
    let remote = Counted {
        inner: remote,
        counters,
    };
    // Each direction is copied on its own so that a half-close is passed on as
    // soon as one side finishes: the host's EOF becomes a FIN to the device (see
    // `close_device_side`), the device's FIN a shutdown of the host stream. The
    // halves are declared device first so that, dropped in reverse order below,
    // the host connection closes first: a blocking host read only returns once
    // its connection is closed.
    let (mut device_rd, mut device_wr) = tokio::io::split(local);
    let (mut host_rd, mut host_wr) = tokio::io::split(remote);
    let device_to_host = async {
        let r = tokio::io::copy(&mut device_rd, &mut host_wr).await;
        let _ = host_wr.shutdown().await;
        r
    };
    let host_to_device = async {
        let r = tokio::io::copy(&mut host_rd, &mut device_wr).await;
        close_device_side(&mut device_wr, dst).await;
        r
    };
    tokio::select! {
        () = cancel.cancelled() => {
            // Torn down: no graceful close, the device is going away.
            trace!(%dst, "tcp relay cancelled");
        }
        (to_host, to_device) = async { tokio::join!(device_to_host, host_to_device) } => {
            if let Err(e) = to_host.and(to_device) {
                trace!(%dst, error = %e, "tcp relay ended with error");
            }
        }
    }
}

/// Send the FIN to the device and wait for the close to complete, for at most
/// [`GRACEFUL_CLOSE`].
///
/// ipstack sends the FIN from `poll_shutdown` only while the connection is
/// established with nothing in flight, and it does not wake a pending shutdown
/// when either changes afterwards: the device's ACK of the last data arriving
/// after the host closed, or a handshake completing after the dial behind it
/// failed. One `shutdown()` call would then park until the bound expires and the
/// device would be left with a half-open connection, so the call is repeated at
/// short intervals; each repetition polls the state again.
async fn close_device_side<W: AsyncWrite + Unpin>(device: &mut W, dst: SocketAddr) {
    let deadline = tokio::time::Instant::now() + GRACEFUL_CLOSE;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            trace!(%dst, "device side did not close in time");
            return;
        }
        if tokio::time::timeout(left.min(CLOSE_POLL), device.shutdown())
            .await
            .is_ok()
        {
            return;
        }
    }
}

/// Where a UDP flow's socket comes from.
enum UdpPath {
    Tunnel(Arc<dyn PacketListener>),
    Direct(Arc<DirectDialer>),
}

async fn relay_udp(
    local: IpStackUdpStream,
    path: UdpPath,
    target: Destination,
    resolve: Option<(Arc<Split>, Arc<dyn StreamDialer>)>,
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
) {
    let _guard = SessionGuard::new(counters.clone());
    // Datagrams need an address: a name on a split path is resolved on that path.
    let dst = match target {
        Destination::Ip(addr) => addr,
        Destination::Name { host, port } => {
            let Some((split, tunnel)) = resolve else {
                return;
            };
            let which = match &path {
                UdpPath::Tunnel(_) => Path::Tunnel,
                UdpPath::Direct(_) => Path::Direct,
            };
            let resolved = tokio::select! {
                () = cancel.cancelled() => return,
                r = split.resolve(which, tunnel.as_ref(), &ctx, &host) => r,
            };
            match resolved {
                Ok(ip) => SocketAddr::new(ip, port),
                Err(e) => {
                    debug!(%host, ?which, error = %e, "name resolution for a udp flow failed");
                    return;
                }
            }
        }
    };
    let opened = async {
        match &path {
            UdpPath::Tunnel(listener) => listener.listen_packet(&ctx).await,
            UdpPath::Direct(direct) => direct.packet_conn(&ctx, dst).await,
        }
    };
    let remote: Arc<dyn PacketConn> = tokio::select! {
        () = cancel.cancelled() => return,
        r = opened => match r {
            Ok(r) => Arc::from(r),
            Err(e) => {
                debug!(%dst, error = %e, "packet listen failed");
                return;
            }
        },
    };
    let (rd, wr) = tokio::io::split(local);
    let answered = Arc::new(AtomicBool::new(false));
    let unanswered = {
        let answered = answered.clone();
        async move {
            tokio::time::sleep(UDP_UNANSWERED_TIMEOUT).await;
            if !answered.load(Ordering::Relaxed) {
                return;
            }
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = cancel.cancelled() => {}
        r = udp_outbound(rd, remote.clone(), dst, counters.clone()) => {
            if let Err(e) = r { trace!(%dst, error = %e, "udp outbound ended"); }
        }
        r = udp_inbound(wr, remote.clone(), dst, counters, answered) => {
            if let Err(e) = r { trace!(%dst, error = %e, "udp inbound ended"); }
        }
        () = unanswered => { trace!(%dst, "udp flow unanswered, closing"); }
    }
    // The futures above are gone; this is the last reference, so the transport's
    // socket closes now and unblocks any pending host receive.
    drop(remote);
}

/// Device to transport: each read from the stack is one datagram.
async fn udp_outbound(
    mut rd: tokio::io::ReadHalf<IpStackUdpStream>,
    remote: Arc<dyn PacketConn>,
    dst: SocketAddr,
    counters: Arc<Counters>,
) -> io::Result<()> {
    let mut buf = vec![0u8; UDP_BUF];
    loop {
        let n = rd.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        remote.send_to(&buf[..n], dst).await?;
        counters.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Transport to device: each write to the stack is one datagram. The stack keys
/// flows by 4-tuple, so only datagrams from the flow's destination can be delivered.
async fn udp_inbound(
    mut wr: tokio::io::WriteHalf<IpStackUdpStream>,
    remote: Arc<dyn PacketConn>,
    dst: SocketAddr,
    counters: Arc<Counters>,
    answered: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut buf = vec![0u8; UDP_BUF];
    loop {
        let (n, src) = remote.recv_from(&mut buf).await?;
        if src != dst {
            trace!(%src, %dst, "dropping datagram from unexpected source");
            continue;
        }
        answered.store(true, Ordering::Relaxed);
        wr.write_all(&buf[..n]).await?;
        counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// Wraps the transport side of a TCP relay to count bytes as they move.
struct Counted<T> {
    inner: T,
    counters: Arc<Counters>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len() - before;
            self.counters
                .rx_bytes
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            self.counters
                .tx_bytes
                .fetch_add(*n as u64, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::ones_complement;

    #[test]
    fn checksum_matches_a_known_icmp_echo() {
        // Echo request, id 1, seq 1, no payload; checksum field zeroed.
        let req = [8u8, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(ones_complement(&req, 0), 0xf7fd);
        // The reply (type 0) differs by 8 in the first word.
        let rep = [0u8, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(ones_complement(&rep, 0), 0xfffd);
        // A packet with a correct checksum sums to zero.
        let full = [8u8, 0, 0xf7, 0xfd, 0, 1, 0, 1];
        assert_eq!(ones_complement(&full, 0), 0);
        // Odd length pads with a zero byte.
        assert_eq!(
            ones_complement(&[0x12, 0x34, 0x56], 0),
            !(0x1234u16.wrapping_add(0x5600))
        );
    }
}
