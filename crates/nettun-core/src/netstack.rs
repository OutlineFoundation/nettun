//! The relay between the device and the transport.
//!
//! Two modes. For [`Transport::Dialers`] the device feeds `ipstack`, a userspace
//! TCP/IP implementation, and every TCP connection and UDP flow is handed to the
//! dialers. ICMP and other transports are dropped; echo replies are deliberately not
//! faked so `ping` reports the truth. For [`Transport::Packets`] raw IP packets are
//! pumped both ways and nothing is interpreted.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use crate::device::DeviceIo;
use crate::error::{Error, Result};
use crate::stats::Counters;
use crate::transport::{
    DialContext, PacketConn, PacketListener, PacketTransport, StreamDialer, Transport,
};

const UDP_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_TIMEOUT: Duration = Duration::from_secs(300);
const UDP_BUF: usize = 65535;

pub(crate) struct Relay {
    pub device: DeviceIo,
    pub mtu: u16,
    pub transport: Transport,
    pub ctx: Arc<DialContext>,
    pub counters: Arc<Counters>,
    pub cancel: CancellationToken,
}

impl Relay {
    /// Runs until cancelled or until the device fails. Consumes the device.
    pub async fn run(self) -> Result<()> {
        let result = match self.transport {
            Transport::Dialers { stream, packet } => {
                run_dialers(
                    self.device,
                    self.mtu,
                    stream,
                    packet,
                    self.ctx,
                    self.counters,
                    self.cancel,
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

async fn run_dialers(
    device: DeviceIo,
    mtu: u16,
    stream: Arc<dyn StreamDialer>,
    packet: Arc<dyn PacketListener>,
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
) -> Result<()> {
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
            _ = cancel.cancelled() => break,
            r = stack.accept() => r.map_err(|e| Error::Tun(format!("netstack: {e}")))?,
        };
        match accepted {
            IpStackStream::Tcp(tcp) => {
                counters.tcp_sessions.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(relay_tcp(
                    tcp,
                    stream.clone(),
                    ctx.clone(),
                    counters.clone(),
                ));
            }
            IpStackStream::Udp(udp) => {
                counters.udp_sessions.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(relay_udp(
                    udp,
                    packet.clone(),
                    ctx.clone(),
                    counters.clone(),
                ));
            }
            IpStackStream::UnknownTransport(u) => {
                trace!(proto = ?u.ip_protocol(), dst = %u.dst_addr(), "dropping non tcp/udp packet");
            }
            IpStackStream::UnknownNetwork(p) => {
                trace!(len = p.len(), "dropping unknown network packet");
            }
        }
    }
    Ok(())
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
        _ = cancel.cancelled() => Ok(()),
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
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
) {
    let _guard = SessionGuard::new(counters.clone());
    let dst = local.peer_addr();
    let remote = match dialer.dial_stream(&ctx, dst).await {
        Ok(r) => r,
        Err(e) => {
            debug!(%dst, error = %e, "stream dial failed");
            let _ = local.shutdown().await;
            return;
        }
    };
    let mut remote = Counted {
        inner: remote,
        counters,
    };
    if let Err(e) = tokio::io::copy_bidirectional(&mut local, &mut remote).await {
        trace!(%dst, error = %e, "tcp relay ended with error");
    }
    let _ = remote.shutdown().await;
    let _ = local.shutdown().await;
}

async fn relay_udp(
    local: IpStackUdpStream,
    listener: Arc<dyn PacketListener>,
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
) {
    let _guard = SessionGuard::new(counters.clone());
    let dst = local.peer_addr();
    let remote: Arc<dyn PacketConn> = match listener.listen_packet(&ctx).await {
        Ok(r) => Arc::from(r),
        Err(e) => {
            debug!(%dst, error = %e, "packet listen failed");
            return;
        }
    };
    let (rd, wr) = tokio::io::split(local);
    tokio::select! {
        r = udp_outbound(rd, remote.clone(), dst, counters.clone()) => {
            if let Err(e) = r { trace!(%dst, error = %e, "udp outbound ended"); }
        }
        r = udp_inbound(wr, remote, dst, counters) => {
            if let Err(e) = r { trace!(%dst, error = %e, "udp inbound ended"); }
        }
    }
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
) -> io::Result<()> {
    let mut buf = vec![0u8; UDP_BUF];
    loop {
        let (n, src) = remote.recv_from(&mut buf).await?;
        if src != dst {
            trace!(%src, %dst, "dropping datagram from unexpected source");
            continue;
        }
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
