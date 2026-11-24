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
//!
//! Layout: this file holds `Relay` and the dialers-mode dispatch loop (one
//! decision per flow: DNS to the gateway, split by name, otherwise the transport);
//! `tcp` and `udp` relay one flow each, `icmp` answers echo, `packets` is the raw
//! pump of the packets mode, `counters` the byte and session accounting.

mod counters;
mod icmp;
mod packets;
mod tcp;
mod udp;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ipstack::{IpStack, IpStackConfig, IpStackStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, trace};

use crate::device::DeviceIo;
use crate::error::{Error, Result};
use crate::split::{Decision, Resolver, Split};
use crate::stats::Counters;
use crate::transport::{Destination, DialContext, PacketListener, StreamDialer, Transport};
use icmp::answer_echo;
use packets::run_packets;
use tcp::{close_device_side, relay_tcp};
use udp::{UdpPath, relay_udp};

pub(super) const UDP_TIMEOUT: Duration = Duration::from_secs(60);
/// A UDP flow that has not received a single datagram back by then is closed: a
/// query to a dead resolver, or discovery chatter, should not hold transport
/// resources for the full idle timeout. The next outgoing datagram starts a new flow.
pub(super) const UDP_UNANSWERED_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const TCP_TIMEOUT: Duration = Duration::from_secs(300);
pub(super) const UDP_BUF: usize = 65535;
/// Upper bound on graceful closes that depend on the device still answering.
pub(super) const GRACEFUL_CLOSE: Duration = Duration::from_secs(2);
/// How often a pending device-side close is polled again; see [`close_device_side`].
pub(super) const CLOSE_POLL: Duration = Duration::from_millis(50);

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
                let (dialer, target, lease): (Arc<dyn StreamDialer>, Destination, _) = match &split
                {
                    None => (stream.clone(), Destination::Ip(dst), None),
                    Some(split) if split.is_dns(dst) => {
                        let resolver = resolver.clone().expect("resolver exists with split");
                        sessions.spawn(crate::split::serve_tcp(tcp, resolver, cancel.clone()));
                        continue;
                    }
                    Some(split) => match split.decide(dst) {
                        Decision::Tunnel(target, lease) => (stream.clone(), target, lease),
                        Decision::Direct(target, lease) => (split.direct.clone(), target, lease),
                        Decision::Refuse => {
                            debug!(%dst, "refusing a connection to an unmapped synthetic address");
                            let mut tcp = tcp;
                            sessions.spawn(async move { close_device_side(&mut tcp, dst).await });
                            continue;
                        }
                    },
                };
                counters.tcp_sessions.fetch_add(1, Ordering::Relaxed);
                let relay = relay_tcp(
                    tcp,
                    dialer,
                    target,
                    ctx.clone(),
                    counters.clone(),
                    cancel.clone(),
                );
                // A synthetic address keeps its name for as long as the flow lives.
                sessions.spawn(async move {
                    let _lease = lease;
                    relay.await;
                });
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
                let (path, target, lease) = match &split {
                    None => (UdpPath::Tunnel(packet.clone()), Destination::Ip(dst), None),
                    Some(split) if split.is_dns(dst) => {
                        let resolver = resolver.clone().expect("resolver exists with split");
                        sessions.spawn(crate::split::serve_udp(udp, resolver, cancel.clone()));
                        continue;
                    }
                    Some(split) => match split.decide(dst) {
                        Decision::Tunnel(target, lease) => {
                            (UdpPath::Tunnel(packet.clone()), target, lease)
                        }
                        Decision::Direct(target, lease) => {
                            (UdpPath::Direct(split.direct.clone()), target, lease)
                        }
                        Decision::Refuse => {
                            debug!(%dst, "dropping a datagram to an unmapped synthetic address");
                            continue;
                        }
                    },
                };
                counters.udp_sessions.fetch_add(1, Ordering::Relaxed);
                let relay = relay_udp(
                    udp,
                    path,
                    target,
                    split.as_ref().map(|s| (s.clone(), stream.clone())),
                    ctx.clone(),
                    counters.clone(),
                    cancel.clone(),
                );
                sessions.spawn(async move {
                    let _lease = lease;
                    relay.await;
                });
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
