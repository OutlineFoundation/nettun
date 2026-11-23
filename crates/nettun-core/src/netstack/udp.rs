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
//! One UDP flow: a socket from the tunnel or the direct path, datagrams copied
//! both ways, closed when idle or when nothing ever answers.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ipstack::IpStackUdpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use super::counters::SessionGuard;
use super::{UDP_BUF, UDP_UNANSWERED_TIMEOUT};
use crate::split::{DirectDialer, Path, Split};
use crate::stats::Counters;
use crate::transport::{Destination, DialContext, PacketConn, PacketListener, StreamDialer};

/// Where a UDP flow's socket comes from.
pub(super) enum UdpPath {
    Tunnel(Arc<dyn PacketListener>),
    Direct(Arc<DirectDialer>),
}

pub(super) async fn relay_udp(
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
pub(super) async fn udp_outbound(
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
        // Counted before it is handed over, as in the packets mode: the host
        // never holds a datagram the counters do not show yet.
        counters.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        remote.send_to(&buf[..n], dst).await?;
    }
}

/// Transport to device: each write to the stack is one datagram. The stack keys
/// flows by 4-tuple, so only datagrams from the flow's destination can be delivered.
pub(super) async fn udp_inbound(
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
        counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        wr.write_all(&buf[..n]).await?;
    }
}
