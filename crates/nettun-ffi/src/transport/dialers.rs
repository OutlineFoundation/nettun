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
//! The dialers shape: one [`StreamDialer`] and [`PacketListener`] over the vtable,
//! choosing the mechanism per vtable: socket handoff (`handoff`), blocking callbacks
//! (`blocking`) or non-blocking callbacks (`nonblocking`). The blocking mechanism is
//! budgeted here: an idle blocking read holds one of tokio's blocking threads.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use nettun_core::transport::{
    BoxFuture, DialContext, PacketConn, PacketListener, StreamConn, StreamDialer,
};
use tokio::sync::Semaphore;

use super::blocking::{CallbackPacket, CallbackStream};
use super::handoff::{FdPacket, adopt_tcp, adopt_udp};
use super::nonblocking::{ReadyPacket, ReadyStream, Wakers};
use super::{Vt, addr_cstring};

pub(super) struct FfiDialers {
    pub(super) vt: Vt,
    pub(super) fd_shape: bool,
    /// Set for the non-blocking callback shape.
    pub(super) wakers: Option<Arc<Wakers>>,
    /// Set for the blocking callback shape.
    pub(super) budget: Option<BlockingBudget>,
}

/// Every blocking host callback occupies one of tokio's blocking threads (512 by
/// default) for as long as it runs, and an idle `read_stream` or `recv_packet_from`
/// runs until its connection closes. Without a cap, enough idle flows leave no
/// thread for the next `open_stream`, and new connections hang. The cap keeps
/// headroom: streams wait briefly for a slot, packet flows are refused at once (the
/// device retries the next datagram as a new flow).
pub(super) struct BlockingBudget {
    streams: Arc<Semaphore>,
    packets: Arc<Semaphore>,
}

const BLOCKING_STREAM_LIMIT: usize = 192;
const BLOCKING_PACKET_LIMIT: usize = 128;
const BLOCKING_STREAM_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

impl BlockingBudget {
    pub(super) fn new() -> Self {
        Self {
            streams: Arc::new(Semaphore::new(BLOCKING_STREAM_LIMIT)),
            packets: Arc::new(Semaphore::new(BLOCKING_PACKET_LIMIT)),
        }
    }
}

impl StreamDialer for FfiDialers {
    fn dial_stream<'a>(
        &'a self,
        _ctx: &'a DialContext,
        dst: SocketAddr,
    ) -> BoxFuture<'a, io::Result<Box<dyn StreamConn>>> {
        Box::pin(async move {
            let vt = self.vt;
            let addr = addr_cstring(dst);
            if self.fd_shape {
                let f = vt.0.dial_stream.expect("checked at build");
                // SAFETY: host contract; the address string outlives the call.
                let fd = tokio::task::spawn_blocking(move || unsafe { f(vt.ud(), addr.as_ptr()) })
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if fd < 0 {
                    return Err(io::Error::other("host dial_stream returned -1"));
                }
                let stream = adopt_tcp(fd)?;
                Ok(Box::new(stream) as Box<dyn StreamConn>)
            } else if let Some(wakers) = &self.wakers {
                let f = vt.0.open_stream.expect("checked at build");
                // SAFETY: host contract; the host promised not to block.
                let h = unsafe { f(vt.ud(), addr.as_ptr()) };
                if h == 0 {
                    return Err(io::Error::other("host open_stream returned 0"));
                }
                Ok(Box::new(ReadyStream::new(vt, h, wakers.clone())) as Box<dyn StreamConn>)
            } else {
                let budget = self.budget.as_ref().expect("blocking shape");
                let permit = tokio::time::timeout(
                    BLOCKING_STREAM_WAIT,
                    budget.streams.clone().acquire_owned(),
                )
                .await
                .map_err(|_| io::Error::other("blocking host callbacks: too many open streams"))?
                .expect("semaphore is never closed");
                let f = vt.0.open_stream.expect("checked at build");
                // SAFETY: as above.
                let h = tokio::task::spawn_blocking(move || unsafe { f(vt.ud(), addr.as_ptr()) })
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if h == 0 {
                    return Err(io::Error::other("host open_stream returned 0"));
                }
                Ok(Box::new(CallbackStream::new(vt, h, permit)) as Box<dyn StreamConn>)
            }
        })
    }
}

impl PacketListener for FfiDialers {
    fn listen_packet<'a>(
        &'a self,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            let vt = self.vt;
            if self.fd_shape {
                let f = vt.0.listen_packet.expect("checked at build");
                // SAFETY: host contract.
                let fd = tokio::task::spawn_blocking(move || unsafe { f(vt.ud()) })
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if fd < 0 {
                    return Err(io::Error::other("host listen_packet returned -1"));
                }
                Ok(Box::new(FdPacket(adopt_udp(fd)?)) as Box<dyn PacketConn>)
            } else if let Some(wakers) = &self.wakers {
                let f = vt.0.open_packet.expect("checked at build");
                // SAFETY: host contract; the host promised not to block.
                let h = unsafe { f(vt.ud()) };
                if h == 0 {
                    return Err(io::Error::other("host open_packet returned 0"));
                }
                Ok(Box::new(ReadyPacket {
                    vt,
                    handle: h,
                    wakers: wakers.clone(),
                }) as Box<dyn PacketConn>)
            } else {
                let budget = self.budget.as_ref().expect("blocking shape");
                let permit = budget.packets.clone().try_acquire_owned().map_err(|_| {
                    io::Error::other("blocking host callbacks: too many open packet sockets")
                })?;
                let f = vt.0.open_packet.expect("checked at build");
                // SAFETY: host contract.
                let h = tokio::task::spawn_blocking(move || unsafe { f(vt.ud()) })
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if h == 0 {
                    return Err(io::Error::other("host open_packet returned 0"));
                }
                Ok(Box::new(CallbackPacket {
                    vt,
                    handle: h,
                    _permit: permit,
                }) as Box<dyn PacketConn>)
            }
        })
    }
}
