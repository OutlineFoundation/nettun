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
//! Non-blocking callbacks: the host functions return [`WOULD_BLOCK`] instead of
//! blocking and the host calls `nettun_transport_wake` when a handle is ready.
//! [`Wakers`] keeps the registered wakers per handle; every poll registers before
//! asking the host, so a wake landing in between is never lost.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use crate::{READY_READ, READY_WRITE, WOULD_BLOCK};

use nettun_core::transport::{BoxFuture, PacketConn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use nettun_core::transport::Destination;

use super::{Vt, addr_cstring, host_err, host_len, parse_host_addr};

/// Wakers of the non-blocking dialers shape, keyed by host handle. A poll registers
/// its waker *before* calling the host, so a wake that lands in between is not lost.
#[derive(Default)]
pub(crate) struct Wakers(parking_lot::Mutex<HashMap<u64, Slot>>);

#[derive(Default)]
struct Slot {
    read: Option<Waker>,
    write: Option<Waker>,
}

impl Wakers {
    pub(super) fn register(&self, handle: u64, ready: u32, waker: &Waker) {
        let mut map = self.0.lock();
        let slot = map.entry(handle).or_default();
        let target = if ready == READY_READ {
            &mut slot.read
        } else {
            &mut slot.write
        };
        if !target.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *target = Some(waker.clone());
        }
    }

    pub(super) fn remove(&self, handle: u64) {
        self.0.lock().remove(&handle);
    }

    /// Wake the polls waiting on `handle` for the directions in `ready`.
    pub fn wake(&self, handle: u64, ready: u32) {
        let (read, write) = {
            let mut map = self.0.lock();
            match map.get_mut(&handle) {
                Some(slot) => (
                    (ready & READY_READ != 0)
                        .then(|| slot.read.take())
                        .flatten(),
                    (ready & READY_WRITE != 0)
                        .then(|| slot.write.take())
                        .flatten(),
                ),
                None => (None, None),
            }
        };
        if let Some(w) = read {
            w.wake();
        }
        if let Some(w) = write {
            w.wake();
        }
    }
}

/// A stream over non-blocking host callbacks, driven on nettun's I/O threads.
///
/// Every poll registers its waker first and then asks the host, so a wake landing
/// between the two reaches the registered waker and the poll simply runs again.
pub(super) struct ReadyStream {
    vt: Vt,
    handle: u64,
    wakers: Arc<Wakers>,
    closed: bool,
}

impl ReadyStream {
    pub(super) fn new(vt: Vt, handle: u64, wakers: Arc<Wakers>) -> Self {
        Self {
            vt,
            handle,
            wakers,
            closed: false,
        }
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.wakers.remove(self.handle);
            if let Some(f) = self.vt.0.close_stream {
                // SAFETY: host contract; called once.
                unsafe { f(self.vt.ud(), self.handle) };
            }
        }
    }
}

impl Drop for ReadyStream {
    fn drop(&mut self) {
        self.close();
    }
}

impl AsyncRead for ReadyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        self.wakers.register(self.handle, READY_READ, cx.waker());
        let f = self.vt.0.read_stream.expect("checked at build");
        let dst = buf.initialize_unfilled();
        // SAFETY: host contract; `dst` outlives the call.
        let n = unsafe { f(self.vt.ud(), self.handle, dst.as_mut_ptr(), dst.len()) };
        if n == WOULD_BLOCK {
            return Poll::Pending;
        }
        if n < 0 {
            return Poll::Ready(Err(host_err("read_stream", n)));
        }
        let n = host_len(n).min(dst.len());
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ReadyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        self.wakers.register(self.handle, READY_WRITE, cx.waker());
        let f = self.vt.0.write_stream.expect("checked at build");
        // SAFETY: host contract; `data` outlives the call.
        let n = unsafe { f(self.vt.ud(), self.handle, data.as_ptr(), data.len()) };
        if n == WOULD_BLOCK {
            return Poll::Pending;
        }
        if n < 0 {
            return Poll::Ready(Err(host_err("write_stream", n)));
        }
        Poll::Ready(Ok(host_len(n).min(data.len())))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

/// A packet socket over non-blocking host callbacks.
pub(super) struct ReadyPacket {
    pub(super) vt: Vt,
    pub(super) handle: u64,
    pub(super) wakers: Arc<Wakers>,
}

impl Drop for ReadyPacket {
    fn drop(&mut self) {
        self.wakers.remove(self.handle);
        if let Some(f) = self.vt.0.close_packet {
            // SAFETY: host contract; called once.
            unsafe { f(self.vt.ud(), self.handle) };
        }
    }
}

impl PacketConn for ReadyPacket {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>> {
        let addr = addr_cstring(&Destination::Ip(dst));
        let f = self.vt.0.send_packet_to.expect("checked at build");
        Box::pin(std::future::poll_fn(move |cx| {
            self.wakers.register(self.handle, READY_WRITE, cx.waker());
            // SAFETY: host contract; buf and addr outlive the call.
            let n = unsafe {
                f(
                    self.vt.ud(),
                    self.handle,
                    buf.as_ptr(),
                    buf.len(),
                    addr.as_ptr(),
                )
            };
            if n == WOULD_BLOCK {
                Poll::Pending
            } else if n < 0 {
                Poll::Ready(Err(host_err("send_packet_to", n)))
            } else {
                Poll::Ready(Ok(()))
            }
        }))
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        let f = self.vt.0.recv_packet_from.expect("checked at build");
        Box::pin(std::future::poll_fn(move |cx| {
            self.wakers.register(self.handle, READY_READ, cx.waker());
            let mut addr = [0u8; 64];
            // SAFETY: host contract; both buffers outlive the call.
            let n = unsafe {
                f(
                    self.vt.ud(),
                    self.handle,
                    buf.as_mut_ptr(),
                    buf.len(),
                    addr.as_mut_ptr().cast(),
                    addr.len(),
                )
            };
            if n == WOULD_BLOCK {
                return Poll::Pending;
            }
            if n < 0 {
                return Poll::Ready(Err(host_err("recv_packet_from", n)));
            }
            let n = host_len(n).min(buf.len());
            Poll::Ready(parse_host_addr(&addr).map(|src| (n, src)))
        }))
    }
}
