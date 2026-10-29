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
//! Blocking callbacks: every read, write, send and receive is a host function
//! that blocks, run on tokio's blocking pool. Works from any language and for
//! connections that are not OS sockets; costs a thread per in-flight operation.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use nettun_core::transport::{BoxFuture, PacketConn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;

use nettun_core::transport::Destination;

use super::{Vt, addr_cstring, host_err, host_len, parse_host_addr};

/// A stream whose reads and writes are blocking host callbacks run on the blocking pool.
pub(super) struct CallbackStream {
    vt: Vt,
    handle: u64,
    read: Option<JoinHandle<(Vec<u8>, isize)>>,
    write: Option<JoinHandle<isize>>,
    closed: bool,
    _permit: OwnedSemaphorePermit,
}

impl CallbackStream {
    pub(super) fn new(vt: Vt, handle: u64, permit: OwnedSemaphorePermit) -> Self {
        Self {
            vt,
            handle,
            read: None,
            write: None,
            closed: false,
            _permit: permit,
        }
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            if let Some(f) = self.vt.0.close_stream {
                // SAFETY: host contract; called once.
                unsafe { f(self.vt.ud(), self.handle) };
            }
        }
    }
}

impl Drop for CallbackStream {
    fn drop(&mut self) {
        self.close();
    }
}

impl AsyncRead for CallbackStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read.is_none() {
            let vt = self.vt;
            let h = self.handle;
            let len = buf.remaining().min(64 * 1024);
            let f = vt.0.read_stream.expect("checked at build");
            self.read = Some(tokio::task::spawn_blocking(move || {
                let mut tmp = vec![0u8; len];
                // SAFETY: host contract; tmp outlives the call.
                let n = unsafe { f(vt.ud(), h, tmp.as_mut_ptr(), len) };
                (tmp, n)
            }));
        }
        let task = self.read.as_mut().expect("set above");
        match Pin::new(task).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.read = None;
                Poll::Ready(Err(io::Error::other(e.to_string())))
            }
            Poll::Ready(Ok((tmp, n))) => {
                self.read = None;
                if n < 0 {
                    return Poll::Ready(Err(host_err("read_stream", n)));
                }
                let n = host_len(n).min(buf.remaining());
                buf.put_slice(&tmp[..n]);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for CallbackStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write.is_none() {
            let vt = self.vt;
            let h = self.handle;
            let owned = data.to_vec();
            let f = vt.0.write_stream.expect("checked at build");
            self.write = Some(tokio::task::spawn_blocking(move || {
                // SAFETY: host contract; owned outlives the call.
                unsafe { f(vt.ud(), h, owned.as_ptr(), owned.len()) }
            }));
        }
        let task = self.write.as_mut().expect("set above");
        match Pin::new(task).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.write = None;
                Poll::Ready(Err(io::Error::other(e.to_string())))
            }
            Poll::Ready(Ok(n)) => {
                self.write = None;
                if n < 0 {
                    return Poll::Ready(Err(host_err("write_stream", n)));
                }
                // The caller may pass a different slice next time; report what the host
                // took of this one, capped at what we were given.
                Poll::Ready(Ok(host_len(n).min(data.len())))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

pub(super) struct CallbackPacket {
    pub(super) vt: Vt,
    pub(super) handle: u64,
    pub(super) _permit: OwnedSemaphorePermit,
}

impl Drop for CallbackPacket {
    fn drop(&mut self) {
        if let Some(f) = self.vt.0.close_packet {
            // SAFETY: host contract; called once.
            unsafe { f(self.vt.ud(), self.handle) };
        }
    }
}

impl PacketConn for CallbackPacket {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let vt = self.vt;
            let h = self.handle;
            let owned = buf.to_vec();
            let addr = addr_cstring(&Destination::Ip(dst));
            let f = vt.0.send_packet_to.expect("checked at build");
            // SAFETY: host contract; owned and addr outlive the call.
            let n = tokio::task::spawn_blocking(move || unsafe {
                f(vt.ud(), h, owned.as_ptr(), owned.len(), addr.as_ptr())
            })
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
            if n < 0 {
                Err(host_err("send_packet_to", n))
            } else {
                Ok(())
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let vt = self.vt;
            let h = self.handle;
            let len = buf.len();
            let f = vt.0.recv_packet_from.expect("checked at build");
            let (tmp, addr, n) = tokio::task::spawn_blocking(move || {
                let mut tmp = vec![0u8; len];
                let mut addr = vec![0u8; 64];
                // SAFETY: host contract; both buffers outlive the call.
                let n = unsafe {
                    f(
                        vt.ud(),
                        h,
                        tmp.as_mut_ptr(),
                        len,
                        addr.as_mut_ptr().cast(),
                        addr.len(),
                    )
                };
                (tmp, addr, n)
            })
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
            if n < 0 {
                return Err(host_err("recv_packet_from", n));
            }
            let n = host_len(n).min(len);
            buf[..n].copy_from_slice(&tmp[..n]);
            Ok((n, parse_host_addr(&addr)?))
        })
    }
}
