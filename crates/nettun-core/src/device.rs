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
//! The device as the relay sees it: an async stream of IP packets.
//!
//! Two backings. [`DeviceIo::Tun`] wraps a real TUN device, created by nettun or
//! adopted from a host fd. [`DeviceIo::Pipe`] has no fd at all: the host pushes
//! inbound packets through [`PacketInjector`] and receives outbound ones through a
//! [`PacketSink`]. That is how iOS Network Extensions work, where no descriptor is
//! available and the extension reads and writes packet arrays.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Receives packets leaving the device when the device is host-driven.
pub trait PacketSink: Send + Sync + 'static {
    /// One outbound IP packet; the slice is valid only for the duration of the call.
    /// Called from the relay itself, one packet at a time: return quickly and never
    /// block, or every flow waits.
    fn send(&self, packet: &[u8]);
}

impl<F> PacketSink for F
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    fn send(&self, packet: &[u8]) {
        self(packet);
    }
}

/// Inbound packets the host read from its device go here. Dropped if the relay is
/// more than `QUEUE` packets behind, like a real device would.
#[derive(Clone)]
pub(crate) struct PacketInjector(mpsc::Sender<Bytes>);

const QUEUE: usize = 512;

impl PacketInjector {
    pub fn inject(&self, packet: &[u8]) -> bool {
        self.0.try_send(Bytes::copy_from_slice(packet)).is_ok()
    }
}

pub(crate) struct PacketPipe {
    rx: mpsc::Receiver<Bytes>,
    sink: Arc<dyn PacketSink>,
}

impl PacketPipe {
    pub fn new(sink: Arc<dyn PacketSink>) -> (Self, PacketInjector) {
        let (tx, rx) = mpsc::channel(QUEUE);
        (Self { rx, sink }, PacketInjector(tx))
    }
}

pub(crate) enum DeviceIo {
    Tun(tun::AsyncDevice),
    Pipe(PacketPipe),
}

impl AsyncRead for DeviceIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            DeviceIo::Tun(d) => Pin::new(d).poll_read(cx, buf),
            DeviceIo::Pipe(p) => match p.rx.poll_recv(cx) {
                Poll::Ready(Some(pkt)) => {
                    let n = pkt.len().min(buf.remaining());
                    buf.put_slice(&pkt[..n]);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(None) => Poll::Ready(Ok(())), // injector dropped: EOF
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl AsyncWrite for DeviceIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            DeviceIo::Tun(d) => Pin::new(d).poll_write(cx, buf),
            DeviceIo::Pipe(p) => {
                p.sink.send(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            DeviceIo::Tun(d) => Pin::new(d).poll_flush(cx),
            DeviceIo::Pipe(_) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            DeviceIo::Tun(d) => Pin::new(d).poll_shutdown(cx),
            DeviceIo::Pipe(_) => Poll::Ready(Ok(())),
        }
    }
}
