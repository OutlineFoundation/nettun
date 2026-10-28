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
//! The packets shape: raw IP both ways, over a descriptor the host hands over
//! (`packet_fd`) or over `send_packet` plus `nettun_transport_inject`.

use std::io;

use nettun_core::transport::{BoxFuture, PacketTransport};
use tokio::sync::mpsc;

#[cfg(unix)]
use nettun_core::RawFd;

use super::Vt;
#[cfg(unix)]
use super::host_len;

/// Inbound queue for the `send_packet` + `nettun_transport_inject` shape.
pub(crate) struct TransportInjector(pub(super) mpsc::Sender<Vec<u8>>);

impl TransportInjector {
    pub fn inject(&self, packet: &[u8]) -> bool {
        self.0.try_send(packet.to_vec()).is_ok()
    }
}

/// Raw IP packets over a descriptor, one packet per read or write.
#[cfg(unix)]
pub(super) struct FdPacketTransport {
    /// Taken on first use: `nettun_new` runs outside the tunnel's runtime, and the
    /// reactor registration must happen inside it.
    pending: std::sync::Mutex<Option<std::os::fd::OwnedFd>>,
    fd: tokio::sync::OnceCell<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
}

#[cfg(unix)]
impl FdPacketTransport {
    pub(super) fn new(fd: i64) -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        let raw = RawFd::try_from(fd).map_err(|_| io::Error::other("fd out of range"))?;
        // SAFETY: the host handed us ownership.
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        // SAFETY: valid descriptor; fcntl only changes flags.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            pending: std::sync::Mutex::new(Some(owned)),
            fd: tokio::sync::OnceCell::new(),
        })
    }

    /// Register with the current runtime on first use.
    async fn afd(&self) -> io::Result<&tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
        self.fd
            .get_or_try_init(|| async {
                let owned = self
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .ok_or_else(|| io::Error::other("packet fd already consumed"))?;
                // SAFETY: `owned` is a descriptor we own and have not registered elsewhere.
                unsafe { tokio::io::unix::AsyncFd::register(owned) }
                    .map_err(|e| io::Error::other(e.to_string()))
            })
            .await
    }
}

#[cfg(unix)]
impl PacketTransport for FdPacketTransport {
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        use std::os::fd::AsRawFd;
        Box::pin(async move {
            let fd = self.afd().await?;
            loop {
                let mut guard = fd.writable().await?;
                let r = guard.try_io(|inner| {
                    // SAFETY: valid fd and buffer.
                    let n = unsafe {
                        libc::write(inner.as_raw_fd(), packet.as_ptr().cast(), packet.len())
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
                if let Ok(r) = r {
                    return r;
                }
            }
        })
    }

    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        use std::os::fd::AsRawFd;
        Box::pin(async move {
            let fd = self.afd().await?;
            loop {
                let mut guard = fd.readable().await?;
                let r = guard.try_io(|inner| {
                    // SAFETY: valid fd and buffer.
                    let n = unsafe {
                        libc::read(inner.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(host_len(n))
                    }
                });
                if let Ok(r) = r {
                    return r;
                }
            }
        })
    }
}

#[cfg(not(unix))]
pub(super) struct FdPacketTransport;

#[cfg(not(unix))]
impl FdPacketTransport {
    pub(super) fn new(_fd: i64) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "packet_fd is not supported on this platform; use send_packet",
        ))
    }
}

#[cfg(not(unix))]
impl PacketTransport for FdPacketTransport {
    fn send<'a>(&'a self, _packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async { Err(io::Error::from(io::ErrorKind::Unsupported)) })
    }
    fn recv<'a>(&'a self, _buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async { Err(io::Error::from(io::ErrorKind::Unsupported)) })
    }
}

/// Outbound through `send_packet`, inbound through `nettun_transport_inject`.
pub(super) struct CallbackPacketTransport {
    pub(super) vt: Vt,
    pub(super) inbound: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl PacketTransport for CallbackPacketTransport {
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let f = self.vt.0.send_packet.expect("checked at build");
            // SAFETY: host contract; the packet outlives the call. Hosts must not block here.
            let rc = unsafe { f(self.vt.ud(), packet.as_ptr(), packet.len()) };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::other(format!("host send_packet returned {rc}")))
            }
        })
    }

    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut rx = self.inbound.lock().await;
            match rx.recv().await {
                Some(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(n)
                }
                None => Ok(0),
            }
        })
    }
}
