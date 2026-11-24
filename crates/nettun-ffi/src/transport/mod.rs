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
//! Adapters turning a C [`TransportVtable`] into the core transport traits.
//!
//! Three mechanisms for the dialers shape, so every host language has one that works:
//!
//! - **Socket handoff**: the host returns OS sockets or descriptors; nettun drives
//!   them asynchronously. Fast, zero extra threads. C, C++, C#, Swift, Kotlin, Rust.
//! - **Blocking callbacks**: the host implements read/write functions that block;
//!   nettun calls them from its blocking thread pool. Works from any language and
//!   for userspace protocols (Shadowsocks in Go, Xray) whose connections are not
//!   OS sockets. Costs a thread per in-flight operation.
//! - **Non-blocking callbacks** (`nonblocking = true`): the same functions never
//!   block; they return [`WOULD_BLOCK`](crate::WOULD_BLOCK) and the host calls `nettun_transport_wake`
//!   when the handle is ready again. nettun calls them from its I/O threads, so one
//!   thread serves every connection. The shape for hosts with their own event loop
//!   or cheap concurrency (Go, Node, Swift async).
//!
//! Layout: this file holds the C-visible types ([`TransportKind`],
//! [`TransportVtable`]), [`build`], which validates a vtable and picks the
//! adapter, and the helpers every adapter shares; `dialers` dispatches the
//! dialers shape to `handoff`, `blocking` and `nonblocking`; `packets` and
//! `device` are the other two shapes.

mod blocking;
mod device;
mod dialers;
mod handoff;
mod nonblocking;
mod packets;

pub(crate) use nonblocking::Wakers;
pub(crate) use packets::TransportInjector;

use std::ffi::{CStr, CString, c_char, c_void};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use nettun_core::Transport;
use nettun_core::transport::Destination;
use tokio::sync::mpsc;

/// Which shape a `nettun_transport` describes. Selects which fields nettun reads.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Proxy-shaped: nettun runs a userspace TCP/IP stack and dials per connection.
    /// Uses `dial_stream`/`listen_packet` (sockets) or the `*_stream`/`*_packet`
    /// callback families.
    Dialers = 0,
    /// VPN-shaped: raw IP packets both ways. Uses `packet_fd`, or `send_packet` plus
    /// `nettun_transport_inject`.
    Packets = 1,
    /// The engine drives the device. Uses `attach_device`/`detach_device`.
    DeviceHandoff = 2,
    /// nettun's built-in SOCKS5 client. Fill with `nettun_transport_socks5`.
    Socks5 = 3,
}

/// Function table describing a transport. Zero-initialize, set `kind`, then fill the
/// fields that shape uses; unused fields stay NULL. nettun copies the struct in
/// `nettun_new` and calls `release` exactly once when the tunnel is freed (or
/// immediately if `nettun_new` fails).
///
/// Addresses are strings like `"93.184.216.34:443"` or `"[2606:4700::1111]:53"`, or
/// `"www.example.com:443"` for a name the split-tunnel rules route through the
/// transport, which then resolves it where the traffic exits.
/// Callback functions block and may be called concurrently from several threads.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TransportVtable {
    /// Which shape the host implements; selects the fields nettun reads.
    pub kind: TransportKind,
    /// Passed back as the first argument of every callback.
    pub user_data: *mut c_void,
    /// Called once when nettun is done with the transport.
    pub release: Option<unsafe extern "C" fn(user_data: *mut c_void)>,

    // --- Dialers, socket handoff -------------------------------------------------
    /// Return a connected TCP socket to `address`, or -1. nettun takes ownership.
    pub dial_stream:
        Option<unsafe extern "C" fn(user_data: *mut c_void, address: *const c_char) -> i64>,
    /// Return an unconnected UDP socket, or -1. nettun takes ownership.
    pub listen_packet: Option<unsafe extern "C" fn(user_data: *mut c_void) -> i64>,

    // --- Dialers, blocking callbacks (used when `dial_stream` is NULL) ------------
    /// Open a stream to `address`. Return a non-zero handle, or 0 on failure.
    ///
    /// Blocking callbacks run on a pool of at most 512 threads shared by the whole
    /// tunnel, and an idle `read_stream` or `recv_packet_from` holds its thread until
    /// the connection closes. To keep dials possible nettun opens at most 192 streams
    /// and 128 packet sockets at once in this shape: further packet flows are
    /// refused (the device retries them as new flows) and further stream dials wait
    /// up to ten seconds. Hosts with more concurrent flows should set `nonblocking`.
    pub open_stream:
        Option<unsafe extern "C" fn(user_data: *mut c_void, address: *const c_char) -> u64>,
    /// Read up to `len` bytes. Return the count, 0 at EOF, negative on error.
    pub read_stream: Option<
        unsafe extern "C" fn(
            user_data: *mut c_void,
            stream: u64,
            buf: *mut u8,
            len: usize,
        ) -> isize,
    >,
    /// Write `len` bytes. Return the count written (may be short), negative on error.
    pub write_stream: Option<
        unsafe extern "C" fn(
            user_data: *mut c_void,
            stream: u64,
            buf: *const u8,
            len: usize,
        ) -> isize,
    >,
    /// Close the stream. Must unblock any pending `read_stream` on it.
    pub close_stream: Option<unsafe extern "C" fn(user_data: *mut c_void, stream: u64)>,
    /// Open an unconnected packet socket. Return a non-zero handle, or 0 on failure.
    pub open_packet: Option<unsafe extern "C" fn(user_data: *mut c_void) -> u64>,
    /// Send one datagram to `address`. Return `len`, negative on error.
    pub send_packet_to: Option<
        unsafe extern "C" fn(
            user_data: *mut c_void,
            packet: u64,
            buf: *const u8,
            len: usize,
            address: *const c_char,
        ) -> isize,
    >,
    /// Receive one datagram; write its source as a NUL-terminated string into
    /// `address` (`address_len` bytes available). Return the payload length, negative
    /// on error.
    pub recv_packet_from: Option<
        unsafe extern "C" fn(
            user_data: *mut c_void,
            packet: u64,
            buf: *mut u8,
            len: usize,
            address: *mut c_char,
            address_len: usize,
        ) -> isize,
    >,
    /// Close the packet socket. Must unblock any pending `recv_packet_from` on it.
    pub close_packet: Option<unsafe extern "C" fn(user_data: *mut c_void, packet: u64)>,

    // --- Packets ------------------------------------------------------------------
    /// A descriptor speaking raw IP packets, one per read/write (a `socketpair`, a
    /// second TUN, a pipe to an engine). -1 to use `send_packet` instead. nettun
    /// takes ownership.
    pub packet_fd: i64,
    /// Called with every IP packet leaving the device. Packets coming back are fed
    /// with `nettun_transport_inject`. Return 0, or non-zero to fail the tunnel.
    pub send_packet:
        Option<unsafe extern "C" fn(user_data: *mut c_void, buf: *const u8, len: usize) -> i32>,

    // --- Device handoff -----------------------------------------------------------
    /// Receive the device descriptor, valid until `detach_device` returns. Never
    /// close it. Return 0, or non-zero to fail the start.
    pub attach_device: Option<unsafe extern "C" fn(user_data: *mut c_void, fd: i64) -> i32>,
    /// Stop using the descriptor; it is closed after this returns.
    pub detach_device: Option<unsafe extern "C" fn(user_data: *mut c_void)>,

    // --- Dialers, non-blocking callbacks ------------------------------------------
    /// When true, the `*_stream`/`*_packet` callbacks never block. `open_stream` and
    /// `open_packet` return a handle at once (the connection may still be in
    /// progress); `read_stream`, `write_stream`, `send_packet_to` and
    /// `recv_packet_from` return `NETTUN_WOULD_BLOCK` when nothing can be done yet,
    /// and the host calls `nettun_transport_wake` once the handle is readable or
    /// writable (also after a failure, so the next call can report it). nettun runs
    /// these callbacks on its I/O threads, so they must return promptly. Handles must
    /// be unique across streams and packet sockets of one transport. Ignored for the
    /// socket-handoff shape.
    pub nonblocking: bool,
}

/// The vtable plus the host's promise that `user_data` is usable from any thread.
#[derive(Clone, Copy)]
pub(super) struct Vt(pub(super) TransportVtable);
// SAFETY: the header documents that callbacks may run concurrently from nettun's
// threads; the host opts in by filling the struct.
unsafe impl Send for Vt {}
// SAFETY: as above.
unsafe impl Sync for Vt {}

/// A byte count the host returned as `isize`; callers reject negatives first.
pub(super) fn host_len(n: isize) -> usize {
    usize::try_from(n).unwrap_or(0)
}

impl Vt {
    pub(super) fn ud(&self) -> *mut c_void {
        self.0.user_data
    }
}

/// Owns the vtable for the lifetime of the tunnel; calls `release` once on drop.
pub(crate) struct Released(Vt);

impl Drop for Released {
    fn drop(&mut self) {
        if let Some(release) = self.0.0.release {
            // SAFETY: called exactly once, as documented.
            unsafe { release(self.0.ud()) };
        }
    }
}

pub(crate) struct Built {
    pub transport: Transport,
    pub injector: Option<TransportInjector>,
    pub wakers: Option<Arc<Wakers>>,
    pub release: Option<Released>,
}

/// Validate the vtable and build the core transport.
///
/// # Safety
/// For `Socks5`, `user_data` must come from `nettun_transport_socks5`.
pub(crate) unsafe fn build(vt: TransportVtable) -> Result<Built, String> {
    let vt = Vt(vt);
    let release = Released(vt);
    match vt.0.kind {
        #[cfg(not(feature = "socks5"))]
        TransportKind::Socks5 => Err("this build of nettun has no socks5 transport".into()),
        #[cfg(feature = "socks5")]
        TransportKind::Socks5 => {
            if vt.ud().is_null() {
                return Err(
                    "socks5 transport: user_data is NULL; use nettun_transport_socks5".into(),
                );
            }
            let ptr = vt.ud() as *const nettun_socks5::Socks5Transport;
            // SAFETY: created with Arc::into_raw in nettun_transport_socks5. We take one
            // extra strong count here; the vtable's release drops the original.
            let socks = unsafe {
                Arc::increment_strong_count(ptr);
                Arc::from_raw(ptr)
            };
            let transport = Transport::dialers(socks);
            Ok(Built {
                transport,
                injector: None,
                wakers: None,
                release: Some(release),
            })
        }
        TransportKind::Dialers => {
            let fd_shape = vt.0.dial_stream.is_some() && vt.0.listen_packet.is_some();
            let cb_shape = vt.0.open_stream.is_some()
                && vt.0.read_stream.is_some()
                && vt.0.write_stream.is_some()
                && vt.0.close_stream.is_some()
                && vt.0.open_packet.is_some()
                && vt.0.send_packet_to.is_some()
                && vt.0.recv_packet_from.is_some()
                && vt.0.close_packet.is_some();
            if !fd_shape && !cb_shape {
                return Err("dialers transport: set dial_stream+listen_packet, or all eight *_stream/*_packet callbacks".into());
            }
            let wakers = (!fd_shape && vt.0.nonblocking).then(|| Arc::new(Wakers::default()));
            let budget = (!fd_shape && !vt.0.nonblocking).then(dialers::BlockingBudget::new);
            let t = Arc::new(dialers::FfiDialers {
                vt,
                fd_shape,
                wakers: wakers.clone(),
                budget,
            });
            Ok(Built {
                transport: Transport::dialers(t),
                injector: None,
                wakers,
                release: Some(release),
            })
        }
        TransportKind::Packets => {
            if vt.0.packet_fd >= 0 {
                let t = packets::FdPacketTransport::new(vt.0.packet_fd)
                    .map_err(|e| format!("packet_fd: {e}"))?;
                Ok(Built {
                    transport: Transport::Packets(Arc::new(t)),
                    injector: None,
                    wakers: None,
                    release: Some(release),
                })
            } else if vt.0.send_packet.is_some() {
                let (tx, rx) = mpsc::channel(512);
                let t = packets::CallbackPacketTransport {
                    vt,
                    inbound: tokio::sync::Mutex::new(rx),
                };
                Ok(Built {
                    transport: Transport::Packets(Arc::new(t)),
                    injector: Some(TransportInjector(tx)),
                    wakers: None,
                    release: Some(release),
                })
            } else {
                Err("packets transport: set packet_fd or send_packet".into())
            }
        }
        TransportKind::DeviceHandoff => {
            if vt.0.attach_device.is_none() || vt.0.detach_device.is_none() {
                return Err("device handoff transport: set attach_device and detach_device".into());
            }
            Ok(Built {
                transport: Transport::DeviceHandoff(Arc::new(device::FfiConsumer { vt })),
                injector: None,
                wakers: None,
                release: Some(release),
            })
        }
    }
}

pub(super) fn addr_cstring(dst: &Destination) -> CString {
    CString::new(dst.to_string()).expect("destinations contain no NUL: names were validated")
}

pub(super) fn host_err(what: &str, code: isize) -> io::Error {
    io::Error::other(format!("host {what} failed with {code}"))
}

/// Parse the NUL-terminated address a host wrote into `recv_packet_from`'s buffer.
pub(super) fn parse_host_addr(addr: &[u8]) -> io::Result<SocketAddr> {
    CStr::from_bytes_until_nul(addr)
        .ok()
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "host recv_packet_from wrote an invalid address",
            )
        })
}

/// Drops a SOCKS5 transport created by `nettun_transport_socks5`.
#[cfg(feature = "socks5")]
pub(crate) unsafe extern "C" fn release_socks5(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: created by Arc::into_raw in nettun_transport_socks5; released once.
        drop(unsafe { Arc::from_raw(user_data as *const nettun_socks5::Socks5Transport) });
    }
}
