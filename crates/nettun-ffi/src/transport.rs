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
//! Two mechanisms per shape, so every host language has one that works:
//!
//! - **Socket handoff**: the host returns OS sockets or descriptors; nettun drives
//!   them asynchronously. Fast, zero extra threads. C, C++, C#, Swift, Kotlin, Rust.
//! - **Blocking callbacks**: the host implements read/write functions that block;
//!   nettun calls them from its blocking thread pool. Works from any language and
//!   for userspace protocols (Shadowsocks in Go, Xray) whose connections are not
//!   OS sockets. Costs a thread per in-flight operation.

use std::ffi::{CStr, CString, c_char, c_void};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[cfg(unix)]
use nettun_core::RawFd;
use nettun_core::Transport;
use nettun_core::transport::{
    BoxFuture, DeviceConsumer, DeviceHandle, DialContext, PacketConn, PacketListener,
    PacketTransport, StreamConn, StreamDialer,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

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
/// Addresses are strings like `"93.184.216.34:443"` or `"[2606:4700::1111]:53"`.
/// Callback functions block and may be called concurrently from several threads.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TransportVtable {
    pub kind: TransportKind,
    pub user_data: *mut c_void,
    pub release: Option<unsafe extern "C" fn(user_data: *mut c_void)>,

    // --- Dialers, socket handoff -------------------------------------------------
    /// Return a connected TCP socket to `address`, or -1. nettun takes ownership.
    pub dial_stream:
        Option<unsafe extern "C" fn(user_data: *mut c_void, address: *const c_char) -> i64>,
    /// Return an unconnected UDP socket, or -1. nettun takes ownership.
    pub listen_packet: Option<unsafe extern "C" fn(user_data: *mut c_void) -> i64>,

    // --- Dialers, blocking callbacks (used when `dial_stream` is NULL) ------------
    /// Open a stream to `address`. Return a non-zero handle, or 0 on failure.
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
    pub detach_device: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
}

/// The vtable plus the host's promise that `user_data` is usable from any thread.
#[derive(Clone, Copy)]
struct Vt(TransportVtable);
// SAFETY: the header documents that callbacks may run concurrently from nettun's
// threads; the host opts in by filling the struct.
unsafe impl Send for Vt {}
unsafe impl Sync for Vt {}

impl Vt {
    fn ud(&self) -> *mut c_void {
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

/// Inbound queue for the `send_packet` + `nettun_transport_inject` shape.
pub(crate) struct TransportInjector(mpsc::Sender<Vec<u8>>);

impl TransportInjector {
    pub fn inject(&self, packet: &[u8]) -> bool {
        self.0.try_send(packet.to_vec()).is_ok()
    }
}

pub(crate) struct Built {
    pub transport: Transport,
    pub injector: Option<TransportInjector>,
    pub _release: Option<Released>,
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
                _release: Some(release),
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
            let t = Arc::new(FfiDialers { vt, fd_shape });
            Ok(Built {
                transport: Transport::dialers(t),
                injector: None,
                _release: Some(release),
            })
        }
        TransportKind::Packets => {
            if vt.0.packet_fd >= 0 {
                let t = FdPacketTransport::new(vt.0.packet_fd)
                    .map_err(|e| format!("packet_fd: {e}"))?;
                Ok(Built {
                    transport: Transport::Packets(Arc::new(t)),
                    injector: None,
                    _release: Some(release),
                })
            } else if vt.0.send_packet.is_some() {
                let (tx, rx) = mpsc::channel(512);
                let t = CallbackPacketTransport {
                    vt,
                    inbound: tokio::sync::Mutex::new(rx),
                };
                Ok(Built {
                    transport: Transport::Packets(Arc::new(t)),
                    injector: Some(TransportInjector(tx)),
                    _release: Some(release),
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
                transport: Transport::DeviceHandoff(Arc::new(FfiConsumer { vt })),
                injector: None,
                _release: Some(release),
            })
        }
    }
}

fn addr_cstring(addr: SocketAddr) -> CString {
    CString::new(addr.to_string()).expect("socket addresses contain no NUL")
}

fn host_err(what: &str, code: isize) -> io::Error {
    io::Error::other(format!("host {what} failed with {code}"))
}

// ------------------------------------------------------------------------------
// Dialers
// ------------------------------------------------------------------------------

struct FfiDialers {
    vt: Vt,
    fd_shape: bool,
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
            } else {
                let f = vt.0.open_stream.expect("checked at build");
                // SAFETY: as above.
                let h = tokio::task::spawn_blocking(move || unsafe { f(vt.ud(), addr.as_ptr()) })
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if h == 0 {
                    return Err(io::Error::other("host open_stream returned 0"));
                }
                Ok(Box::new(CallbackStream::new(vt, h)) as Box<dyn StreamConn>)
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
            } else {
                let f = vt.0.open_packet.expect("checked at build");
                // SAFETY: host contract.
                let h = tokio::task::spawn_blocking(move || unsafe { f(vt.ud()) })
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                if h == 0 {
                    return Err(io::Error::other("host open_packet returned 0"));
                }
                Ok(Box::new(CallbackPacket { vt, handle: h }) as Box<dyn PacketConn>)
            }
        })
    }
}

#[cfg(unix)]
fn adopt_tcp(fd: i64) -> io::Result<tokio::net::TcpStream> {
    use std::os::fd::FromRawFd;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("fd out of range"))?;
    // SAFETY: the host handed us ownership of a connected socket.
    let std = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

#[cfg(windows)]
fn adopt_tcp(fd: i64) -> io::Result<tokio::net::TcpStream> {
    use std::os::windows::io::FromRawSocket;
    // SAFETY: the host handed us ownership of a connected socket.
    let std = unsafe { std::net::TcpStream::from_raw_socket(fd as _) };
    std.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(std)
}

#[cfg(unix)]
fn adopt_udp(fd: i64) -> io::Result<tokio::net::UdpSocket> {
    use std::os::fd::FromRawFd;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("fd out of range"))?;
    // SAFETY: the host handed us ownership of a bound UDP socket.
    let std = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    std.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std)
}

#[cfg(windows)]
fn adopt_udp(fd: i64) -> io::Result<tokio::net::UdpSocket> {
    use std::os::windows::io::FromRawSocket;
    // SAFETY: the host handed us ownership of a bound UDP socket.
    let std = unsafe { std::net::UdpSocket::from_raw_socket(fd as _) };
    std.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std)
}

/// A host-provided UDP socket.
struct FdPacket(tokio::net::UdpSocket);

impl PacketConn for FdPacket {
    fn send_to<'a>(&'a self, buf: &'a [u8], dst: SocketAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.send_to(buf, dst).await.map(|_| ()) })
    }
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move { self.0.recv_from(buf).await })
    }
}

/// A stream whose reads and writes are blocking host callbacks run on the blocking pool.
struct CallbackStream {
    vt: Vt,
    handle: u64,
    read: Option<JoinHandle<(Vec<u8>, isize)>>,
    write: Option<JoinHandle<isize>>,
    closed: bool,
}

impl CallbackStream {
    fn new(vt: Vt, handle: u64) -> Self {
        Self {
            vt,
            handle,
            read: None,
            write: None,
            closed: false,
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
                let n = (n as usize).min(buf.remaining());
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
                Poll::Ready(Ok((n as usize).min(data.len())))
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

struct CallbackPacket {
    vt: Vt,
    handle: u64,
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
            let addr = addr_cstring(dst);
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
            let n = (n as usize).min(len);
            buf[..n].copy_from_slice(&tmp[..n]);
            let src = CStr::from_bytes_until_nul(&addr)
                .ok()
                .and_then(|s| s.to_str().ok())
                .and_then(|s| s.parse::<SocketAddr>().ok())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "host recv_packet_from wrote an invalid address",
                    )
                })?;
            Ok((n, src))
        })
    }
}

// ------------------------------------------------------------------------------
// Packets
// ------------------------------------------------------------------------------

/// Raw IP packets over a descriptor, one packet per read or write.
#[cfg(unix)]
struct FdPacketTransport {
    /// Taken on first use: `nettun_new` runs outside the tunnel's runtime, and the
    /// reactor registration must happen inside it.
    pending: std::sync::Mutex<Option<std::os::fd::OwnedFd>>,
    fd: tokio::sync::OnceCell<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
}

#[cfg(unix)]
impl FdPacketTransport {
    fn new(fd: i64) -> io::Result<Self> {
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
                    .unwrap_or_else(|p| p.into_inner())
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
                        Ok(n as usize)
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
struct FdPacketTransport;

#[cfg(not(unix))]
impl FdPacketTransport {
    fn new(_fd: i64) -> io::Result<Self> {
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
struct CallbackPacketTransport {
    vt: Vt,
    inbound: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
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

// ------------------------------------------------------------------------------
// Device handoff
// ------------------------------------------------------------------------------

struct FfiConsumer {
    vt: Vt,
}

impl DeviceConsumer for FfiConsumer {
    fn attach(&self, device: DeviceHandle, _ctx: &DialContext) -> io::Result<()> {
        let f = self.vt.0.attach_device.expect("checked at build");
        let fd = match device {
            DeviceHandle::Fd(fd) => fd,
            #[allow(unreachable_patterns)]
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "device handle kind not supported by the C ABI",
                ));
            }
        };
        // SAFETY: host contract.
        let rc = unsafe { f(self.vt.ud(), fd as i64) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "host attach_device returned {rc}"
            )))
        }
    }

    fn detach(&self) {
        if let Some(f) = self.vt.0.detach_device {
            // SAFETY: host contract.
            unsafe { f(self.vt.ud()) };
        }
    }
}

/// Drops a SOCKS5 transport created by `nettun_transport_socks5`.
#[cfg(feature = "socks5")]
pub(crate) unsafe extern "C" fn release_socks5(user_data: *mut c_void) {
    if !user_data.is_null() {
        // SAFETY: created by Arc::into_raw in nettun_transport_socks5; released once.
        drop(unsafe { Arc::from_raw(user_data as *const nettun_socks5::Socks5Transport) });
    }
}
