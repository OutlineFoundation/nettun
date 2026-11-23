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
//! In-process transports behind the `nettun_transport` vtable: a packets-shape
//! recorder, a dialers transport over an in-memory "internet" (blocking or
//! non-blocking callbacks), and a socket-handoff dialers transport over loopback.
//!
//! Every fake counts `release` calls so tests can prove the contract that it runs
//! exactly once.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, c_char, c_void};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use nettun::{READY_READ, TransportKind, TransportVtable, WOULD_BLOCK};

use crate::harness::{Inbox, empty_vtable};

/// The "server" every fake implements: ASCII uppercased.
pub fn serve(data: &[u8]) -> Vec<u8> {
    data.to_ascii_uppercase()
}

// ------------------------------------------------------------------------------
// Packets shape: send_packet records, the test injects replies itself
// ------------------------------------------------------------------------------

pub struct Recorder {
    pub sent: Arc<Inbox<Vec<u8>>>,
    pub released: AtomicUsize,
    /// When set, the next `send_packet` fails the tunnel (returns non-zero) and
    /// clears the flag.
    pub fail_once: AtomicBool,
}

impl Recorder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: Inbox::new(),
            released: AtomicUsize::new(0),
            fail_once: AtomicBool::new(false),
        })
    }

    pub fn vtable(self: &Arc<Self>) -> TransportVtable {
        let mut vt = empty_vtable(TransportKind::Packets);
        vt.user_data = Arc::as_ptr(self).cast_mut().cast();
        vt.release = Some(recorder_release);
        vt.send_packet = Some(recorder_send);
        vt
    }
}

unsafe extern "C" fn recorder_release(ud: *mut c_void) {
    // SAFETY: ud is the Recorder the test keeps alive.
    let r = unsafe { &*ud.cast::<Recorder>() };
    r.released.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn recorder_send(ud: *mut c_void, buf: *const u8, len: usize) -> i32 {
    // SAFETY: as above; buf is len bytes for the duration of the call.
    let r = unsafe { &*ud.cast::<Recorder>() };
    if r.fail_once.swap(false, Ordering::SeqCst) {
        return -1;
    }
    // SAFETY: as above.
    let packet = unsafe { std::slice::from_raw_parts(buf, len) };
    r.sent.push(packet.to_vec());
    0
}

// ------------------------------------------------------------------------------
// Dialers shape over callbacks, blocking or non-blocking
// ------------------------------------------------------------------------------

#[derive(Default)]
struct Stream {
    readable: VecDeque<u8>,
    /// The server closed after answering; reads return EOF once drained.
    peer_closed: bool,
    closed: bool,
}

#[derive(Default)]
struct Packet {
    inbox: VecDeque<(String, Vec<u8>)>,
    closed: bool,
}

/// Wakes scheduled by [`MemDialers::wake_later`] that have not run yet, over every
/// fake in the process. A tunnel must not be freed while one is pending for it:
/// the harness drains this before `nettun_free` (see [`drain_wakes`]).
static PENDING_WAKES: AtomicUsize = AtomicUsize::new(0);

/// Wait until every scheduled wake has run (they are 20 ms away at most), so a
/// tunnel freed afterwards cannot be woken after its death.
pub fn drain_wakes() {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while PENDING_WAKES.load(Ordering::SeqCst) != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "wakes still pending after 2 s"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

/// Dialers over an in-memory server: every stream and datagram is answered with
/// its uppercased bytes, streams close after answering. Non-blocking mode answers
/// `WOULD_BLOCK` and wakes the tunnel from another thread a little later, so the
/// wake path is always exercised; blocking mode parks the caller on a condvar.
pub struct MemDialers {
    nonblocking: bool,
    tunnel: AtomicPtr<nettun::Tunnel>,
    next: AtomicU64,
    streams: Mutex<HashMap<u64, Stream>>,
    packets: Mutex<HashMap<u64, Packet>>,
    /// One condition variable per mutex: pthread ones (macOS) refuse a second
    /// mutex, which the futex ones of Linux and Windows never notice.
    stream_cv: Condvar,
    packet_cv: Condvar,
    pub dialed: Arc<Inbox<String>>,
    pub datagrams: Arc<Inbox<(String, Vec<u8>)>>,
    pub closed_streams: Arc<Inbox<u64>>,
    pub closed_packets: Arc<Inbox<u64>>,
    pub released: AtomicUsize,
    /// When set, `open_stream` and `open_packet` fail (return 0).
    pub refuse: AtomicBool,
}

impl MemDialers {
    pub fn new(nonblocking: bool) -> Arc<Self> {
        Arc::new(Self {
            nonblocking,
            tunnel: AtomicPtr::new(std::ptr::null_mut()),
            next: AtomicU64::new(1),
            streams: Mutex::new(HashMap::new()),
            packets: Mutex::new(HashMap::new()),
            stream_cv: Condvar::new(),
            packet_cv: Condvar::new(),
            dialed: Inbox::new(),
            datagrams: Inbox::new(),
            closed_streams: Inbox::new(),
            closed_packets: Inbox::new(),
            released: AtomicUsize::new(0),
            refuse: AtomicBool::new(false),
        })
    }

    /// Non-blocking mode needs the handle to wake; call after `nettun_new`.
    pub fn attach(&self, t: *mut nettun::Tunnel) {
        self.tunnel.store(t, Ordering::SeqCst);
    }

    pub fn vtable(self: &Arc<Self>) -> TransportVtable {
        let mut vt = empty_vtable(TransportKind::Dialers);
        vt.user_data = Arc::as_ptr(self).cast_mut().cast();
        vt.release = Some(mem_release);
        vt.open_stream = Some(mem_open_stream);
        vt.read_stream = Some(mem_read_stream);
        vt.write_stream = Some(mem_write_stream);
        vt.close_stream = Some(mem_close_stream);
        vt.open_packet = Some(mem_open_packet);
        vt.send_packet_to = Some(mem_send_packet_to);
        vt.recv_packet_from = Some(mem_recv_packet_from);
        vt.close_packet = Some(mem_close_packet);
        vt.nonblocking = self.nonblocking;
        vt
    }

    fn wake_later(&self, handle: u64) {
        if self.nonblocking {
            let t = self.tunnel.load(Ordering::SeqCst);
            assert!(!t.is_null(), "MemDialers::attach was not called");
            let t = t as usize;
            // Counted so the harness can wait for this thread before freeing the
            // tunnel: a wake after `nettun_free` is a use after free.
            PENDING_WAKES.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                // SAFETY: the harness frees a tunnel only after `drain_wakes`, so
                // the pointer is live here; wakes are scheduled only from
                // callbacks, which stop before the tunnel is freed.
                let rc = unsafe {
                    nettun::nettun_transport_wake(
                        t as *mut nettun::Tunnel,
                        handle,
                        READY_READ,
                        std::ptr::null_mut(),
                    )
                };
                PENDING_WAKES.fetch_sub(1, Ordering::SeqCst);
                assert_eq!(rc, nettun::ErrorCode::Ok);
            });
        } else {
            self.stream_cv.notify_all();
            self.packet_cv.notify_all();
        }
    }
}

fn fake<'a>(ud: *mut c_void) -> &'a MemDialers {
    // SAFETY: ud is the MemDialers the test keeps alive for the tunnel's life.
    unsafe { &*ud.cast::<MemDialers>() }
}

fn addr_string(address: *const c_char) -> String {
    // SAFETY: nettun passes a NUL-terminated address string.
    unsafe { CStr::from_ptr(address) }
        .to_str()
        .unwrap()
        .to_owned()
}

unsafe extern "C" fn mem_release(ud: *mut c_void) {
    fake(ud).released.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn mem_open_stream(ud: *mut c_void, address: *const c_char) -> u64 {
    let f = fake(ud);
    f.dialed.push(addr_string(address));
    if f.refuse.load(Ordering::SeqCst) {
        return 0;
    }
    let h = f.next.fetch_add(1, Ordering::SeqCst);
    f.streams.lock().unwrap().insert(h, Stream::default());
    h
}

unsafe extern "C" fn mem_read_stream(ud: *mut c_void, h: u64, buf: *mut u8, len: usize) -> isize {
    let f = fake(ud);
    // SAFETY: buf is len writable bytes for the duration of the call.
    let out = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    let mut streams = f.streams.lock().unwrap();
    loop {
        let s = streams.get_mut(&h).expect("read on an unknown stream");
        if s.closed {
            return -1;
        }
        if !s.readable.is_empty() {
            let n = s.readable.len().min(len);
            for (i, b) in s.readable.drain(..n).enumerate() {
                out[i] = b;
            }
            return isize::try_from(n).unwrap();
        }
        if s.peer_closed {
            return 0;
        }
        if f.nonblocking {
            return WOULD_BLOCK;
        }
        streams = f.stream_cv.wait(streams).unwrap();
    }
}

unsafe extern "C" fn mem_write_stream(
    ud: *mut c_void,
    h: u64,
    buf: *const u8,
    len: usize,
) -> isize {
    let f = fake(ud);
    // SAFETY: buf is len readable bytes for the duration of the call.
    let data = unsafe { std::slice::from_raw_parts(buf, len) };
    let reply = serve(data);
    {
        let mut streams = f.streams.lock().unwrap();
        let s = streams.get_mut(&h).expect("write on an unknown stream");
        if s.closed {
            return -1;
        }
        s.readable.extend(reply);
        s.peer_closed = true;
    }
    f.wake_later(h);
    isize::try_from(len).unwrap()
}

unsafe extern "C" fn mem_close_stream(ud: *mut c_void, h: u64) {
    let f = fake(ud);
    if let Some(s) = f.streams.lock().unwrap().get_mut(&h) {
        s.closed = true;
    }
    f.stream_cv.notify_all();
    f.closed_streams.push(h);
}

unsafe extern "C" fn mem_open_packet(ud: *mut c_void) -> u64 {
    let f = fake(ud);
    if f.refuse.load(Ordering::SeqCst) {
        return 0;
    }
    let h = f.next.fetch_add(1, Ordering::SeqCst);
    f.packets.lock().unwrap().insert(h, Packet::default());
    h
}

unsafe extern "C" fn mem_send_packet_to(
    ud: *mut c_void,
    h: u64,
    buf: *const u8,
    len: usize,
    address: *const c_char,
) -> isize {
    let f = fake(ud);
    // SAFETY: buf is len readable bytes for the duration of the call.
    let data = unsafe { std::slice::from_raw_parts(buf, len) }.to_vec();
    let addr = addr_string(address);
    f.datagrams.push((addr.clone(), data.clone()));
    {
        let mut packets = f.packets.lock().unwrap();
        let p = packets
            .get_mut(&h)
            .expect("send on an unknown packet socket");
        if p.closed {
            return -1;
        }
        p.inbox.push_back((addr, serve(&data)));
    }
    f.wake_later(h);
    isize::try_from(len).unwrap()
}

unsafe extern "C" fn mem_recv_packet_from(
    ud: *mut c_void,
    handle: u64,
    buf: *mut u8,
    len: usize,
    address: *mut c_char,
    address_len: usize,
) -> isize {
    let fake = fake(ud);
    let mut packets = fake.packets.lock().unwrap();
    loop {
        let socket = packets
            .get_mut(&handle)
            .expect("recv on an unknown packet socket");
        if socket.closed {
            return -1;
        }
        if let Some((addr, data)) = socket.inbox.pop_front() {
            let n = data.len().min(len);
            let addr = addr.as_bytes();
            let addr_len = addr.len().min(address_len - 1);
            // SAFETY: both buffers are valid for their stated lengths.
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), buf, n);
                std::ptr::copy_nonoverlapping(addr.as_ptr(), address.cast::<u8>(), addr_len);
                *address.add(addr_len) = 0;
            }
            return isize::try_from(n).unwrap();
        }
        if fake.nonblocking {
            return WOULD_BLOCK;
        }
        packets = fake.packet_cv.wait(packets).unwrap();
    }
}

unsafe extern "C" fn mem_close_packet(ud: *mut c_void, h: u64) {
    let f = fake(ud);
    if let Some(p) = f.packets.lock().unwrap().get_mut(&h) {
        p.closed = true;
    }
    f.packet_cv.notify_all();
    f.closed_packets.push(h);
}

// ------------------------------------------------------------------------------
// Dialers shape by socket handoff: real sockets to echo servers on loopback
// ------------------------------------------------------------------------------

/// `dial_stream` connects to a loopback TCP echo server whatever the address asked
/// for (recorded in `dialed`); `listen_packet` hands over a bound UDP socket, so
/// datagrams must target `udp_echo`.
pub struct LoopbackDialers {
    tcp_echo: SocketAddr,
    pub udp_echo: SocketAddr,
    pub dialed: Arc<Inbox<String>>,
    pub released: AtomicUsize,
}

impl LoopbackDialers {
    pub fn new() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_echo = listener.local_addr().unwrap();
        thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { break };
                thread::spawn(move || {
                    use std::io::{Read, Write};
                    // One answer, then close: lets the test see the FIN path.
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = conn.read(&mut buf)
                        && n > 0
                    {
                        let _ = conn.write_all(&serve(&buf[..n]));
                    }
                });
            }
        });
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_echo = udp.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&serve(&buf[..n]), from);
            }
        });
        Arc::new(Self {
            tcp_echo,
            udp_echo,
            dialed: Inbox::new(),
            released: AtomicUsize::new(0),
        })
    }

    pub fn vtable(self: &Arc<Self>) -> TransportVtable {
        let mut vt = empty_vtable(TransportKind::Dialers);
        vt.user_data = Arc::as_ptr(self).cast_mut().cast();
        vt.release = Some(loop_release);
        vt.dial_stream = Some(loop_dial_stream);
        vt.listen_packet = Some(loop_listen_packet);
        vt
    }
}

/// The socket as the ABI carries it: a Unix descriptor or a Windows socket handle.
#[cfg(unix)]
fn raw_handle<S: std::os::fd::IntoRawFd>(socket: S) -> i64 {
    i64::from(socket.into_raw_fd())
}

#[cfg(windows)]
fn raw_handle<S: std::os::windows::io::IntoRawSocket>(socket: S) -> i64 {
    i64::try_from(socket.into_raw_socket()).unwrap()
}

fn loopback<'a>(ud: *mut c_void) -> &'a LoopbackDialers {
    // SAFETY: ud is the LoopbackDialers the test keeps alive for the tunnel's life.
    unsafe { &*ud.cast::<LoopbackDialers>() }
}

unsafe extern "C" fn loop_release(ud: *mut c_void) {
    loopback(ud).released.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn loop_dial_stream(ud: *mut c_void, address: *const c_char) -> i64 {
    let f = loopback(ud);
    f.dialed.push(addr_string(address));
    match TcpStream::connect(f.tcp_echo) {
        Ok(s) => raw_handle(s),
        Err(_) => -1,
    }
}

unsafe extern "C" fn loop_listen_packet(_ud: *mut c_void) -> i64 {
    match UdpSocket::bind("127.0.0.1:0") {
        Ok(s) => raw_handle(s),
        Err(_) => -1,
    }
}
