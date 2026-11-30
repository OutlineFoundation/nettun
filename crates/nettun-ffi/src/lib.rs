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

//! C ABI for nettun.
//!
//! Design rules, so every language binding stays trivial:
//!
//! - Configuration and events are JSON strings. The only struct crossing the boundary
//!   is the transport function table, which is plain C.
//! - Every fallible call returns an [`ErrorCode`] and, when non-zero, writes a JSON
//!   `{"kind": "...", "message": "..."}` into `*error_out` (free with
//!   [`nettun_string_free`]). Passing `NULL` for `error_out` is allowed.
//! - Strings returned by the library are owned by the caller and freed with
//!   [`nettun_string_free`]. Strings passed in are borrowed for the call only.
//! - A `nettun_tunnel*` is thread-safe. Calls may come from any thread, including
//!   from inside the event callback.
//! - Panics never cross the boundary; they become `NETTUN_ERROR_CODE_INTERNAL`.
//!
//! The header `include/nettun.h` is generated with `cbindgen` (see `AGENTS.md`).

mod transport;

use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use nettun_core::{Error, ErrorKind, Event, EventSink, PacketSink, SocketProtector, TunnelConfig};
use parking_lot::Mutex;

pub use transport::{TransportKind, TransportVtable};

/// Returned by a non-blocking `read_stream`, `write_stream`, `send_packet_to` or
/// `recv_packet_from` (`nettun_transport.nonblocking`) when nothing can be done yet.
/// The host must then call `nettun_transport_wake` for that handle once it can.
pub const WOULD_BLOCK: isize = -11;

/// `nettun_transport_wake` flag: the handle has data to read, hit end of stream, or
/// failed (the next `read_stream`/`recv_packet_from` reports which).
pub const READY_READ: u32 = 1;

/// `nettun_transport_wake` flag: the handle can take more data, or failed.
pub const READY_WRITE: u32 = 2;

/// Result code of every fallible call. `OK` is zero.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// Success.
    Ok = 0,
    /// The configuration JSON was rejected; nothing was started.
    InvalidConfig = 1,
    /// This platform cannot do what was asked; try another start function.
    Unsupported = 2,
    /// The process lacks the privileges the platform needs.
    Permission = 3,
    /// The call does not apply to the tunnel's current state.
    InvalidState = 4,
    /// Creating, configuring or reading the TUN device failed.
    Tun = 5,
    /// Installing or removing routes, rules or filters failed.
    Routing = 6,
    /// Configuring the system's DNS failed.
    Dns = 7,
    /// The transport reported a failure that ends the session.
    Transport = 8,
    /// An I/O error outside the categories above.
    Io = 9,
    /// A NULL pointer or a string that is not valid UTF-8 was passed to the ABI.
    InvalidArgument = 10,
    /// A bug in nettun, or a panic caught at the boundary; please report the message.
    Internal = 100,
}

impl From<ErrorKind> for ErrorCode {
    fn from(k: ErrorKind) -> Self {
        match k {
            ErrorKind::InvalidConfig => ErrorCode::InvalidConfig,
            ErrorKind::Unsupported => ErrorCode::Unsupported,
            ErrorKind::Permission => ErrorCode::Permission,
            ErrorKind::InvalidState => ErrorCode::InvalidState,
            ErrorKind::Tun => ErrorCode::Tun,
            ErrorKind::Routing => ErrorCode::Routing,
            ErrorKind::Dns => ErrorCode::Dns,
            ErrorKind::Transport => ErrorCode::Transport,
            ErrorKind::Io => ErrorCode::Io,
            ErrorKind::Internal => ErrorCode::Internal,
        }
    }
}

/// Called for every event with a JSON document such as
/// `{"type":"state_changed","state":"connected"}`. The string is valid only for the
/// duration of the call. Invoked from a dedicated thread owned by the tunnel.
pub type EventCallback =
    Option<unsafe extern "C" fn(user_data: *mut c_void, event_json: *const c_char)>;

/// Called to keep a socket out of the tunnel, e.g. `VpnService.protect` on Android.
/// Return 0 on success, non-zero on failure.
pub type ProtectCallback = Option<unsafe extern "C" fn(user_data: *mut c_void, fd: i64) -> i32>;

/// Called with every IP packet leaving a host-driven device (`nettun_start_with_packets`).
/// The buffer is valid only for the duration of the call. Must not block.
pub type PacketCallback =
    Option<unsafe extern "C" fn(user_data: *mut c_void, packet: *const u8, len: usize)>;

/// Opaque tunnel handle.
pub struct Tunnel {
    inner: nettun_core::Tunnel,
    transport_injector: Option<transport::TransportInjector>,
    wakers: Option<Arc<transport::Wakers>>,
    _release: Mutex<Option<transport::Released>>,
}

/// A raw pointer the host promised is safe to use from any thread.
#[derive(Clone, Copy)]
struct UserData(*mut c_void);
// SAFETY: the pointer is opaque to us; we only hand it back to the host's own
// callbacks, which the host documents as thread-safe (see header docs).
unsafe impl Send for UserData {}
// SAFETY: as above.
unsafe impl Sync for UserData {}

struct CallbackSink {
    cb: unsafe extern "C" fn(*mut c_void, *const c_char),
    user_data: UserData,
}

impl EventSink for CallbackSink {
    fn on_event(&self, event: Event) {
        let Ok(json) = serde_json::to_string(&event) else {
            return;
        };
        let Ok(cstr) = CString::new(json) else { return };
        // SAFETY: cb is a valid function pointer supplied by the host; the string
        // outlives the call.
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            (self.cb)(self.user_data.0, cstr.as_ptr());
        }));
    }
}

struct CallbackProtector {
    cb: unsafe extern "C" fn(*mut c_void, i64) -> i32,
    user_data: UserData,
}

impl SocketProtector for CallbackProtector {
    fn protect(
        &self,
        fd: nettun_core::RawFd,
        _destination: Option<std::net::IpAddr>,
    ) -> std::io::Result<()> {
        // The host's own mechanism (`VpnService.protect` and the like) takes the
        // socket alone.
        // `RawFd` is an i32 on Unix and a u64 socket handle on Windows; the ABI
        // carries both as i64.
        #[allow(clippy::cast_lossless, clippy::cast_possible_wrap)]
        let fd = fd as i64;
        // SAFETY: see CallbackSink.
        let rc = unsafe { (self.cb)(self.user_data.0, fd) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "host protect callback returned {rc}"
            )))
        }
    }
}

struct CallbackPacketSink {
    cb: unsafe extern "C" fn(*mut c_void, *const u8, usize),
    user_data: UserData,
}

impl PacketSink for CallbackPacketSink {
    fn send(&self, packet: &[u8]) {
        // SAFETY: see CallbackSink; the buffer outlives the call.
        unsafe { (self.cb)(self.user_data.0, packet.as_ptr(), packet.len()) }
    }
}

fn write_error(
    error_out: *mut *mut c_char,
    code: ErrorCode,
    kind: &str,
    message: &str,
) -> ErrorCode {
    if !error_out.is_null() {
        let json = serde_json::json!({ "kind": kind, "message": message }).to_string();
        let ptr = CString::new(json).map_or(std::ptr::null_mut(), CString::into_raw);
        // SAFETY: caller passed a valid out-pointer (checked non-null above).
        unsafe { *error_out = ptr };
    }
    code
}

fn write_core_error(error_out: *mut *mut c_char, e: &Error) -> ErrorCode {
    let kind = serde_json::to_value(e.kind())
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "internal".into());
    write_error(error_out, e.kind().into(), &kind, &e.to_string())
}

fn invalid_argument(error_out: *mut *mut c_char, message: &str) -> ErrorCode {
    write_error(
        error_out,
        ErrorCode::InvalidArgument,
        "invalid_argument",
        message,
    )
}

/// Run `f`, translating panics and errors into codes.
fn guarded(error_out: *mut *mut c_char, f: impl FnOnce() -> nettun_core::Result<()>) -> ErrorCode {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => ErrorCode::Ok,
        Ok(Err(e)) => write_core_error(error_out, &e),
        Err(p) => {
            let msg = p
                .downcast_ref::<&str>()
                .map(ToString::to_string)
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".into());
            write_error(error_out, ErrorCode::Internal, "internal", &msg)
        }
    }
}

/// The address in `"ip"`, `"ip:port"` or `"[ip6]:port"`; `None` when the text is
/// no address.
fn parse_destination(s: &str) -> Option<std::net::IpAddr> {
    s.parse::<std::net::IpAddr>()
        .or_else(|_| s.parse::<std::net::SocketAddr>().map(|a| a.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// # Safety
/// `s` must be NULL or a valid NUL-terminated string.
unsafe fn cstr<'a>(s: *const c_char) -> Option<&'a str> {
    if s.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller contract above.
    unsafe { CStr::from_ptr(s) }.to_str().ok()
}

/// # Safety
/// `t` must come from `nettun_new` and not have been freed.
unsafe fn tunnel<'a>(t: *mut Tunnel) -> Option<&'a Tunnel> {
    // SAFETY: caller contract.
    unsafe { t.as_ref() }
}

fn fd_from(fd: i64) -> nettun_core::Result<nettun_core::RawFd> {
    nettun_core::RawFd::try_from(fd)
        .map_err(|_| Error::InvalidConfig(format!("fd {fd} out of range for this platform")))
}

/// Library version as a static string. Do not free.
#[unsafe(no_mangle)]
pub extern "C" fn nettun_version() -> *const c_char {
    static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr().cast()
}

/// Route library logs to stderr at the given level (`error`, `warn`, `info`, `debug`,
/// `trace`, or an `EnvFilter` directive). NULL means `info`. Call at most once per process.
///
/// # Safety
/// `level` must be NULL or a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_init_logging(level: *const c_char) -> ErrorCode {
    // SAFETY: caller contract.
    let level = unsafe { cstr(level) }.unwrap_or("info").to_owned();
    guarded(std::ptr::null_mut(), move || {
        let filter = tracing_subscriber::EnvFilter::try_new(level)
            .map_err(|e| Error::InvalidConfig(format!("log level: {e}")))?;
        #[cfg(target_os = "android")]
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .without_time()
            .with_writer(android_log::Make)
            .try_init();
        // Colour only a terminal: hosts usually read this through a pipe.
        #[cfg(not(target_os = "android"))]
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
            .with_writer(std::io::stderr)
            .try_init();
        Ok(())
    })
}

/// Receives one formatted log line per call, without the trailing newline, from
/// whichever thread produced it. The string is valid only for the duration of the
/// call.
pub type LogCallback = Option<unsafe extern "C" fn(user_data: *mut c_void, line: *const c_char)>;

/// Route library logs to a callback instead of stderr: for hosts that run nettun
/// in a process without a useful stderr (a service, an elevated helper) and show
/// or forward the lines themselves. `level` as for `nettun_init_logging`. Call at
/// most once per process; a null callback behaves like `nettun_init_logging`.
///
/// # Safety
/// `level` is a NUL-terminated string or null; `callback` and `user_data` stay
/// valid for the life of the process.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_init_logging_with_sink(
    level: *const c_char,
    callback: LogCallback,
    user_data: *mut c_void,
) -> ErrorCode {
    let Some(cb) = callback else {
        // SAFETY: caller contract, forwarded.
        return unsafe { nettun_init_logging(level) };
    };
    // SAFETY: caller contract.
    let level = unsafe { cstr(level) }.unwrap_or("info").to_owned();
    guarded(std::ptr::null_mut(), move || {
        let filter = tracing_subscriber::EnvFilter::try_new(level)
            .map_err(|e| Error::InvalidConfig(format!("log level: {e}")))?;
        let sink = Arc::new(log_sink::Sink { cb, ud: user_data });
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(log_sink::Make(sink))
            .try_init();
        Ok(())
    })
}

/// Formatted events delivered to a host callback, one line at a time.
mod log_sink {
    use std::ffi::{CString, c_char, c_void};
    use std::io;
    use std::sync::Arc;

    pub struct Sink {
        pub cb: unsafe extern "C" fn(*mut c_void, *const c_char),
        pub ud: *mut c_void,
    }

    // SAFETY: the host promised the callback and its data are usable from any
    // thread; that is the contract of every callback in this ABI.
    unsafe impl Send for Sink {}
    // SAFETY: as above.
    unsafe impl Sync for Sink {}

    impl Sink {
        fn emit(&self, line: &[u8]) {
            let text = String::from_utf8_lossy(line);
            let Ok(c) = CString::new(text.trim_end_matches(['\r', '\n'])) else {
                return;
            };
            // SAFETY: host contract; the string outlives the call.
            unsafe { (self.cb)(self.ud, c.as_ptr()) }
        }
    }

    pub struct Make(pub Arc<Sink>);

    pub struct Writer {
        sink: Arc<Sink>,
        buf: Vec<u8>,
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Make {
        type Writer = Writer;
        fn make_writer(&'a self) -> Writer {
            Writer {
                sink: self.0.clone(),
                buf: Vec::new(),
            }
        }
    }

    impl io::Write for Writer {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(data);
            while let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                self.sink.emit(&line);
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if !self.buf.is_empty() {
                let line = std::mem::take(&mut self.buf);
                self.sink.emit(&line);
            }
            Ok(())
        }
    }

    impl Drop for Writer {
        fn drop(&mut self) {
            let _ = io::Write::flush(self);
        }
    }
}

/// On Android, stderr goes nowhere: send formatted events to logcat under the tag
/// `nettun`, one line per event.
#[cfg(target_os = "android")]
mod android_log {
    use std::ffi::{CString, c_char, c_int};
    use std::io;

    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    const ANDROID_LOG_INFO: c_int = 4;

    pub struct Writer(Vec<u8>);

    impl io::Write for Writer {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Writer {
        fn drop(&mut self) {
            let tag = c"nettun";
            for line in self.0.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                if let Ok(text) = CString::new(line) {
                    // SAFETY: valid NUL-terminated strings; liblog copies them.
                    unsafe { __android_log_write(ANDROID_LOG_INFO, tag.as_ptr(), text.as_ptr()) };
                }
            }
        }
    }

    pub struct Make;

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Make {
        type Writer = Writer;
        fn make_writer(&'a self) -> Writer {
            Writer(Vec::new())
        }
    }
}

#[cfg(feature = "socks5")]
/// Fill `out` with nettun's built-in SOCKS5 client as a transport. `username` and
/// `password` may be NULL. The result must be passed to exactly one `nettun_new`.
///
/// # Safety
/// `address` must be a valid NUL-terminated string; `out` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_transport_socks5(
    address: *const c_char,
    username: *const c_char,
    password: *const c_char,
    out: *mut TransportVtable,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    if out.is_null() {
        return invalid_argument(error_out, "out is NULL");
    }
    // SAFETY: caller contract.
    let (address, username, password) = unsafe { (cstr(address), cstr(username), cstr(password)) };
    let Some(address) = address else {
        return invalid_argument(error_out, "address is NULL or not UTF-8");
    };
    let Ok(proxy) = address.parse() else {
        return invalid_argument(error_out, "address must be ip:port");
    };
    let auth = match (username, password) {
        (Some(u), Some(p)) => Some((u.to_owned(), p.to_owned())),
        (None, None) => None,
        _ => return invalid_argument(error_out, "username and password must be given together"),
    };
    let socks = Arc::new(nettun_socks5::Socks5Transport::new(proxy, auth));
    // SAFETY: `out` is valid per caller contract. All-NULL vtable with our fields set.
    unsafe {
        std::ptr::write_bytes(out, 0, 1);
        (*out).kind = TransportKind::Socks5;
        (*out).user_data = Arc::into_raw(socks) as *mut c_void;
        (*out).release = Some(transport::release_socks5);
        (*out).packet_fd = -1;
    }
    ErrorCode::Ok
}

/// Create a tunnel from a JSON `TunnelConfig` and a transport. Returns NULL on error
/// and fills `error_out`. The event callback may be NULL. nettun takes over the
/// transport: its `release` runs when the tunnel is freed, or now if this fails.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated string (or NULL for defaults);
/// `transport` must point to a filled `nettun_transport`; `user_data` must stay valid
/// and safe to use from any thread until `nettun_free` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_new(
    config_json: *const c_char,
    transport: *const TransportVtable,
    callback: EventCallback,
    user_data: *mut c_void,
    error_out: *mut *mut c_char,
) -> *mut Tunnel {
    let mut out: *mut Tunnel = std::ptr::null_mut();
    if transport.is_null() {
        invalid_argument(error_out, "transport is NULL");
        return out;
    }
    // SAFETY: caller contract.
    let vtable = unsafe { *transport };
    // SAFETY: caller contract.
    let json = match unsafe { cstr(config_json) } {
        Some(s) => s.to_owned(),
        None if config_json.is_null() => "{}".to_owned(),
        None => {
            invalid_argument(error_out, "config_json is not UTF-8");
            // The transport is ours from here on, even when we refuse it.
            if let Some(release) = vtable.release {
                // SAFETY: vtable contract.
                unsafe { release(vtable.user_data) };
            }
            return out;
        }
    };
    guarded(error_out, || {
        // The transport is built first so that its `release` runs (on drop) if the
        // configuration is rejected.
        // SAFETY: vtable contract.
        let built = unsafe { transport::build(vtable) }.map_err(Error::InvalidConfig)?;
        let config = TunnelConfig::from_json(&json)?;
        let sink: Arc<dyn EventSink> = match callback {
            Some(cb) => Arc::new(CallbackSink {
                cb,
                user_data: UserData(user_data),
            }),
            None => Arc::new(nettun_core::event::NullSink),
        };
        let inner = nettun_core::Tunnel::new(config, built.transport, sink)?;
        out = Box::into_raw(Box::new(Tunnel {
            inner,
            transport_injector: built.injector,
            wakers: built.wakers,
            _release: Mutex::new(built.release),
        }));
        Ok(())
    });
    out
}

/// Create the device and routes, then run. Needs privileges on desktop OSes.
///
/// # Safety
/// `t` must be a live handle from `nettun_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_start(t: *mut Tunnel, error_out: *mut *mut c_char) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    guarded(error_out, || t.inner.start())
}

/// Run over a device the host created. nettun takes ownership of `fd` and closes it
/// on stop; `dup` it first if the host needs to keep it. `protect` may be NULL on
/// platforms with a built-in bypass (Linux); it is required on Android.
///
/// # Safety
/// `t` must be a live handle. `protect_user_data` follows the same rules as
/// `user_data` in `nettun_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_start_with_fd(
    t: *mut Tunnel,
    fd: i64,
    protect: ProtectCallback,
    protect_user_data: *mut c_void,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    guarded(error_out, || {
        let protector: Option<Arc<dyn SocketProtector>> = protect.map(|cb| {
            Arc::new(CallbackProtector {
                cb,
                user_data: UserData(protect_user_data),
            }) as _
        });
        t.inner.start_with_fd(fd_from(fd)?, protector)
    })
}

/// Run over a host-driven device with no descriptor, as in an iOS Network Extension.
/// Packets leaving the device arrive at `on_packet`; packets read by the host are fed
/// with `nettun_device_inject`.
///
/// # Safety
/// `t` must be a live handle. `on_packet` must not be NULL. User data pointers follow
/// the same rules as `user_data` in `nettun_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_start_with_packets(
    t: *mut Tunnel,
    on_packet: PacketCallback,
    packet_user_data: *mut c_void,
    protect: ProtectCallback,
    protect_user_data: *mut c_void,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    let Some(cb) = on_packet else {
        return invalid_argument(error_out, "on_packet is NULL");
    };
    guarded(error_out, || {
        let sink: Arc<dyn PacketSink> = Arc::new(CallbackPacketSink {
            cb,
            user_data: UserData(packet_user_data),
        });
        let protector: Option<Arc<dyn SocketProtector>> = protect.map(|cb| {
            Arc::new(CallbackProtector {
                cb,
                user_data: UserData(protect_user_data),
            }) as _
        });
        t.inner.start_with_packets(sink, protector)
    })
}

/// Feed one IP packet the host read from its device (`nettun_start_with_packets`).
/// Returns `OK` even if the packet was dropped because the relay is behind.
///
/// # Safety
/// `t` must be a live handle; `packet` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_device_inject(
    t: *mut Tunnel,
    packet: *const u8,
    len: usize,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    if packet.is_null() {
        return invalid_argument(error_out, "packet is NULL");
    }
    // SAFETY: caller contract.
    let bytes = unsafe { std::slice::from_raw_parts(packet, len) };
    guarded(error_out, || t.inner.inject_packet(bytes).map(|_| ()))
}

/// Deliver one IP packet arriving from a `send_packet`-style packets transport.
/// Returns `OK` even if the packet was dropped because the relay is behind.
///
/// # Safety
/// `t` must be a live handle; `packet` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_transport_inject(
    t: *mut Tunnel,
    packet: *const u8,
    len: usize,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    if packet.is_null() {
        return invalid_argument(error_out, "packet is NULL");
    }
    let Some(injector) = &t.transport_injector else {
        return write_error(
            error_out,
            ErrorCode::InvalidState,
            "invalid_state",
            "transport has no send_packet callback",
        );
    };
    // SAFETY: caller contract.
    let bytes = unsafe { std::slice::from_raw_parts(packet, len) };
    injector.inject(bytes);
    ErrorCode::Ok
}

/// Tell a non-blocking dialers transport (`nettun_transport.nonblocking`) that
/// `handle` is ready: `ready` is `NETTUN_READY_READ`, `NETTUN_READY_WRITE` or both.
/// Call it after a callback returned `NETTUN_WOULD_BLOCK` and the condition changed,
/// including when the connection failed or ended. Spurious wakes are harmless;
/// wakes for unknown handles are ignored. Safe from any thread, including from
/// inside a callback.
///
/// # Safety
/// `t` must be a live handle: a host that wakes from its own threads must stop
/// the tunnel and let those threads finish before `nettun_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_transport_wake(
    t: *mut Tunnel,
    handle: u64,
    ready: u32,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    let Some(wakers) = &t.wakers else {
        return write_error(
            error_out,
            ErrorCode::InvalidState,
            "invalid_state",
            "transport is not a non-blocking dialers transport",
        );
    };
    wakers.wake(handle, ready);
    ErrorCode::Ok
}

/// Stop relaying and undo routes and DNS. Idempotent.
///
/// # Safety
/// `t` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_stop(t: *mut Tunnel, error_out: *mut *mut c_char) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    guarded(error_out, || t.inner.stop())
}

/// Keep `fd` out of the tunnel. Only valid while connected. Transports implemented in
/// the host call this for every socket they open, before it connects or binds.
///
/// `destination` is the address the socket is about to connect to, as `"ip"` or
/// `"ip:port"` (`"[ip6]:port"`), or NULL for a socket with no single peer. Windows
/// binds the socket to the interface that routes to it, so a server reachable only
/// through another interface than the default route's is reached; with NULL the
/// socket goes to the default-route interface. Linux routes a protected socket per
/// packet and ignores it. An unspecified address counts as NULL; anything that is
/// not an address is `invalid_argument`.
///
/// # Safety
/// `t` must be a live handle; `destination` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_protect_socket(
    t: *mut Tunnel,
    fd: i64,
    destination: *const c_char,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return invalid_argument(error_out, "tunnel is NULL");
    };
    let destination = if destination.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        match unsafe { cstr(destination) }.and_then(parse_destination) {
            // A socket bound to any address has no destination.
            Some(ip) => Some(ip).filter(|ip| !ip.is_unspecified()),
            None => return invalid_argument(error_out, "destination is not an ip or ip:port"),
        }
    };
    guarded(error_out, || {
        t.inner.protect_socket(fd_from(fd)?, destination)
    })
}

/// Current state and counters as JSON:
/// `{"state":"connected","stats":{...},"system_resolvers":["192.0.2.53"]}`.
/// `system_resolvers` are the resolvers of the physical network as read at start
/// (empty without a session and with a host-provided device): a transport that
/// names its server resolves it there over protected sockets, since the system
/// resolver points at the tunnel.
/// Returns NULL only if `t` is NULL. Free with `nettun_string_free`.
///
/// # Safety
/// `t` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_status_json(t: *mut Tunnel) -> *mut c_char {
    // SAFETY: caller contract.
    let Some(t) = (unsafe { tunnel(t) }) else {
        return std::ptr::null_mut();
    };
    let json = serde_json::json!({
        "state": t.inner.state(),
        "stats": t.inner.stats(),
        "system_resolvers": t.inner.system_resolvers(),
    })
    .to_string();
    CString::new(json).map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Free a string returned by this library. NULL is ignored.
///
/// # Safety
/// `s` must have been returned by this library and not already freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: caller contract; the pointer came from CString::into_raw.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Remove everything a crashed run left on the system for this configuration (the
/// same JSON as `nettun_new`; NULL for the defaults), without starting a tunnel:
/// routing state, filters, DNS files and route records that the next start would
/// otherwise clean up. Needs the privileges of `nettun_start`. Not while a tunnel
/// with this configuration runs: it would take that session's state down too.
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_cleanup(
    config_json: *const c_char,
    error_out: *mut *mut c_char,
) -> ErrorCode {
    // SAFETY: caller contract.
    let json = match unsafe { cstr(config_json) } {
        Some(s) => s.to_owned(),
        None if config_json.is_null() => "{}".to_owned(),
        None => return invalid_argument(error_out, "config_json is not UTF-8"),
    };
    guarded(error_out, || {
        let config = TunnelConfig::from_json(&json)?;
        nettun_core::cleanup(&config)
    })
}

/// Stop the tunnel if running, release the transport, and free the handle. NULL is
/// ignored. Returns only after the last event was delivered to the callback, so
/// the host may free the callback's `user_data` afterwards.
///
/// # Safety
/// `t` must come from `nettun_new` and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nettun_free(t: *mut Tunnel) {
    if !t.is_null() {
        // SAFETY: caller contract; the pointer came from Box::into_raw.
        let boxed = unsafe { Box::from_raw(t) };
        let _ = catch_unwind(AssertUnwindSafe(move || drop(boxed)));
    }
}
