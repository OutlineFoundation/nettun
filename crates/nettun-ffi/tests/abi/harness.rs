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
//! Thin safe wrapper over the C ABI for the tests, plus collectors for the three
//! host callbacks (events, device packets, protected sockets).

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::{Arc, Condvar, Mutex, Once};
use std::time::{Duration, Instant};

use nettun::{ErrorCode, TransportKind, TransportVtable};
use serde_json::Value;

/// How long a test waits for something the tunnel does asynchronously.
pub const WAIT: Duration = Duration::from_secs(5);

/// A vtable with every field unset, to be filled per shape.
pub fn empty_vtable(kind: TransportKind) -> TransportVtable {
    TransportVtable {
        kind,
        user_data: ptr::null_mut(),
        release: None,
        dial_stream: None,
        listen_packet: None,
        open_stream: None,
        read_stream: None,
        write_stream: None,
        close_stream: None,
        open_packet: None,
        send_packet_to: None,
        recv_packet_from: None,
        close_packet: None,
        packet_fd: -1,
        send_packet: None,
        attach_device: None,
        detach_device: None,
        nonblocking: false,
    }
}

/// A `{"kind":..,"message":..}` error document plus the code that came with it.
#[derive(Debug)]
pub struct ApiError {
    pub code: ErrorCode,
    pub kind: String,
    pub message: String,
}

/// `Ok(())` for `ErrorCode::Ok` (which must leave `err` NULL), the document otherwise.
fn check(code: ErrorCode, err: *mut c_char) -> Result<(), ApiError> {
    if code == ErrorCode::Ok {
        assert!(err.is_null(), "ok with an error document");
        Ok(())
    } else {
        Err(take_error(code, err))
    }
}

/// Read and free an `error_out` string.
pub fn take_error(code: ErrorCode, err: *mut c_char) -> ApiError {
    assert!(
        !err.is_null(),
        "{code:?} returned without an error document"
    );
    // SAFETY: the library wrote a NUL-terminated string we own.
    let text = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
    // SAFETY: freed once, never used again.
    unsafe { nettun::nettun_string_free(err) };
    let v: Value = serde_json::from_str(&text).unwrap();
    ApiError {
        code,
        kind: v["kind"].as_str().unwrap().to_owned(),
        message: v["message"].as_str().unwrap().to_owned(),
    }
}

/// A list other threads append to, with a wait.
pub struct Inbox<T> {
    items: Mutex<Vec<T>>,
    cv: Condvar,
}

impl<T: Clone> Inbox<T> {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            items: Mutex::new(Vec::new()),
            cv: Condvar::new(),
        })
    }

    pub fn push(&self, item: T) {
        self.items.lock().unwrap().push(item);
        self.cv.notify_all();
    }

    pub fn all(&self) -> Vec<T> {
        self.items.lock().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.items.lock().unwrap().len()
    }

    /// Remove and return the first item matching `pred`, waiting up to `timeout`.
    pub fn take(&self, timeout: Duration, mut pred: impl FnMut(&T) -> bool) -> Option<T> {
        let deadline = Instant::now() + timeout;
        let mut items = self.items.lock().unwrap();
        loop {
            if let Some(i) = items.iter().position(&mut pred) {
                return Some(items.remove(i));
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            items = self.cv.wait_timeout(items, deadline - now).unwrap().0;
        }
    }

    /// Wait until an item at index `from` or later matches `pred`.
    pub fn wait_from(&self, from: usize, timeout: Duration, pred: impl Fn(&T) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut items = self.items.lock().unwrap();
        loop {
            if items.iter().skip(from).any(&pred) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            items = self.cv.wait_timeout(items, deadline - now).unwrap().0;
        }
    }
}

/// Events as parsed JSON.
pub type Events = Inbox<Value>;

/// Packets leaving the host-driven device.
pub type Packets = Inbox<Vec<u8>>;

/// Descriptors the tunnel asked the host to protect.
pub type Protected = Inbox<i64>;

unsafe extern "C" fn on_event(user_data: *mut c_void, json: *const c_char) {
    // SAFETY: user_data is the Events the test keeps alive; json is NUL-terminated.
    let events = unsafe { &*user_data.cast::<Events>() };
    // SAFETY: as above.
    let text = unsafe { CStr::from_ptr(json) }.to_str().unwrap();
    events.push(serde_json::from_str(text).unwrap());
}

unsafe extern "C" fn on_packet(user_data: *mut c_void, packet: *const u8, len: usize) {
    // SAFETY: user_data is the Packets the test keeps alive; the buffer is len bytes.
    let packets = unsafe { &*user_data.cast::<Packets>() };
    // SAFETY: as above.
    packets.push(unsafe { std::slice::from_raw_parts(packet, len) }.to_vec());
}

unsafe extern "C" fn on_protect(user_data: *mut c_void, fd: i64) -> i32 {
    // SAFETY: user_data is the Protected the test keeps alive.
    let protected = unsafe { &*user_data.cast::<Protected>() };
    protected.push(fd);
    0
}

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static LOG_INIT: Once = Once::new();

unsafe extern "C" fn on_log(_user_data: *mut c_void, line: *const c_char) {
    // SAFETY: line is NUL-terminated for the duration of the call.
    let text = unsafe { CStr::from_ptr(line) }
        .to_string_lossy()
        .into_owned();
    if std::env::var_os("NETTUN_TEST_LOG").is_some() {
        eprintln!("{text}");
    }
    LOG.lock().unwrap().push(text);
}

/// Route the library's logs to `log_lines` (once per process).
pub fn init_logging() {
    LOG_INIT.call_once(|| {
        let level = std::env::var("NETTUN_TEST_LOG").unwrap_or_else(|_| "debug".into());
        let level = CString::new(level).unwrap();
        // SAFETY: the level string outlives the call; the callback takes no user data.
        let rc = unsafe {
            nettun::nettun_init_logging_with_sink(level.as_ptr(), Some(on_log), ptr::null_mut())
        };
        assert_eq!(rc, ErrorCode::Ok);
    });
}

/// Every log line received so far.
pub fn log_lines() -> Vec<String> {
    LOG.lock().unwrap().clone()
}

/// The default test configuration: no reconnection, so a failure is final and
/// visible, and nothing else that would need a real device.
pub const CONFIG: &str = r#"{"reconnect":{"max_attempts":0}}"#;

/// A tunnel handle with its collectors. Freed on drop.
pub struct Tunnel {
    ptr: *mut nettun::Tunnel,
    pub events: Arc<Events>,
    pub packets: Arc<Packets>,
    pub protected: Arc<Protected>,
}

impl Tunnel {
    /// `nettun_new` with the event callback wired to `events`.
    pub fn new(config: &str, vt: &TransportVtable) -> Result<Self, ApiError> {
        init_logging();
        let events = Events::new();
        let config = CString::new(config).unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: valid strings and pointers; events outlives the handle (held below).
        let ptr = unsafe {
            nettun::nettun_new(
                config.as_ptr(),
                vt,
                Some(on_event),
                Arc::as_ptr(&events).cast_mut().cast(),
                &raw mut err,
            )
        };
        if ptr.is_null() {
            return Err(take_error(ErrorCode::Internal, err));
        }
        Ok(Self {
            ptr,
            events,
            packets: Packets::new(),
            protected: Protected::new(),
        })
    }

    pub fn raw(&self) -> *mut nettun::Tunnel {
        self.ptr
    }

    /// `nettun_start_with_packets` with the packet and protect callbacks wired.
    pub fn start(&self) -> Result<(), ApiError> {
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: the collectors live as long as self.
        let code = unsafe {
            nettun::nettun_start_with_packets(
                self.ptr,
                Some(on_packet),
                Arc::as_ptr(&self.packets).cast_mut().cast(),
                Some(on_protect),
                Arc::as_ptr(&self.protected).cast_mut().cast(),
                &raw mut err,
            )
        };
        check(code, err)
    }

    /// Feed a packet "read from the device".
    pub fn inject(&self, packet: &[u8]) -> Result<(), ApiError> {
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: packet is a live slice.
        let code = unsafe {
            nettun::nettun_device_inject(self.ptr, packet.as_ptr(), packet.len(), &raw mut err)
        };
        check(code, err)
    }

    /// Feed a packet "received from the transport" (packets shape).
    pub fn transport_inject(&self, packet: &[u8]) -> Result<(), ApiError> {
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: packet is a live slice.
        let code = unsafe {
            nettun::nettun_transport_inject(self.ptr, packet.as_ptr(), packet.len(), &raw mut err)
        };
        check(code, err)
    }

    pub fn wake(&self, handle: u64, ready: u32) -> Result<(), ApiError> {
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: live handle.
        let code = unsafe { nettun::nettun_transport_wake(self.ptr, handle, ready, &raw mut err) };
        check(code, err)
    }

    pub fn stop(&self) -> Result<(), ApiError> {
        let mut err: *mut c_char = ptr::null_mut();
        // SAFETY: live handle.
        let code = unsafe { nettun::nettun_stop(self.ptr, &raw mut err) };
        check(code, err)
    }

    /// `nettun_status_json`, parsed.
    pub fn status(&self) -> Value {
        // SAFETY: live handle; the string is freed below.
        let s = unsafe { nettun::nettun_status_json(self.ptr) };
        assert!(!s.is_null());
        // SAFETY: a NUL-terminated string the library returned.
        let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_owned();
        // SAFETY: freed once, never used again.
        unsafe { nettun::nettun_string_free(s) };
        serde_json::from_str(&text).unwrap()
    }

    pub fn state(&self) -> String {
        self.status()["state"].as_str().unwrap().to_owned()
    }

    /// The `state_changed` events so far, in order.
    pub fn states(&self) -> Vec<String> {
        self.events
            .all()
            .iter()
            .filter(|e| e["type"] == "state_changed")
            .map(|e| e["state"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Wait for a `state_changed` to `state` at event index `from` or later.
    pub fn wait_state(&self, from: usize, state: &str) -> bool {
        self.events.wait_from(from, WAIT, |e| {
            e["type"] == "state_changed" && e["state"] == state
        })
    }

    /// Wait for a packet leaving the device that `pred` accepts, and take it.
    pub fn take_packet(&self, pred: impl FnMut(&Vec<u8>) -> bool) -> Option<Vec<u8>> {
        self.packets.take(WAIT, pred)
    }
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tunnel({:?})", self.states())
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // Stop first so no callback runs after this, then let the wakes the
        // fakes scheduled from their callbacks fire while the handle is live.
        let _ = self.stop();
        crate::fakes::drain_wakes();
        // SAFETY: created by nettun_new, freed once.
        unsafe { nettun::nettun_free(self.ptr) };
    }
}
