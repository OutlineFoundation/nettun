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
//! Argument and configuration validation: every call returns a code and an error
//! document instead of crashing, and the transport is released on failure.

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::atomic::Ordering;

use nettun::{ErrorCode, TransportKind};

use crate::fakes::{MemDialers, Recorder};
use crate::harness::{CONFIG, Tunnel, empty_vtable, take_error};

#[test]
fn version_is_a_static_string() {
    // SAFETY: documented as a static string.
    let v = unsafe { CStr::from_ptr(nettun::nettun_version()) };
    assert_ne!(v.to_bytes(), b"");
}

#[test]
fn null_handles_are_invalid_argument() {
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: NULL handles are documented as rejected.
    unsafe {
        assert_eq!(
            nettun::nettun_start(ptr::null_mut(), &raw mut err),
            ErrorCode::InvalidArgument
        );
        let e = take_error(ErrorCode::InvalidArgument, err);
        assert_eq!(e.kind, "invalid_argument");
        assert!(nettun::nettun_status_json(ptr::null_mut()).is_null());
        assert_eq!(
            nettun::nettun_stop(ptr::null_mut(), ptr::null_mut()),
            ErrorCode::InvalidArgument
        );
        // NULL is ignored by the destructors.
        nettun::nettun_free(ptr::null_mut());
        nettun::nettun_string_free(ptr::null_mut());
    }
}

#[test]
fn new_rejects_a_null_transport() {
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: a NULL transport is documented as rejected.
    let t = unsafe {
        nettun::nettun_new(
            ptr::null(),
            ptr::null(),
            None,
            ptr::null_mut(),
            &raw mut err,
        )
    };
    assert!(t.is_null());
    let e = take_error(ErrorCode::InvalidArgument, err);
    assert!(e.message.contains("transport"), "{e:?}");
}

#[test]
fn invalid_config_is_reported_and_releases_the_transport() {
    let rec = Recorder::new();
    let e = Tunnel::new(r#"{"mtu": 100}"#, &rec.vtable()).unwrap_err();
    assert_eq!(e.kind, "invalid_config");
    assert!(e.message.contains("mtu"), "{e:?}");
    assert_eq!(
        rec.released.load(Ordering::SeqCst),
        1,
        "release runs when new fails"
    );

    let e = Tunnel::new("not json", &rec.vtable()).unwrap_err();
    assert_eq!(e.kind, "invalid_config");
    assert_eq!(rec.released.load(Ordering::SeqCst), 2);
}

#[test]
fn null_config_means_defaults() {
    let rec = Recorder::new();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: a NULL config is documented as the defaults.
    let t = unsafe {
        nettun::nettun_new(
            ptr::null(),
            &rec.vtable(),
            None,
            ptr::null_mut(),
            &raw mut err,
        )
    };
    assert!(!t.is_null());
    // SAFETY: live handle, freed once.
    unsafe { nettun::nettun_free(t) };
    assert_eq!(rec.released.load(Ordering::SeqCst), 1);
}

#[test]
fn incomplete_vtables_are_invalid_config() {
    for (kind, what) in [
        (TransportKind::Dialers, "dialers"),
        (TransportKind::Packets, "packets"),
        (TransportKind::DeviceHandoff, "device handoff"),
    ] {
        let e = Tunnel::new(CONFIG, &empty_vtable(kind)).unwrap_err();
        assert_eq!(e.kind, "invalid_config", "{what}");
        assert!(e.message.contains(what), "{e:?}");
    }
    // Seven of the eight callbacks is still incomplete.
    let mem = MemDialers::new(false);
    let mut vt = mem.vtable();
    vt.close_packet = None;
    let e = Tunnel::new(CONFIG, &vt).unwrap_err();
    assert_eq!(e.kind, "invalid_config");
}

#[test]
fn calls_that_need_a_session_fail_with_invalid_state() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    let e = t.inject(&[0x45; 20]).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert_eq!(e.kind, "invalid_state");
    let e = t.wake(1, nettun::READY_READ).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("non-blocking"), "{e:?}");

    let mem = MemDialers::new(true);
    let t = Tunnel::new(CONFIG, &mem.vtable()).unwrap();
    let e = t.transport_inject(&[0x45; 20]).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("send_packet"), "{e:?}");
}

/// `nettun_protect_socket` on a running session, with the destination as C text.
fn protect(t: &Tunnel, fd: i64, destination: Option<&str>) -> ErrorCode {
    let text = destination.map(|d| CString::new(d).unwrap());
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: a live handle, a NUL-terminated string or NULL, a valid out pointer.
    let code = unsafe {
        nettun::nettun_protect_socket(
            t.raw(),
            fd,
            text.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            &mut err,
        )
    };
    // SAFETY: an error string of this library, or NULL.
    unsafe { nettun::nettun_string_free(err) };
    code
}

#[test]
fn protect_socket_takes_an_optional_destination() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    assert_eq!(protect(&t, 7, None), ErrorCode::InvalidState);
    t.start().unwrap();
    // The host's protector takes the socket alone: every accepted form reaches it.
    assert_eq!(protect(&t, 7, None), ErrorCode::Ok);
    assert_eq!(protect(&t, 8, Some("203.0.113.7")), ErrorCode::Ok);
    assert_eq!(protect(&t, 9, Some("203.0.113.7:443")), ErrorCode::Ok);
    assert_eq!(protect(&t, 10, Some("[2001:db8::1]:53")), ErrorCode::Ok);
    assert_eq!(protect(&t, 11, Some("0.0.0.0:0")), ErrorCode::Ok);
    assert_eq!(t.protected.all(), vec![7, 8, 9, 10, 11]);
    // A name is not a destination: the host resolves before it protects.
    assert_eq!(
        protect(&t, 12, Some("proxy.example:443")),
        ErrorCode::InvalidArgument
    );
    assert_eq!(t.protected.len(), 5);
    t.stop().unwrap();
}

#[test]
fn kill_switch_is_refused_on_a_host_device() {
    let rec = Recorder::new();
    let t = Tunnel::new(r#"{"kill_switch": true}"#, &rec.vtable()).unwrap();
    let e = t.start().unwrap_err();
    assert_eq!(e.code, ErrorCode::Unsupported);
    assert!(e.message.contains("kill_switch"), "{e:?}");
    assert_eq!(t.state(), "disconnected");
}

fn handoff_vtable() -> nettun::TransportVtable {
    unsafe extern "C" fn attach(_: *mut std::ffi::c_void, _: i64) -> i32 {
        0
    }
    unsafe extern "C" fn detach(_: *mut std::ffi::c_void) {}
    let mut vt = empty_vtable(TransportKind::DeviceHandoff);
    vt.attach_device = Some(attach);
    vt.detach_device = Some(detach);
    vt
}

#[cfg(not(windows))]
#[test]
fn device_handoff_needs_a_descriptor() {
    let t = Tunnel::new(CONFIG, &handoff_vtable()).unwrap();
    let e = t.start().unwrap_err();
    assert_eq!(e.code, ErrorCode::Unsupported);
    assert!(e.message.contains("start_with_fd"), "{e:?}");
}

/// Wintun has no descriptor: the shape is refused at creation, before anything
/// touches the system.
#[cfg(windows)]
#[test]
fn device_handoff_is_unsupported_on_windows() {
    let e = Tunnel::new(CONFIG, &handoff_vtable()).unwrap_err();
    assert_eq!(e.kind, "unsupported");
    assert!(e.message.contains("Wintun"), "{e:?}");
}

/// The configuration document every binding mirrors; see `fixtures/config.json`.
const FIXTURE: &str = include_str!("../../fixtures/config.json");

#[test]
fn config_fixture_names_every_field_with_a_non_default_value() {
    let parsed = nettun_core::TunnelConfig::from_json(FIXTURE).unwrap();
    let want: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    // Round-tripping through the Rust type must give the fixture back exactly: a
    // field the fixture lacks would come back with its default and show up here.
    let back = serde_json::to_value(&parsed).unwrap();
    assert_eq!(back, want, "fixture must set every field of TunnelConfig");
    // And every value differs from the default, so a binding that drops a field
    // cannot pass its own round trip by accident.
    let defaults = serde_json::to_value(nettun_core::TunnelConfig::default()).unwrap();
    for (key, value) in want.as_object().unwrap() {
        assert_ne!(
            Some(value),
            defaults.get(key),
            "{key} must not be the default"
        );
    }
}

#[test]
fn config_fixture_is_accepted_by_the_abi() {
    // A dialers transport: the fixture configures split tunneling by name.
    let mem = MemDialers::new(true);
    let t = Tunnel::new(FIXTURE, &mem.vtable()).unwrap();
    assert_eq!(t.state(), "disconnected");
}

#[test]
fn cleanup_without_a_crashed_run_is_a_no_op() {
    let config = CString::new(CONFIG).unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: valid strings and out-pointers.
    let rc = unsafe { nettun::nettun_cleanup(config.as_ptr(), &raw mut err) };
    // Nothing to remove: fine without privileges on Linux; a platform that needs
    // them to look (Windows' filtering engine) may refuse, and says so.
    if rc != ErrorCode::Ok {
        let e = take_error(rc, err);
        assert_eq!(e.kind, "permission", "{e:?}");
    }

    let bad = CString::new("not json").unwrap();
    // SAFETY: as above.
    let rc = unsafe { nettun::nettun_cleanup(bad.as_ptr(), &raw mut err) };
    assert_eq!(rc, ErrorCode::InvalidConfig);
    let e = take_error(rc, err);
    assert_eq!(e.kind, "invalid_config");
}
