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
//! States, events, status, stop, restart, free, logging and reconnection.

use std::sync::atomic::Ordering;
use std::time::Duration;

use nettun::ErrorCode;

use crate::fakes::Recorder;
use crate::harness::{CONFIG, Tunnel, WAIT, log_lines};
use crate::wire::{self, DEVICE, REMOTE};

#[test]
fn start_stop_restart_and_free() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    assert_eq!(t.state(), "disconnected");
    assert_eq!(t.states(), Vec::<String>::new());

    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    assert_eq!(t.states(), ["connecting", "connected"]);
    assert_eq!(t.state(), "connected");
    let status = t.status();
    assert_eq!(status["stats"]["tx_bytes"], 0);
    assert_eq!(status["stats"]["active_sessions"], 0);

    let e = t.start().unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidState);
    assert!(e.message.contains("connected"), "{e:?}");

    let n = t.events.len();
    t.stop().unwrap();
    assert!(t.wait_state(n, "disconnected"));
    assert_eq!(t.states()[n..], ["disconnecting", "disconnected"]);
    t.stop().unwrap();
    assert_eq!(t.state(), "disconnected");

    let n = t.events.len();
    t.start().unwrap();
    assert!(t.wait_state(n, "connected"));
    assert_eq!(
        rec.released.load(Ordering::SeqCst),
        0,
        "released only on free"
    );
    drop(t);
    assert_eq!(
        rec.released.load(Ordering::SeqCst),
        1,
        "free stops and releases"
    );
}

#[test]
fn error_events_carry_kind_and_message() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    rec.fail_once.store(true, Ordering::SeqCst);
    t.inject(&wire::icmp_echo(DEVICE, REMOTE, 1, 1, b"x"))
        .unwrap();
    assert!(
        t.events.wait_from(0, WAIT, |e| e["type"] == "error"),
        "events: {:?}",
        t.events.all()
    );
    let err = t
        .events
        .all()
        .into_iter()
        .find(|e| e["type"] == "error")
        .unwrap();
    assert_eq!(err["kind"], "transport");
    assert!(
        err["message"].as_str().unwrap().contains("send_packet"),
        "{err}"
    );
    assert!(t.wait_state(0, "disconnected"));
}

#[test]
fn a_failed_session_reconnects_with_backoff() {
    let rec = Recorder::new();
    let t = Tunnel::new(
        r#"{"reconnect":{"max_attempts":3,"initial_backoff_ms":10}}"#,
        &rec.vtable(),
    )
    .unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    rec.fail_once.store(true, Ordering::SeqCst);
    t.inject(&wire::icmp_echo(DEVICE, REMOTE, 1, 1, b"x"))
        .unwrap();
    assert!(t.wait_state(0, "reconnecting"), "{:?}", t.states());
    let n = t.states().iter().position(|s| s == "reconnecting").unwrap();
    assert!(t.wait_state(n, "connected"), "{:?}", t.states());
    // The new session relays again.
    let probe = wire::icmp_echo(DEVICE, REMOTE, 2, 2, b"after");
    t.inject(&probe).unwrap();
    assert!(rec.sent.take(WAIT, |p| *p == probe).is_some());
    t.stop().unwrap();
    assert!(t.wait_state(0, "disconnected"));
}

#[test]
fn logs_reach_the_sink() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    std::thread::sleep(Duration::from_millis(50));
    let lines = log_lines();
    assert_ne!(lines.len(), 0);
    assert!(
        lines.iter().all(|l| !l.contains("\u{1b}[")),
        "no ANSI colour in sink lines"
    );
}
