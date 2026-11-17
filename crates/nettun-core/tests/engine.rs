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
//! The engine over a host-driven packet device: no descriptor, no routes, no
//! privileges. What is proved here is the lifecycle around a session that fails.

#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nettun_core::transport::BoxFuture;
use nettun_core::{
    Event, PacketTransport, ReconnectConfig, State, Transport, Tunnel, TunnelConfig,
};

/// A packet transport whose first `failures` receives fail, ending the session;
/// later ones wait forever. Every receive is one establishment of a session.
struct Failing {
    failures: usize,
    established: Mutex<Vec<Instant>>,
    calls: AtomicUsize,
}

impl Failing {
    fn new(failures: usize) -> Arc<Self> {
        Arc::new(Self {
            failures,
            established: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        })
    }
}

impl PacketTransport for Failing {
    fn send<'a>(&'a self, _packet: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn recv<'a>(&'a self, _buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            self.established.lock().unwrap().push(Instant::now());
            if self.calls.fetch_add(1, Ordering::SeqCst) < self.failures {
                Err(std::io::Error::other("transport failed"))
            } else {
                std::future::pending().await
            }
        })
    }
}

fn config(backoff_ms: u64) -> TunnelConfig {
    TunnelConfig {
        reconnect: ReconnectConfig {
            max_attempts: 5,
            initial_backoff_ms: backoff_ms,
            max_backoff_ms: backoff_ms,
        },
        ..Default::default()
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A failed session is torn down and re-established after the backoff alone:
/// the teardown must not wait for the task that runs it.
#[test]
fn a_failed_session_is_reestablished_without_delay() {
    let transport = Failing::new(1);
    let tunnel = Tunnel::new(
        config(10),
        Transport::Packets(transport.clone()),
        Arc::new(|_: Event| {}),
    )
    .unwrap();
    tunnel
        .start_with_packets(Arc::new(|_: &[u8]| {}), None)
        .unwrap();
    wait_for("the second session", || {
        transport.established.lock().unwrap().len() == 2
    });
    let at = transport.established.lock().unwrap().clone();
    let gap = at[1] - at[0];
    assert!(
        gap < Duration::from_secs(1),
        "reconnected after {gap:?} with a 10 ms backoff"
    );
    wait_for("connected", || tunnel.state() == State::Connected);
    tunnel.stop().unwrap();
}

/// Dropping the handle while the tunnel waits to reconnect ends it: no session
/// comes up afterwards and the host hears nothing more.
#[test]
fn dropping_a_reconnecting_tunnel_stops_it() {
    let transport = Failing::new(1);
    let events = Arc::new(Mutex::new(Vec::<Event>::new()));
    let sink = events.clone();
    let tunnel = Tunnel::new(
        config(300),
        Transport::Packets(transport.clone()),
        Arc::new(move |e: Event| sink.lock().unwrap().push(e)),
    )
    .unwrap();
    tunnel
        .start_with_packets(Arc::new(|_: &[u8]| {}), None)
        .unwrap();
    wait_for("reconnecting", || tunnel.state() == State::Reconnecting);
    drop(tunnel);

    let delivered = events.lock().unwrap().clone();
    assert_eq!(
        delivered.last(),
        Some(&Event::StateChanged {
            state: State::Disconnected
        }),
        "the drop stops the tunnel: {delivered:?}"
    );
    // Well past the backoff: the reconnect that was pending must not happen.
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(transport.established.lock().unwrap().len(), 1);
    assert_eq!(*events.lock().unwrap(), delivered, "events after the drop");
}
