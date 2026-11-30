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
//! The packets shape: raw IP both ways through `send_packet` and
//! `nettun_transport_inject`, with the counters following.

use crate::fakes::Recorder;
use crate::harness::{CONFIG, Tunnel, WAIT};
use crate::wire::{self, DEVICE, REMOTE};

#[test]
fn packets_flow_both_ways_and_are_counted() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));

    let out = wire::icmp_echo(DEVICE, REMOTE, 7, 1, b"outbound");
    t.inject(&out).unwrap();
    assert_eq!(
        rec.sent.take(WAIT, |p| *p == out),
        Some(out.clone()),
        "byte-identical to the transport"
    );

    let back = wire::udp((REMOTE, 53), (DEVICE, 4000), b"inbound");
    t.transport_inject(&back).unwrap();
    assert_eq!(
        t.take_packet(|p| *p == back),
        Some(back.clone()),
        "byte-identical to the device"
    );

    let stats = &t.status()["stats"];
    assert_eq!(stats["tx_bytes"], out.len());
    assert_eq!(stats["rx_bytes"], back.len());
    // A host-driven device: the host knows the network, nettun reports none.
    assert_eq!(t.status()["system_resolvers"], serde_json::json!([]));
}

#[test]
fn bursts_are_delivered_in_order() {
    let rec = Recorder::new();
    let t = Tunnel::new(CONFIG, &rec.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    let n = 200u16;
    for i in 0..n {
        t.inject(&wire::icmp_echo(DEVICE, REMOTE, 1, i, b"burst"))
            .unwrap();
    }
    for i in 0..n {
        let p = rec.sent.take(WAIT, |_| true).expect("every packet arrives");
        let want = wire::icmp_echo(DEVICE, REMOTE, 1, i, b"burst");
        assert_eq!(p, want, "packet {i} in order");
    }
}
