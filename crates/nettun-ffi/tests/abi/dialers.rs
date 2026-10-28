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
//! The dialers shape through the userspace stack: ICMP to the gateway, UDP and
//! TCP flows over non-blocking callbacks, blocking callbacks, socket handoff and
//! the built-in SOCKS5 client.

use std::ffi::{CString, c_char};
use std::net::TcpListener;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nettun::ErrorCode;

use crate::fakes::{LoopbackDialers, MemDialers, serve};
use crate::harness::{CONFIG, Tunnel, WAIT, take_error};
use crate::wire::{self, DEVICE, GATEWAY, Parsed, Proto, REMOTE, TcpClient};

fn connected(vt: &nettun::TransportVtable) -> Tunnel {
    let t = Tunnel::new(CONFIG, vt).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    t
}

fn connected_mem(nonblocking: bool) -> (Arc<MemDialers>, Tunnel) {
    let mem = MemDialers::new(nonblocking);
    let t = connected(&mem.vtable());
    mem.attach(t.raw());
    (mem, t)
}

fn echo_reply(t: &Tunnel, from: std::net::Ipv4Addr, id: u16, seq: u16) -> Option<Parsed> {
    t.take_packet(|raw| {
        Parsed::from(raw).is_some_and(|p| {
            p.src == from && p.dst == DEVICE && p.proto == (Proto::EchoReply { id, seq })
        })
    })
    .and_then(|raw| Parsed::from(&raw))
}

fn udp_reply(t: &Tunnel, from: (std::net::Ipv4Addr, u16), to_port: u16) -> Option<Parsed> {
    t.take_packet(|raw| {
        Parsed::from(raw).is_some_and(|p| {
            p.src == from.0
                && p.dst == DEVICE
                && p.proto
                    == (Proto::Udp {
                        sport: from.1,
                        dport: to_port,
                    })
        })
    })
    .and_then(|raw| Parsed::from(&raw))
}

#[test]
fn icmp_echo_is_answered_for_the_gateway_only() {
    let (_mem, t) = connected_mem(true);
    t.inject(&wire::icmp_echo(DEVICE, GATEWAY, 42, 1, b"hello gateway"))
        .unwrap();
    let reply = echo_reply(&t, GATEWAY, 42, 1).expect("echo reply from the gateway");
    assert_eq!(reply.payload, b"hello gateway");

    t.inject(&wire::icmp_echo(DEVICE, REMOTE, 42, 2, b"hello remote"))
        .unwrap();
    assert!(
        t.packets
            .take(Duration::from_millis(300), |raw| {
                Parsed::from(raw).is_some_and(|p| p.src == REMOTE)
            })
            .is_none(),
        "echo to other addresses is dropped"
    );
}

#[test]
fn multicast_and_broadcast_are_dropped_not_dialed() {
    let (mem, t) = connected_mem(true);
    for dst in [
        std::net::Ipv4Addr::new(224, 0, 0, 251),
        std::net::Ipv4Addr::BROADCAST,
        std::net::Ipv4Addr::new(10, 85, 0, 255),
    ] {
        t.inject(&wire::udp((DEVICE, 5353), (dst, 5353), b"discovery"))
            .unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(mem.datagrams.len(), 0, "{:?}", mem.datagrams.all());
    t.inject(&wire::udp((DEVICE, 5353), (REMOTE, 5353), b"unicast"))
        .unwrap();
    assert!(mem.datagrams.take(WAIT, |(_, d)| d == b"unicast").is_some());
}

fn udp_round_trip(mem: &MemDialers, t: &Tunnel) {
    t.inject(&wire::udp((DEVICE, 40000), (REMOTE, 53), b"query"))
        .unwrap();
    let (addr, data) = mem
        .datagrams
        .take(WAIT, |_| true)
        .expect("datagram at the transport");
    assert_eq!(addr, "203.0.113.10:53", "destination as address string");
    assert_eq!(data, b"query");
    let reply = udp_reply(t, (REMOTE, 53), 40000).expect("reply through the stack");
    assert_eq!(reply.payload, serve(b"query"));
    assert_eq!(t.status()["stats"]["udp_sessions"], 1);
}

fn tcp_round_trip(mem: &MemDialers, t: &Tunnel) {
    let mut c = TcpClient::connect(t, 40001, (REMOTE, 80));
    assert_eq!(
        mem.dialed.take(WAIT, |_| true).as_deref(),
        Some("203.0.113.10:80"),
        "dialed once the handshake completed"
    );
    c.write(b"GET / HTTP/1.0\r\n\r\n");
    let got = c.read(18);
    assert_eq!(got, serve(b"GET / HTTP/1.0\r\n\r\n"));
    // The server closed after answering: the stack passes the FIN on, and once we
    // close too the host stream is released.
    c.expect_close();
    c.close();
    assert!(
        mem.closed_streams.take(WAIT, |_| true).is_some(),
        "close_stream called"
    );
    assert_eq!(t.status()["stats"]["tcp_sessions"], 1);
}

#[test]
fn nonblocking_callbacks_relay_udp() {
    let (mem, t) = connected_mem(true);
    udp_round_trip(&mem, &t);
}

#[test]
fn nonblocking_callbacks_relay_tcp() {
    let (mem, t) = connected_mem(true);
    tcp_round_trip(&mem, &t);
}

#[test]
fn blocking_callbacks_relay_udp_and_tcp() {
    let (mem, t) = connected_mem(false);
    udp_round_trip(&mem, &t);
    tcp_round_trip(&mem, &t);
}

#[test]
fn a_refused_dial_closes_the_connection() {
    let (mem, t) = connected_mem(true);
    mem.refuse.store(true, Ordering::SeqCst);
    // The stack completes the handshake on its own, then closes once the dial
    // behind it fails (a FIN today; a RST would need ipstack support).
    let mut c = TcpClient::connect(&t, 40002, (REMOTE, 443));
    assert!(mem.dialed.take(WAIT, |_| true).is_some());
    c.expect_close();
    c.close();
    assert_eq!(t.status()["stats"]["tcp_sessions"], 1);
}

#[test]
fn stop_closes_open_host_streams() {
    let (mem, t) = connected_mem(true);
    // A stream the server never answers stays open until the tunnel stops.
    let mut c = TcpClient::connect(&t, 40003, (REMOTE, 80));
    assert!(mem.dialed.take(WAIT, |_| true).is_some());
    c.close(); // our FIN alone does not close the host side: it may still answer
    t.stop().unwrap();
    assert!(t.wait_state(0, "disconnected"));
    assert!(
        mem.closed_streams.take(WAIT, |_| true).is_some(),
        "close_stream on stop"
    );
    assert_eq!(mem.released.load(Ordering::SeqCst), 0);
    drop(t);
    assert_eq!(mem.released.load(Ordering::SeqCst), 1);
}

#[test]
fn socket_handoff_relays_udp_and_tcp() {
    let lb = LoopbackDialers::new();
    let t = connected(&lb.vtable());

    let udp_echo = match lb.udp_echo {
        std::net::SocketAddr::V4(a) => (*a.ip(), a.port()),
        std::net::SocketAddr::V6(_) => unreachable!(),
    };
    t.inject(&wire::udp((DEVICE, 40010), udp_echo, b"datagram"))
        .unwrap();
    let reply = udp_reply(&t, udp_echo, 40010).expect("UDP reply over the handed-over socket");
    assert_eq!(reply.payload, serve(b"datagram"));

    let mut c = TcpClient::connect(&t, 40011, (REMOTE, 80));
    assert_eq!(
        lb.dialed.take(WAIT, |_| true).as_deref(),
        Some("203.0.113.10:80")
    );
    c.write(b"stream");
    assert_eq!(c.read(6), serve(b"stream"));
    c.expect_close();
    c.close();
}

#[test]
fn socks5_transport_protects_its_sockets() {
    // A listener that accepts and hangs up: the SOCKS5 handshake fails, which is
    // enough to see the dial go out through a protected socket.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            drop(conn);
        }
    });
    let addr = CString::new(addr.to_string()).unwrap();
    let mut vt = crate::harness::empty_vtable(nettun::TransportKind::Socks5);
    let mut err: *mut c_char = ptr::null_mut();
    // SAFETY: valid strings and out-pointers.
    let rc = unsafe {
        nettun::nettun_transport_socks5(
            addr.as_ptr(),
            ptr::null(),
            ptr::null(),
            &raw mut vt,
            &raw mut err,
        )
    };
    assert_eq!(rc, ErrorCode::Ok);
    let t = connected(&vt);
    let mut c = TcpClient::connect(&t, 40020, (REMOTE, 443));
    let fd = t
        .protected
        .take(WAIT, |_| true)
        .expect("protect callback for the proxy socket");
    assert!(fd >= 0);
    // The proxy hung up: the stack closes the device-side connection.
    c.expect_close();
    c.close();

    // A bad proxy address is rejected up front.
    let bad = CString::new("not an address").unwrap();
    let mut vt2 = crate::harness::empty_vtable(nettun::TransportKind::Socks5);
    // SAFETY: as above.
    let rc = unsafe {
        nettun::nettun_transport_socks5(
            bad.as_ptr(),
            ptr::null(),
            ptr::null(),
            &raw mut vt2,
            &raw mut err,
        )
    };
    assert_eq!(rc, ErrorCode::InvalidArgument);
    let e = take_error(rc, err);
    assert_eq!(e.kind, "invalid_argument");
}
