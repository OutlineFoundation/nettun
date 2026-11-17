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
//! Split tunneling by name: nettun's resolver on the gateway answers names on the
//! non-default path with a synthetic address, and a connection to that address is
//! dialed by name on that path: through the transport, or directly.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use simple_dns::rdata::RData;
use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, RCODE, ResourceRecord, TYPE};

use crate::fakes::{MemDialers, serve};
use crate::harness::{Tunnel, WAIT};
use crate::wire::{self, DEVICE, GATEWAY, Parsed, Proto, TcpClient};
use nettun::ErrorCode;

/// A DNS query for the A record of `name`.
fn query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Packet::new_query(id);
    q.set_flags(PacketFlag::RECURSION_DESIRED);
    q.questions.push(simple_dns::Question::new(
        Name::new(name).unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    q.build_bytes_vec().unwrap()
}

/// The first A record of a DNS reply.
fn first_a(reply: &[u8]) -> Option<Ipv4Addr> {
    let p = Packet::parse(reply).ok()?;
    p.answers.iter().find_map(|r| match &r.rdata {
        RData::A(a) => Some(Ipv4Addr::from(a.address)),
        _ => None,
    })
}

/// Ask nettun's resolver on the gateway for `name` over UDP and return its reply.
fn ask_through_device(t: &Tunnel, sport: u16, name: &str) -> Option<Vec<u8>> {
    t.inject(&wire::udp(
        (DEVICE, sport),
        (GATEWAY, 53),
        &query(sport, name),
    ))
    .unwrap();
    let reply = t.take_packet(|raw| {
        Parsed::from(raw).is_some_and(|p| {
            p.src == GATEWAY
                && p.proto
                    == (Proto::Udp {
                        sport: 53,
                        dport: sport,
                    })
        })
    })?;
    Some(Parsed::from(&reply)?.payload)
}

/// Ask nettun's resolver on the gateway for `name` over UDP and return the A
/// record it answered with.
fn resolve_through_device(t: &Tunnel, sport: u16, name: &str) -> Option<Ipv4Addr> {
    first_a(&ask_through_device(t, sport, name)?)
}

/// A resolver on loopback, over TCP as nettun forwards, answering `answer` for
/// every name. Returns its address string.
fn loopback_resolver(answer: Ipv4Addr) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { break };
            let mut len = [0u8; 2];
            if conn.read_exact(&mut len).is_err() {
                continue;
            }
            let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if conn.read_exact(&mut q).is_err() {
                continue;
            }
            let packet = Packet::parse(&q).unwrap();
            let question = packet.questions[0].clone();
            let mut reply = Packet::new_reply(packet.id());
            reply.set_flags(PacketFlag::RECURSION_AVAILABLE);
            reply.questions.push(question.clone());
            reply.answers.push(ResourceRecord::new(
                question.qname.clone(),
                CLASS::IN,
                30,
                RData::A(answer.into()),
            ));
            let bytes = reply.build_bytes_vec().unwrap();
            let n = u16::try_from(bytes.len()).unwrap();
            let _ = conn.write_all(&n.to_be_bytes());
            let _ = conn.write_all(&bytes);
        }
    });
    addr.to_string()
}

/// A resolver on loopback like [`loopback_resolver`], with one thread per
/// connection: `slow.example` is answered after `delay`, and `big.example` with
/// `big` A records instead of one.
fn loopback_resolver_with(delay: Duration, big: u8) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { break };
            thread::spawn(move || {
                let mut len = [0u8; 2];
                if conn.read_exact(&mut len).is_err() {
                    return;
                }
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
                if conn.read_exact(&mut q).is_err() {
                    return;
                }
                let packet = Packet::parse(&q).unwrap();
                let question = packet.questions[0].clone();
                let name = question.qname.to_string();
                if name.starts_with("slow.") {
                    thread::sleep(delay);
                }
                let records = if name.starts_with("big.") { big } else { 1 };
                let mut reply = Packet::new_reply(packet.id());
                reply.set_flags(PacketFlag::RECURSION_AVAILABLE);
                reply.questions.push(question.clone());
                for i in 0..records {
                    reply.answers.push(ResourceRecord::new(
                        question.qname.clone(),
                        CLASS::IN,
                        30,
                        RData::A(Ipv4Addr::new(192, 0, 2, i).into()),
                    ));
                }
                let bytes = reply.build_bytes_vec_compressed().unwrap();
                let n = u16::try_from(bytes.len()).unwrap();
                let _ = conn.write_all(&n.to_be_bytes());
                let _ = conn.write_all(&bytes);
            });
        }
    });
    addr.to_string()
}

/// The next DNS reply from the gateway to `sport`, whichever query it answers.
fn next_reply(t: &Tunnel, sport: u16) -> Option<Vec<u8>> {
    let reply = t.take_packet(|raw| {
        Parsed::from(raw).is_some_and(|p| {
            p.src == GATEWAY
                && p.proto
                    == (Proto::Udp {
                        sport: 53,
                        dport: sport,
                    })
        })
    })?;
    Some(Parsed::from(&reply)?.payload)
}

/// A TCP echo server on loopback answering once in upper case, then closing.
fn loopback_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { break };
            let mut buf = [0u8; 4096];
            if let Ok(n) = conn.read(&mut buf)
                && n > 0
            {
                let _ = conn.write_all(&serve(&buf[..n]));
            }
        }
    });
    port
}

fn config(mode: &str, domain: &str, upstream: &str) -> String {
    format!(
        r#"{{"reconnect":{{"max_attempts":0}},"dns":["10.85.0.1"],
            "split":{{"mode":"{mode}","domains":["{domain}"],"upstream":["{upstream}"]}}}}"#
    )
}

#[test]
fn split_needs_the_gateway_as_resolver_and_the_synthetic_range_routed() {
    let mem = MemDialers::new(true);
    let e = Tunnel::new(
        r#"{"split":{"mode":"exclude","domains":["a.example"],"upstream":["9.9.9.9"]}}"#,
        &mem.vtable(),
    )
    .unwrap_err();
    assert!(e.message.contains("dns must include"), "{e:?}");
    let e = Tunnel::new(
        r#"{"dns":["10.85.0.1"],"routes":{"include":["10.0.0.0/8"]},
            "split":{"mode":"exclude","domains":["a.example"],"upstream":["9.9.9.9"]}}"#,
        &mem.vtable(),
    )
    .unwrap_err();
    assert!(e.message.contains("198.18.0.0/15"), "{e:?}");
    let e = Tunnel::new(
        r#"{"dns":["10.85.0.1"],"split":{"mode":"exclude","domains":["bad domain"],"upstream":["9.9.9.9"]}}"#,
        &mem.vtable(),
    )
    .unwrap_err();
    assert!(e.message.contains("invalid domain"), "{e:?}");
}

#[test]
fn included_names_reach_the_transport_by_name() {
    let mem = MemDialers::new(true);
    let t = Tunnel::new(
        &config("include", "app.example", "127.0.0.1:1"),
        &mem.vtable(),
    )
    .unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    let fake = resolve_through_device(&t, 40100, "www.app.example").expect("a synthetic answer");
    assert!(
        wire::fake_range_contains(fake),
        "{fake} is not in 198.18.0.0/15"
    );
    assert_eq!(
        resolve_through_device(&t, 40101, "www.app.example"),
        Some(fake),
        "the same name keeps its address"
    );

    let mut c = TcpClient::connect(&t, 40102, (fake, 443));
    assert_eq!(
        mem.dialed.take(WAIT, |_| true).as_deref(),
        Some("www.app.example:443"),
        "the transport is given the name, not the synthetic address"
    );
    c.write(b"hello");
    assert_eq!(c.read(5), serve(b"hello"));
    c.expect_close();
    c.close();
}

#[test]
fn excluded_names_are_resolved_and_dialed_directly() {
    let mem = MemDialers::new(true);
    let resolver = loopback_resolver(Ipv4Addr::LOCALHOST);
    let echo_port = loopback_echo();
    let t = Tunnel::new(
        &config("exclude", "direct.example", &resolver),
        &mem.vtable(),
    )
    .unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    let fake = resolve_through_device(&t, 40110, "direct.example").expect("a synthetic answer");
    assert!(wire::fake_range_contains(fake));

    // The connection is resolved on the direct path (the loopback resolver) and
    // reaches the loopback echo server without touching the transport.
    let mut c = TcpClient::connect(&t, 40111, (fake, echo_port));
    c.write(b"direct");
    assert_eq!(c.read(6), serve(b"direct"));
    c.expect_close();
    c.close();
    assert_eq!(mem.dialed.len(), 0, "{:?}", mem.dialed.all());
    assert!(
        t.protected.len() >= 2,
        "direct sockets are protected: resolver and connection"
    );

    // A name outside the rules is forwarded to the upstream through the transport.
    t.inject(&wire::udp(
        (DEVICE, 40112),
        (GATEWAY, 53),
        &query(7, "other.example"),
    ))
    .unwrap();
    assert_eq!(
        mem.dialed.take(WAIT, |_| true).as_deref(),
        Some(resolver.as_str()),
        "forwarded over TCP through the transport"
    );
}

#[test]
fn firefox_canary_is_nxdomain_unless_disabled() {
    // Firefox asks the system resolver for this name before using DNS over HTTPS;
    // NXDOMAIN makes it use the system resolver, so its names reach the rules.
    // Include mode, so that forwarded names reach the loopback resolver directly.
    let mem = MemDialers::new(true);
    let resolver = loopback_resolver(Ipv4Addr::new(192, 0, 2, 7));
    let t = Tunnel::new(&config("include", "a.example", &resolver), &mem.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    let reply = ask_through_device(&t, 40300, "Use-Application-DNS.net.").expect("a reply");
    let packet = Packet::parse(&reply).unwrap();
    assert_eq!(packet.id(), 40300);
    assert_eq!(packet.rcode(), RCODE::NameError);
    assert_eq!(packet.answers.len(), 0, "no record may carry an address");
    // Other names are unaffected.
    assert_eq!(
        resolve_through_device(&t, 40301, "other.example"),
        Some(Ipv4Addr::new(192, 0, 2, 7))
    );
    t.stop().unwrap();
    // The fake wakes the tunnel it was attached to; free this one before
    // attaching another.
    drop(t);

    // With the flag off the canary is forwarded like any other name.
    let mem = MemDialers::new(true);
    let cfg = config("include", "a.example", &resolver)
        .replace(r#""upstream""#, r#""firefox_canary":false,"upstream""#);
    let t = Tunnel::new(&cfg, &mem.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());
    assert_eq!(
        resolve_through_device(&t, 40302, "use-application-dns.net"),
        Some(Ipv4Addr::new(192, 0, 2, 7))
    );
}

#[test]
fn system_direct_upstream_needs_a_device_that_knows_the_network() {
    // A host-driven device never knows the network's resolvers, so "system" has
    // nothing to expand to and the start is refused rather than silently direct
    // to nothing.
    let mem = MemDialers::new(true);
    let cfg = config("exclude", "a.example", "127.0.0.1:1").replace(
        r#""upstream""#,
        r#""direct_upstream":["system"],"upstream""#,
    );
    let t = Tunnel::new(&cfg, &mem.vtable()).unwrap();
    let e = t.start().unwrap_err();
    assert_eq!(e.code, ErrorCode::Unsupported);
    assert!(e.message.contains("system"), "{e:?}");
    assert_eq!(t.state(), "disconnected");
    // Spelled any other way it is a configuration error.
    let bad = config("exclude", "a.example", "127.0.0.1:1").replace(
        r#""upstream""#,
        r#""direct_upstream":["System"],"upstream""#,
    );
    let e = Tunnel::new(&bad, &mem.vtable()).unwrap_err();
    assert!(e.message.contains("System"), "{e:?}");
}

#[test]
fn prefixes_are_decided_per_flow_at_the_relay() {
    // Exclude mode by address alone: no resolver is involved and `dns` need not
    // point at the gateway. A flow into the prefix is dialed directly over a
    // protected socket, anything else goes to the transport by address.
    let mem = MemDialers::new(true);
    let echo_port = loopback_echo();
    let t = Tunnel::new(
        r#"{"reconnect":{"max_attempts":0},"split":{"mode":"exclude","prefixes":["127.0.0.0/8"]}}"#,
        &mem.vtable(),
    )
    .unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    let mut c = TcpClient::connect(&t, 40400, (Ipv4Addr::LOCALHOST, echo_port));
    c.write(b"direct");
    assert_eq!(c.read(6), serve(b"direct"));
    c.expect_close();
    c.close();
    assert_eq!(mem.dialed.len(), 0, "{:?}", mem.dialed.all());
    assert!(t.protected.len() >= 1, "the direct socket is protected");

    let mut c = TcpClient::connect(&t, 40401, (Ipv4Addr::new(192, 0, 2, 9), 443));
    assert_eq!(
        mem.dialed.take(WAIT, |_| true).as_deref(),
        Some("192.0.2.9:443"),
        "outside the prefixes the transport is dialed, by address"
    );
    c.write(b"hello");
    assert_eq!(c.read(5), serve(b"hello"));
    c.expect_close();
    c.close();

    // Without name rules nettun is not the resolver: DNS to the gateway is a
    // flow like any other and follows the default path.
    t.inject(&wire::udp(
        (DEVICE, 40402),
        (GATEWAY, 53),
        &query(9, "any.example"),
    ))
    .unwrap();
    assert!(
        mem.datagrams
            .take(WAIT, |(dst, _)| dst == "10.85.0.1:53")
            .is_some(),
        "{:?}",
        mem.datagrams.all()
    );
    t.stop().unwrap();
}

#[test]
fn include_mode_prefixes_send_only_the_listed_addresses_through_the_transport() {
    let mem = MemDialers::new(true);
    let echo_port = loopback_echo();
    // A bare address is a host prefix.
    let t = Tunnel::new(
        r#"{"reconnect":{"max_attempts":0},"split":{"mode":"include","prefixes":["192.0.2.9"]}}"#,
        &mem.vtable(),
    )
    .unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    let mut c = TcpClient::connect(&t, 40410, (Ipv4Addr::new(192, 0, 2, 9), 80));
    assert_eq!(
        mem.dialed.take(WAIT, |_| true).as_deref(),
        Some("192.0.2.9:80")
    );
    c.write(b"in");
    assert_eq!(c.read(2), serve(b"in"));
    c.expect_close();
    c.close();

    let mut c = TcpClient::connect(&t, 40411, (Ipv4Addr::LOCALHOST, echo_port));
    c.write(b"out");
    assert_eq!(c.read(3), serve(b"out"));
    c.expect_close();
    c.close();
    assert_eq!(mem.dialed.len(), 0, "{:?}", mem.dialed.all());
    t.stop().unwrap();
}

#[test]
fn split_lists_are_validated() {
    let mem = MemDialers::new(true);
    let e = Tunnel::new(r#"{"split":{"mode":"exclude"}}"#, &mem.vtable()).unwrap_err();
    assert!(e.message.contains("domains or prefixes"), "{e:?}");
    let e = Tunnel::new(
        r#"{"split":{"mode":"exclude","prefixes":["203.0.113.0/40"]}}"#,
        &mem.vtable(),
    )
    .unwrap_err();
    assert!(e.message.contains("not a prefix"), "{e:?}");
    // By address alone: no resolver, so no gateway in dns and no upstream needed.
    Tunnel::new(
        r#"{"split":{"mode":"exclude","prefixes":["203.0.113.0/24","2001:db8::/32"]}}"#,
        &mem.vtable(),
    )
    .unwrap();
}

#[test]
fn an_unmapped_synthetic_address_is_refused() {
    let mem = MemDialers::new(true);
    let t = Tunnel::new(
        &config("exclude", "direct.example", "127.0.0.1:1"),
        &mem.vtable(),
    )
    .unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());
    let never_mapped = Ipv4Addr::new(198, 19, 200, 200);
    let mut c = TcpClient::connect(&t, 40120, (never_mapped, 80));
    c.expect_close();
    assert_eq!(mem.dialed.len(), 0);
    let _ = Arc::strong_count(&mem);
    assert_eq!(mem.released.load(Ordering::SeqCst), 0);
}

#[test]
fn split_needs_a_dialers_transport() {
    let rec = crate::fakes::Recorder::new();
    let e = Tunnel::new(&config("exclude", "a.example", "9.9.9.9"), &rec.vtable()).unwrap_err();
    assert_eq!(e.kind, "unsupported");
    assert!(e.message.contains("Dialers"), "{e:?}");
}

#[test]
fn queries_on_one_udp_flow_do_not_wait_for_each_other() {
    // A stub resolver sends the A and AAAA queries of one lookup from one socket.
    // Include mode, so that forwarded names reach the loopback resolver directly.
    let mem = MemDialers::new(true);
    let delay = Duration::from_millis(1500);
    let resolver = loopback_resolver_with(delay, 1);
    let t = Tunnel::new(&config("include", "a.example", &resolver), &mem.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    let sport = 40400;
    let started = Instant::now();
    for (id, name) in [(1, "slow.example"), (2, "fast.example")] {
        t.inject(&wire::udp((DEVICE, sport), (GATEWAY, 53), &query(id, name)))
            .unwrap();
    }
    let first = next_reply(&t, sport).expect("a reply");
    assert_eq!(
        Packet::parse(&first).unwrap().id(),
        2,
        "the query answered first is answered first"
    );
    assert!(
        started.elapsed() < delay,
        "the fast answer waited for the slow one: {:?}",
        started.elapsed()
    );
    let second = next_reply(&t, sport).expect("the slow reply");
    assert_eq!(Packet::parse(&second).unwrap().id(), 1);
    assert!(first_a(&second).is_some());
}

#[test]
fn an_answer_too_large_for_udp_is_truncated_and_whole_over_tcp() {
    let mem = MemDialers::new(true);
    // 100 A records with compressed names: about 1.6 kB.
    let resolver = loopback_resolver_with(Duration::ZERO, 100);
    let t = Tunnel::new(&config("include", "a.example", &resolver), &mem.vtable()).unwrap();
    t.start().unwrap();
    assert!(t.wait_state(0, "connected"));
    mem.attach(t.raw());

    // Without EDNS the client takes 512 bytes: an empty answer with the TC bit.
    let reply = ask_through_device(&t, 40410, "big.example").expect("a reply");
    assert!(reply.len() <= 512, "{} bytes over plain udp", reply.len());
    let packet = Packet::parse(&reply).unwrap();
    assert_eq!(packet.id(), 40410);
    assert!(packet.has_flags(PacketFlag::TRUNCATION));
    assert_eq!(packet.rcode(), RCODE::NoError);
    assert_eq!(packet.answers.len(), 0);
    assert_eq!(packet.questions.len(), 1);

    // A client advertising 4096 bytes is still held to what fits unfragmented.
    let mut q = Packet::new_query(7);
    q.set_flags(PacketFlag::RECURSION_DESIRED);
    q.questions.push(simple_dns::Question::new(
        Name::new("big.example").unwrap(),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    *q.opt_mut() = Some(simple_dns::rdata::OPT {
        opt_codes: Vec::new(),
        udp_packet_size: 4096,
        version: 0,
    });
    t.inject(&wire::udp(
        (DEVICE, 40411),
        (GATEWAY, 53),
        &q.build_bytes_vec().unwrap(),
    ))
    .unwrap();
    let reply = next_reply(&t, 40411).expect("a reply");
    assert!(
        Packet::parse(&reply)
            .unwrap()
            .has_flags(PacketFlag::TRUNCATION)
    );

    // An answer that fits passes untouched.
    assert!(resolve_through_device(&t, 40412, "small.example").is_some());

    // The retry over TCP gets all of it.
    let mut tcp = TcpClient::connect(&t, 40413, (GATEWAY, 53));
    let q = query(9, "big.example");
    let mut framed = u16::try_from(q.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    tcp.write(&framed);
    let len = tcp.read(2);
    let reply = tcp.read(usize::from(u16::from_be_bytes([len[0], len[1]])));
    let packet = Packet::parse(&reply).unwrap();
    assert!(!packet.has_flags(PacketFlag::TRUNCATION));
    assert_eq!(packet.answers.len(), 100);
}
