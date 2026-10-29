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
//! A userspace client: builds the packets a device would emit and parses the
//! ones the stack sends back, with a minimal TCP state machine for one flow.

use std::net::Ipv4Addr;

use etherparse::{Icmpv4Type, NetSlice, PacketBuilder, SlicedPacket, TransportSlice};

use crate::harness::Tunnel;

/// The device address from the default configuration (`10.85.0.2/24`).
pub const DEVICE: Ipv4Addr = Ipv4Addr::new(10, 85, 0, 2);
/// The gateway nettun answers ICMP echo for in dialers mode.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 85, 0, 1);
/// A documentation address standing in for "the internet".
pub const REMOTE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

pub fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let b = PacketBuilder::ipv4(src.octets(), dst.octets(), 64).icmpv4_echo_request(id, seq);
    let mut out = Vec::with_capacity(b.size(payload.len()));
    b.write(&mut out, payload).unwrap();
    out
}

pub fn udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let b = PacketBuilder::ipv4(src.0.octets(), dst.0.octets(), 64).udp(src.1, dst.1);
    let mut out = Vec::with_capacity(b.size(payload.len()));
    b.write(&mut out, payload).unwrap();
    out
}

/// TCP flags of a segment to build.
#[derive(Default, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // they are flags
pub struct Flags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub psh: bool,
}

pub fn tcp(
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: Flags,
    payload: &[u8],
) -> Vec<u8> {
    let mut b =
        PacketBuilder::ipv4(src.0.octets(), dst.0.octets(), 64).tcp(src.1, dst.1, seq, 65535);
    if flags.syn {
        b = b.syn();
    }
    if flags.ack {
        b = b.ack(ack);
    }
    if flags.fin {
        b = b.fin();
    }
    if flags.psh {
        b = b.psh();
    }
    let mut out = Vec::with_capacity(b.size(payload.len()));
    b.write(&mut out, payload).unwrap();
    out
}

/// What a parsed packet carries above IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proto {
    EchoReply {
        id: u16,
        seq: u16,
    },
    Udp {
        sport: u16,
        dport: u16,
    },
    Tcp {
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        syn: bool,
        ack_flag: bool,
        fin: bool,
        rst: bool,
    },
    Other,
}

/// An IPv4 packet the stack emitted, decoded for assertions.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: Proto,
    pub payload: Vec<u8>,
}

impl Parsed {
    /// None for anything that is not well-formed IPv4.
    pub fn from(bytes: &[u8]) -> Option<Self> {
        let sliced = SlicedPacket::from_ip(bytes).ok()?;
        let Some(NetSlice::Ipv4(ip)) = sliced.net else {
            return None;
        };
        let src = ip.header().source_addr();
        let dst = ip.header().destination_addr();
        let (proto, payload) = match sliced.transport {
            Some(TransportSlice::Icmpv4(i)) => {
                let proto = match i.icmp_type() {
                    Icmpv4Type::EchoReply(h) => Proto::EchoReply {
                        id: h.id,
                        seq: h.seq,
                    },
                    _ => Proto::Other,
                };
                (proto, i.payload().to_vec())
            }
            Some(TransportSlice::Udp(u)) => (
                Proto::Udp {
                    sport: u.source_port(),
                    dport: u.destination_port(),
                },
                u.payload().to_vec(),
            ),
            Some(TransportSlice::Tcp(t)) => (
                Proto::Tcp {
                    sport: t.source_port(),
                    dport: t.destination_port(),
                    seq: t.sequence_number(),
                    ack: t.acknowledgment_number(),
                    syn: t.syn(),
                    ack_flag: t.ack(),
                    fin: t.fin(),
                    rst: t.rst(),
                },
                t.payload().to_vec(),
            ),
            _ => (Proto::Other, Vec::new()),
        };
        Some(Self {
            src,
            dst,
            proto,
            payload,
        })
    }

    /// The TCP flags and numbers, if this is a TCP segment.
    pub fn tcp(&self) -> Option<(u32, u32, bool, bool, bool, bool)> {
        match self.proto {
            Proto::Tcp {
                seq,
                ack,
                syn,
                ack_flag,
                fin,
                rst,
                ..
            } => Some((seq, ack, syn, ack_flag, fin, rst)),
            _ => None,
        }
    }
}

/// One TCP connection from the device side, driven step by step.
pub struct TcpClient<'a> {
    t: &'a Tunnel,
    pub sport: u16,
    pub dst: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    /// The stack's FIN was seen (possibly on a data segment) and acknowledged.
    fin_seen: bool,
}

impl<'a> TcpClient<'a> {
    /// Three-way handshake; panics if the stack does not answer the SYN.
    pub fn connect(t: &'a Tunnel, sport: u16, dst: (Ipv4Addr, u16)) -> Self {
        let mut c = Self {
            t,
            sport,
            dst,
            seq: 1000,
            ack: 0,
            fin_seen: false,
        };
        c.send(
            Flags {
                syn: true,
                ..Flags::default()
            },
            &[],
        );
        c.seq += 1;
        let synack = c
            .take(|p| matches!(p.tcp(), Some((_, ack, true, true, _, _)) if ack == c.seq))
            .expect("SYN-ACK from the stack");
        c.ack = synack.tcp().unwrap().0 + 1;
        c.send(
            Flags {
                ack: true,
                ..Flags::default()
            },
            &[],
        );
        c
    }

    /// Every packet of this flow still in the inbox, decoded, for failure reports.
    pub fn remaining(&self) -> Vec<Parsed> {
        self.t
            .packets
            .all()
            .iter()
            .filter_map(|raw| Parsed::from(raw))
            .filter(|p| matches!(p.proto, Proto::Tcp { dport, .. } if dport == self.sport))
            .collect()
    }

    fn take(&self, mut pred: impl FnMut(&Parsed) -> bool) -> Option<Parsed> {
        let (sport, dst) = (self.sport, self.dst);
        self.t
            .take_packet(|raw| {
                Parsed::from(raw).is_some_and(|p| {
                    p.src == dst.0
                        && p.dst == DEVICE
                        && matches!(p.proto, Proto::Tcp { sport: s, dport: d, .. } if s == dst.1 && d == sport)
                        && pred(&p)
                })
            })
            .and_then(|raw| Parsed::from(&raw))
    }

    fn send(&self, flags: Flags, payload: &[u8]) {
        let pkt = tcp(
            (DEVICE, self.sport),
            self.dst,
            self.seq,
            self.ack,
            flags,
            payload,
        );
        self.t.inject(&pkt).unwrap();
    }

    /// Send `data` in one segment.
    pub fn write(&mut self, data: &[u8]) {
        self.send(
            Flags {
                ack: true,
                psh: true,
                ..Flags::default()
            },
            data,
        );
        self.seq += u32::try_from(data.len()).unwrap();
    }

    /// Collect `n` payload bytes from the stack, acknowledging each segment.
    pub fn read(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < n {
            let expected = self.ack;
            let seg = self
                .take(|p| !p.payload.is_empty() && p.tcp().unwrap().0 == expected)
                .expect("data segment from the stack");
            out.extend_from_slice(&seg.payload);
            self.ack += u32::try_from(seg.payload.len()).unwrap();
            if seg.tcp().unwrap().4 {
                // FIN on the last data segment.
                self.ack += 1;
                self.fin_seen = true;
            }
            self.send(
                Flags {
                    ack: true,
                    ..Flags::default()
                },
                &[],
            );
        }
        out
    }

    /// Wait for the stack to close (FIN, acknowledged here, or RST). A FIN already
    /// taken by `read` counts.
    pub fn expect_close(&mut self) {
        if self.fin_seen {
            return;
        }
        let seg = self
            .take(|p| {
                let (_, _, _, _, fin, rst) = p.tcp().unwrap();
                fin || rst
            })
            .unwrap_or_else(|| panic!("FIN or RST from the stack; seen: {:#?}", self.remaining()));
        let (seq, _, _, _, fin, _) = seg.tcp().unwrap();
        if fin {
            self.ack = seq + u32::try_from(seg.payload.len()).unwrap() + 1;
            self.fin_seen = true;
            self.send(
                Flags {
                    ack: true,
                    ..Flags::default()
                },
                &[],
            );
        }
    }

    /// Send our FIN; the stack's ACK is not awaited.
    pub fn close(&mut self) {
        self.send(
            Flags {
                fin: true,
                ack: true,
                ..Flags::default()
            },
            &[],
        );
        self.seq += 1;
    }
}

/// Whether `ip` is in nettun's synthetic address range, `198.18.0.0/15`.
pub fn fake_range_contains(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}
