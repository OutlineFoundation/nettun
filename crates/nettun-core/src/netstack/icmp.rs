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
//! ICMP and `ICMPv6` echo to the gateway addresses, answered locally so that
//! `ping 10.85.0.1` proves the path into the relay.

use std::net::IpAddr;

use ipstack::{IpNumber, IpStackUnknownTransport};

/// Turn an ICMP or `ICMPv6` echo request into a reply sent back through the stack,
/// which swaps the IP addresses itself. Returns false for anything else.
pub(super) fn answer_echo(u: &IpStackUnknownTransport) -> bool {
    let payload = u.payload();
    if payload.len() < 8 {
        return false;
    }
    match (u.src_addr(), u.dst_addr(), u.ip_protocol()) {
        (IpAddr::V4(_), IpAddr::V4(_), IpNumber::ICMP) if payload[0] == 8 && payload[1] == 0 => {
            let mut reply = payload.to_vec();
            reply[0] = 0; // echo reply
            reply[2..4].copy_from_slice(&[0, 0]);
            let sum = ones_complement(&reply, 0);
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            u.send(reply).is_ok()
        }
        (IpAddr::V6(src), IpAddr::V6(dst), IpNumber::IPV6_ICMP)
            if payload[0] == 128 && payload[1] == 0 =>
        {
            let mut reply = payload.to_vec();
            reply[0] = 129; // echo reply
            reply[2..4].copy_from_slice(&[0, 0]);
            // Pseudo-header of the reply: from the pinged address back to the sender.
            let mut acc = 0u32;
            for chunk in dst.octets().chunks(2).chain(src.octets().chunks(2)) {
                acc += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            let len = u32::try_from(reply.len()).unwrap_or(u32::MAX);
            acc += (len >> 16) + (len & 0xffff) + u32::from(IpNumber::IPV6_ICMP.0);
            let sum = ones_complement(&reply, acc);
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            u.send(reply).is_ok()
        }
        _ => false,
    }
}

/// Internet checksum of `data` starting from `acc`.
pub(super) fn ones_complement(data: &[u8], mut acc: u32) -> u16 {
    for chunk in data.chunks(2) {
        acc += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    // The loop above folded the carries; the low 16 bits are the sum.
    !(u16::try_from(acc & 0xffff).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::ones_complement;

    #[test]
    fn checksum_matches_a_known_icmp_echo() {
        // Echo request, id 1, seq 1, no payload; checksum field zeroed.
        let req = [8u8, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(ones_complement(&req, 0), 0xf7fd);
        // The reply (type 0) differs by 8 in the first word.
        let rep = [0u8, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(ones_complement(&rep, 0), 0xfffd);
        // A packet with a correct checksum sums to zero.
        let full = [8u8, 0, 0xf7, 0xfd, 0, 1, 0, 1];
        assert_eq!(ones_complement(&full, 0), 0);
        // Odd length pads with a zero byte.
        assert_eq!(
            ones_complement(&[0x12, 0x34, 0x56], 0),
            !(0x1234u16.wrapping_add(0x5600))
        );
    }
}
