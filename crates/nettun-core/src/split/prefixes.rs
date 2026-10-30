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
//! Address rules: a set of prefixes, looked up per flow at the relay.
//!
//! Country-sized lists have thousands of entries, so the lookup is by prefix
//! length: one hash set of masked network addresses per length present, and a
//! lookup masks the address once per length. Dozens of lengths at most, each a
//! hash probe, whatever the list's size.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

#[derive(Debug, Default)]
pub(crate) struct Prefixes {
    v4: BTreeMap<u8, HashSet<Ipv4Addr>>,
    v6: BTreeMap<u8, HashSet<Ipv6Addr>>,
}

impl Prefixes {
    pub fn new(nets: &[IpNet]) -> Self {
        let mut p = Self::default();
        for net in nets {
            match net {
                IpNet::V4(n) => {
                    p.v4.entry(n.prefix_len()).or_default().insert(n.network());
                }
                IpNet::V6(n) => {
                    p.v6.entry(n.prefix_len()).or_default().insert(n.network());
                }
            }
        }
        p
    }

    /// Whether `ip` is inside one of the prefixes.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self
                .v4
                .iter()
                .any(|(len, set)| Ipv4Net::new(a, *len).is_ok_and(|n| set.contains(&n.network()))),
            IpAddr::V6(a) => self
                .v6
                .iter()
                .any(|(len, set)| Ipv6Net::new(a, *len).is_ok_and(|n| set.contains(&n.network()))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn matches_inside_the_prefixes_only() {
        let p = Prefixes::new(&nets(&[
            "203.0.113.0/24",
            "198.51.100.128/25",
            "192.0.2.7/32",
            "2001:db8::/32",
            "0.0.0.0/0",
        ]));
        assert!(p.contains("203.0.113.9".parse().unwrap()));
        assert!(p.contains("198.51.100.200".parse().unwrap()));
        assert!(p.contains("192.0.2.7".parse().unwrap()));
        assert!(p.contains("2001:db8:1::1".parse().unwrap()));
        // 0.0.0.0/0 covers every IPv4 address but no IPv6 one.
        assert!(p.contains("8.8.8.8".parse().unwrap()));
        assert!(!p.contains("2001:db9::1".parse().unwrap()));
        let narrow = Prefixes::new(&nets(&["198.51.100.128/25"]));
        assert!(!narrow.contains("198.51.100.1".parse().unwrap()));
        assert!(!narrow.contains("192.0.2.8".parse().unwrap()));
        assert!(!Prefixes::default().contains("1.1.1.1".parse().unwrap()));
    }
}
