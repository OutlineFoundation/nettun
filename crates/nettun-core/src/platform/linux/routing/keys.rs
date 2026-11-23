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
//! How a rule or a route listed by the kernel is matched with one nettun installed:
//! by the parts nettun sets, since the kernel's replies carry more attributes than
//! the requests did, and with the kernel's defaults filled in where it adds them.

use std::fmt;
use std::net::IpAddr;

use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType};
use netlink_packet_route::rule::{RuleAttribute, RuleMessage};

/// What identifies a policy rule when comparing the kernel's list with ours: the
/// parts nettun sets. The kernel's replies carry more (flags, protocol) than the
/// request did, so the messages themselves do not compare equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RuleKey {
    pub(super) family: AddressFamily,
    pub(super) priority: Option<u32>,
    pub(super) table: u32,
    pub(super) fwmark: Option<u32>,
    pub(super) uid: Option<(u32, u32)>,
    pub(super) dst: Option<(IpAddr, u8)>,
    /// `suppress_prefixlength`: what tells a local-network rule from an exclude
    /// rule for the same prefix.
    pub(super) suppress: Option<u32>,
}

pub(super) fn rule_key(m: &RuleMessage) -> RuleKey {
    let mut k = RuleKey {
        family: m.header.family,
        priority: None,
        table: u32::from(m.header.table),
        fwmark: None,
        uid: None,
        dst: None,
        suppress: None,
    };
    for a in &m.attributes {
        match a {
            RuleAttribute::Priority(p) => k.priority = Some(*p),
            RuleAttribute::Table(t) => k.table = *t,
            RuleAttribute::FwMark(f) => k.fwmark = Some(*f),
            RuleAttribute::UidRange(r) => k.uid = Some((r.start, r.end)),
            RuleAttribute::Destination(ip) => k.dst = Some((*ip, m.header.dst_len)),
            // The kernel lists rules without the attribute as -1.
            RuleAttribute::SuppressPrefixLen(n) if *n != u32::MAX => k.suppress = Some(*n),
            _ => {}
        }
    }
    k
}

impl fmt::Display for RuleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rule {} priority {}",
            family_name(self.family),
            opt(self.priority)
        )?;
        if let Some(mark) = self.fwmark {
            write!(f, " fwmark {mark:#x}")?;
        }
        if let Some((start, end)) = self.uid {
            write!(f, " uidrange {start}-{end}")?;
        }
        if let Some((ip, len)) = self.dst {
            write!(f, " to {ip}/{len}")?;
        }
        write!(f, " lookup {}", self.table)?;
        if let Some(n) = self.suppress {
            write!(f, " suppress_prefixlength {n}")?;
        }
        Ok(())
    }
}

/// What identifies a route when comparing the kernel's list with ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RouteKey {
    pub(super) family: AddressFamily,
    pub(super) table: u32,
    pub(super) dst: Option<(IpAddr, u8)>,
    pub(super) kind: RouteType,
    pub(super) oif: Option<u32>,
    /// Always set: a route added without a metric gets the family's default,
    /// which the kernel then lists (IPv6) or omits (IPv4).
    pub(super) metric: u32,
}

/// The metric the kernel gives a route added without one.
pub(super) fn default_metric(family: AddressFamily) -> u32 {
    match family {
        AddressFamily::Inet6 => 1024,
        _ => 0,
    }
}

pub(super) fn route_key(m: &RouteMessage) -> RouteKey {
    let mut k = RouteKey {
        family: m.header.address_family,
        table: u32::from(m.header.table),
        dst: None,
        kind: m.header.kind,
        oif: None,
        metric: default_metric(m.header.address_family),
    };
    let len = m.header.destination_prefix_length;
    for a in &m.attributes {
        match a {
            RouteAttribute::Table(t) => k.table = *t,
            // The kernel attaches `dev lo` to IPv6 reject routes; the interface
            // only identifies a unicast route.
            RouteAttribute::Oif(i) if m.header.kind == RouteType::Unicast => k.oif = Some(*i),
            RouteAttribute::Priority(p) => k.metric = *p,
            // The kernel omits the destination of a default route; we set it.
            RouteAttribute::Destination(RouteAddress::Inet(ip)) if len > 0 => {
                k.dst = Some((IpAddr::V4(*ip), len));
            }
            RouteAttribute::Destination(RouteAddress::Inet6(ip)) if len > 0 => {
                k.dst = Some((IpAddr::V6(*ip), len));
            }
            _ => {}
        }
    }
    k
}

impl fmt::Display for RouteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "route {} ", family_name(self.family))?;
        if self.kind == RouteType::Unreachable {
            write!(f, "unreachable ")?;
        }
        match self.dst {
            Some((ip, len)) => write!(f, "{ip}/{len}")?,
            None => write!(f, "default")?,
        }
        if let Some(oif) = self.oif {
            write!(f, " dev #{oif}")?;
        }
        if self.metric != default_metric(self.family) {
            write!(f, " metric {}", self.metric)?;
        }
        write!(f, " table {}", self.table)
    }
}

pub(super) fn family_name(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Inet => "v4",
        AddressFamily::Inet6 => "v6",
        _ => "?",
    }
}

pub(super) fn opt(v: Option<u32>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use netlink_packet_route::route::RouteScope;
    use netlink_packet_route::rule::RuleUidRange;
    use rtnetlink::RouteMessageBuilder;

    use super::*;

    /// A request as nettun builds it and the same rule as the kernel lists it (with
    /// the attributes the kernel adds) share a key; a different selector does not.
    #[test]
    fn rule_keys_identify_selectors() {
        let mut ours = RuleMessage::default();
        ours.header.family = AddressFamily::Inet;
        ours.header.table = 254;
        ours.attributes.push(RuleAttribute::FwMark(0x6e74));
        ours.attributes.push(RuleAttribute::Priority(7112));

        let mut kernel = ours.clone();
        kernel.attributes.push(RuleAttribute::Table(254));
        kernel.attributes.push(RuleAttribute::Table(254)); // listed twice by some kernels
        assert_eq!(rule_key(&ours), rule_key(&kernel));
        assert_eq!(
            rule_key(&ours).to_string(),
            "rule v4 priority 7112 fwmark 0x6e74 lookup 254"
        );

        // A local-network rule and an exclude rule for the same prefix differ by
        // the suppression; a rule listed without one (-1) has none.
        let mut exclude = RuleMessage::default();
        exclude.header.family = AddressFamily::Inet;
        exclude.header.table = 254;
        exclude.header.dst_len = 16;
        exclude
            .attributes
            .push(RuleAttribute::Destination(IpAddr::V4(Ipv4Addr::new(
                192, 168, 0, 0,
            ))));
        exclude.attributes.push(RuleAttribute::Priority(7112));
        let mut local = exclude.clone();
        local.attributes.push(RuleAttribute::SuppressPrefixLen(0));
        assert_ne!(rule_key(&exclude), rule_key(&local));
        let mut listed = exclude.clone();
        listed
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(u32::MAX));
        assert_eq!(rule_key(&exclude), rule_key(&listed));
        assert_eq!(
            rule_key(&local).to_string(),
            "rule v4 priority 7112 to 192.168.0.0/16 lookup 254 suppress_prefixlength 0"
        );

        let mut uid = RuleMessage::default();
        uid.header.family = AddressFamily::Inet;
        uid.header.table = 254;
        uid.attributes.push(RuleAttribute::UidRange(RuleUidRange {
            start: 990,
            end: 990,
        }));
        uid.attributes.push(RuleAttribute::Priority(7112));
        assert_ne!(rule_key(&ours), rule_key(&uid));
        assert_eq!(
            rule_key(&uid).to_string(),
            "rule v4 priority 7112 uidrange 990-990 lookup 254"
        );
    }

    /// The kernel lists an IPv6 route added without a metric at 1024; our record
    /// has none. The keys still match.
    #[test]
    fn route_keys_apply_the_kernel_default_metric() {
        let ours = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
            .kind(RouteType::Unreachable)
            .table_id(7113)
            .build();
        let mut kernel = ours.clone();
        kernel.attributes.push(RouteAttribute::Priority(1024));
        kernel.attributes.push(RouteAttribute::Oif(1)); // `dev lo`, as the kernel lists it
        assert_eq!(route_key(&ours), route_key(&kernel));
        assert_eq!(
            route_key(&ours).to_string(),
            "route v6 unreachable default table 7113"
        );
    }

    /// Our default route carries a `0.0.0.0/0` destination, the kernel's does not;
    /// the keys still match. A kill-switch route differs by kind and metric.
    #[test]
    fn route_keys_normalise_default_routes() {
        let ours = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .output_interface(7)
            .scope(RouteScope::Link)
            .table_id(7113)
            .build();
        let mut kernel = ours.clone();
        kernel
            .attributes
            .retain(|a| !matches!(a, RouteAttribute::Destination(_)));
        assert_eq!(route_key(&ours), route_key(&kernel));
        assert_eq!(
            route_key(&ours).to_string(),
            "route v4 default dev #7 table 7113"
        );

        let blackhole = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .kind(RouteType::Unreachable)
            .priority(4096)
            .table_id(7113)
            .build();
        assert_ne!(route_key(&ours), route_key(&blackhole));
        assert_eq!(
            route_key(&blackhole).to_string(),
            "route v4 unreachable default metric 4096 table 7113"
        );
    }
}
