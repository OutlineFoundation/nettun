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
//! Policy routing on Linux, mirroring the layout Outline's Go client uses:
//!
//! ```text
//! ip rule add priority P-1 fwmark M           lookup main    # protected sockets
//! ip rule add priority P-1 to <exclude>       lookup main    # per excluded prefix
//! ip rule add priority P-1 uidrange U-U       lookup main    # per bypass uid
//! ip rule add priority P                      lookup T       # everyone else
//! ip route add <include> dev <tun> table T                   # per included prefix
//! ip route add unreachable ::/0 table T                      # if v6 captured but unassigned
//! ip route add unreachable <include> metric 4096 table T     # kill_switch: per included prefix
//! ```
//!
//! With `kill_switch` the unreachable routes sit behind the device routes, so when the
//! device disappears lookups hit them instead of falling through to the main table;
//! the rules and those routes survive a reconnect teardown and are reused (not
//! purged) by the next session, and only a stop or giving up removes them.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::StreamExt;
use ipnet::IpNet;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{RouteAddress, RouteAttribute};
use netlink_packet_route::route::{RouteMessage, RouteScope, RouteType};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RuleUidRange};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};
use tracing::{debug, warn};

use crate::config::TunnelConfig;
use crate::error::{Error, Result};
use crate::platform::Teardown;

const MAIN_TABLE: u32 = 254;
/// Metric of the kill-switch blackhole routes: anything beats it while the device
/// route (metric 0) exists.
const KILL_SWITCH_METRIC: u32 = 4096;

pub(crate) struct Routing {
    handle: Handle,
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
    kill_switch: bool,
}

fn exists(e: &rtnetlink::Error) -> bool {
    let s = e.to_string();
    s.contains("EEXIST") || s.contains("File exists")
}

/// Remove every rule at our priorities and every route in our table, with no
/// session object: what a reconnect teardown kept when no session follows, or
/// what a crashed run left, on request.
pub(crate) async fn purge(config: &TunnelConfig) -> Result<()> {
    let (conn, handle, _) =
        rtnetlink::new_connection().map_err(|e| routing_err("open netlink", e))?;
    tokio::spawn(conn);
    for what in purge_table(&handle, config, &[], &[]).await {
        warn!(%what, "removed routing state left by a previous run");
    }
    Ok(())
}

fn routing_err(what: &str, e: impl fmt::Display) -> Error {
    let msg = format!("{what}: {e}");
    if msg.contains("EPERM") || msg.contains("Operation not permitted") {
        Error::Permission(msg)
    } else {
        Error::Routing(msg)
    }
}

impl Routing {
    pub async fn apply(config: &TunnelConfig, ifindex: u32) -> Result<Self> {
        let (conn, handle, _) =
            rtnetlink::new_connection().map_err(|e| routing_err("open netlink", e))?;
        tokio::spawn(conn);
        let mut this = Routing {
            handle,
            rules: vec![],
            routes: vec![],
            kill_switch: config.kill_switch,
        };

        // A previous run that died without teardown leaves rules pointing at an
        // empty table and an IPv6 blackhole behind. Clear them before adding ours,
        // unless they are the kill switch doing its job: then they are reused, and
        // the capture never lapses between sessions.
        if config.kill_switch {
            debug!("kill switch: reusing capture state left by a previous session, if any");
        } else {
            this.purge_stale(config, "left by a previous run").await;
        }

        if let Err(e) = this.apply_inner(config, ifindex).await {
            if let Err(cleanup) = this.remove_inner().await {
                warn!(error = %cleanup, "cleanup after failed routing setup was incomplete");
            }
            return Err(e);
        }

        // With the kill switch, the purge comes after our own state is up so that
        // capture never lapses: it removes what an earlier run installed under a
        // different configuration (a bypass for a user or a prefix no longer
        // listed) that would otherwise stay in force.
        if config.kill_switch {
            this.purge_stale(config, "from a previous run and not in this configuration")
                .await;
        }
        Ok(this)
    }

    async fn apply_inner(&mut self, config: &TunnelConfig, ifindex: u32) -> Result<()> {
        let table = config.linux.routing_table;
        let prio = config.linux.rule_priority;
        let has_v6_addr = config.ipv6.is_some();

        if let Some(v6) = config.ipv6 {
            self.handle
                .address()
                .add(ifindex, IpAddr::V6(v6.addr()), v6.prefix_len())
                .execute()
                .await
                .map_err(|e| routing_err("assign ipv6 address", e))?;
        }

        // Routes into the device.
        for net in &config.routes.include {
            let msg = match net {
                IpNet::V4(n) => RouteMessageBuilder::<Ipv4Addr>::new()
                    .destination_prefix(n.addr(), n.prefix_len())
                    .output_interface(ifindex)
                    .scope(RouteScope::Link)
                    .table_id(table)
                    .build(),
                IpNet::V6(n) if has_v6_addr => RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(n.addr(), n.prefix_len())
                    .output_interface(ifindex)
                    .scope(RouteScope::Link)
                    .table_id(table)
                    .build(),
                // No v6 address on the device: blackhole instead of leaking.
                IpNet::V6(n) => RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(n.addr(), n.prefix_len())
                    .kind(RouteType::Unreachable)
                    .table_id(table)
                    .build(),
            };
            self.add_route(msg).await?;
            // Kill switch: the same prefix unreachable, behind the device route.
            if config.kill_switch {
                let blackhole = match net {
                    IpNet::V4(n) => Some(
                        RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix(n.addr(), n.prefix_len())
                            .kind(RouteType::Unreachable)
                            .priority(KILL_SWITCH_METRIC)
                            .table_id(table)
                            .build(),
                    ),
                    IpNet::V6(n) if has_v6_addr => Some(
                        RouteMessageBuilder::<Ipv6Addr>::new()
                            .destination_prefix(n.addr(), n.prefix_len())
                            .kind(RouteType::Unreachable)
                            .priority(KILL_SWITCH_METRIC)
                            .table_id(table)
                            .build(),
                    ),
                    IpNet::V6(_) => None, // already unreachable above
                };
                if let Some(msg) = blackhole {
                    self.add_route(msg).await?;
                }
            }
        }

        // Bypass rules first (lower priority number wins), then the capture rules.
        let mark = config.linux.fwmark;
        self.add_rule(
            self.handle.rule().add().v4().fw_mark(mark),
            MAIN_TABLE,
            prio - 1,
        )
        .await?;
        self.add_rule(
            self.handle.rule().add().v6().fw_mark(mark),
            MAIN_TABLE,
            prio - 1,
        )
        .await?;
        for net in &config.routes.exclude {
            match net {
                IpNet::V4(n) => {
                    let req = self
                        .handle
                        .rule()
                        .add()
                        .v4()
                        .destination_prefix(n.addr(), n.prefix_len());
                    self.add_rule(req, MAIN_TABLE, prio - 1).await?;
                }
                IpNet::V6(n) => {
                    let req = self
                        .handle
                        .rule()
                        .add()
                        .v6()
                        .destination_prefix(n.addr(), n.prefix_len());
                    self.add_rule(req, MAIN_TABLE, prio - 1).await?;
                }
            }
        }
        for &uid in &config.linux.bypass_uids {
            for v6 in [false, true] {
                let mut req = self.handle.rule().add();
                req.message_mut()
                    .attributes
                    .push(RuleAttribute::UidRange(RuleUidRange {
                        start: uid,
                        end: uid,
                    }));
                if v6 {
                    self.add_rule(req.v6(), MAIN_TABLE, prio - 1).await?;
                } else {
                    self.add_rule(req.v4(), MAIN_TABLE, prio - 1).await?;
                }
            }
        }
        self.add_rule(self.handle.rule().add().v4(), table, prio)
            .await?;
        self.add_rule(self.handle.rule().add().v6(), table, prio)
            .await?;
        Ok(())
    }

    /// Delete rules at our priorities and routes in our table that this session did
    /// not install, each logged with its selector so an operator can tell a stale
    /// nettun rule from a foreign one. Best effort: failures are logged, not fatal,
    /// because `apply` reports its own.
    async fn purge_stale(&self, config: &TunnelConfig, why: &str) {
        for what in purge_table(&self.handle, config, &self.rules, &self.routes).await {
            warn!(%what, "removed routing state {why}");
        }
    }

    async fn add_route(&mut self, msg: RouteMessage) -> Result<()> {
        match self.handle.route().add(msg.clone()).execute().await {
            Ok(()) => {}
            // Kept by the previous session's reconnect teardown; ours now.
            Err(e) if self.kill_switch && exists(&e) => debug!("route already present, reused"),
            Err(e) => return Err(routing_err(&format!("add route {msg:?}"), e)),
        }
        self.routes.push(msg);
        Ok(())
    }

    async fn add_rule<T>(
        &mut self,
        req: rtnetlink::RuleAddRequest<T>,
        table: u32,
        priority: u32,
    ) -> Result<()> {
        let mut req = req
            .action(RuleAction::ToTable)
            .table_id(table)
            .priority(priority);
        let msg = req.message_mut().clone();
        match req.execute().await {
            Ok(()) => {}
            Err(e) if self.kill_switch && exists(&e) => debug!("rule already present, reused"),
            Err(e) => return Err(routing_err(&format!("add rule {msg:?}"), e)),
        }
        self.rules.push(msg);
        Ok(())
    }

    /// Undo this session's routing. A `Reconnect` teardown with the kill switch on
    /// leaves the rules and blackhole routes in place: the device routes die with
    /// the device, and the next session reuses the rest.
    pub async fn remove(&mut self, mode: Teardown) -> Result<()> {
        if mode == Teardown::Reconnect && self.kill_switch {
            debug!("kill switch: capture rules and blackhole routes stay up while reconnecting");
            self.rules.clear();
            self.routes.clear();
            return Ok(());
        }
        self.remove_inner().await
    }

    /// Re-add every rule and route this session installed, skipping the ones still
    /// present. Returns how many had to be restored.
    pub async fn ensure(&mut self) -> Result<usize> {
        let mut restored = 0;
        for msg in &self.routes {
            match self.handle.route().add(msg.clone()).execute().await {
                Ok(()) => restored += 1,
                Err(e) if exists(&e) => {}
                Err(e) => return Err(routing_err("restore route", e)),
            }
        }
        for msg in &self.rules {
            let mut req = self.handle.rule().add();
            *req.message_mut() = msg.clone();
            match req.execute().await {
                Ok(()) => restored += 1,
                Err(e) if exists(&e) => {}
                Err(e) => return Err(routing_err("restore rule", e)),
            }
        }
        Ok(restored)
    }

    async fn remove_inner(&mut self) -> Result<()> {
        let mut first_err = None;
        for rule in self.rules.drain(..).rev() {
            if let Err(e) = self.handle.rule().del(rule).execute().await {
                debug!(error = %e, "deleting rule");
                first_err.get_or_insert(routing_err("delete rule", e));
            }
        }
        // Device routes vanish with the link; only the unreachable ones survive it.
        // Deleting all is harmless: ESRCH just means it is already gone.
        for route in self.routes.drain(..).rev() {
            if let Err(e) = self.handle.route().del(route).execute().await {
                let s = e.to_string();
                if !s.contains("ESRCH") && !s.contains("No such process") {
                    debug!(error = %s, "deleting route");
                    first_err.get_or_insert(routing_err("delete route", s));
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// What identifies a policy rule when comparing the kernel's list with ours: the
/// parts nettun sets. The kernel's replies carry more (flags, protocol) than the
/// request did, so the messages themselves do not compare equal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RuleKey {
    family: AddressFamily,
    priority: Option<u32>,
    table: u32,
    fwmark: Option<u32>,
    uid: Option<(u32, u32)>,
    dst: Option<(IpAddr, u8)>,
}

fn rule_key(m: &RuleMessage) -> RuleKey {
    let mut k = RuleKey {
        family: m.header.family,
        priority: None,
        table: u32::from(m.header.table),
        fwmark: None,
        uid: None,
        dst: None,
    };
    for a in &m.attributes {
        match a {
            RuleAttribute::Priority(p) => k.priority = Some(*p),
            RuleAttribute::Table(t) => k.table = *t,
            RuleAttribute::FwMark(f) => k.fwmark = Some(*f),
            RuleAttribute::UidRange(r) => k.uid = Some((r.start, r.end)),
            RuleAttribute::Destination(ip) => k.dst = Some((*ip, m.header.dst_len)),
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
        write!(f, " lookup {}", self.table)
    }
}

/// What identifies a route when comparing the kernel's list with ours.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteKey {
    family: AddressFamily,
    table: u32,
    dst: Option<(IpAddr, u8)>,
    kind: RouteType,
    oif: Option<u32>,
    /// Always set: a route added without a metric gets the family's default,
    /// which the kernel then lists (IPv6) or omits (IPv4).
    metric: u32,
}

/// The metric the kernel gives a route added without one.
fn default_metric(family: AddressFamily) -> u32 {
    match family {
        AddressFamily::Inet6 => 1024,
        _ => 0,
    }
}

fn route_key(m: &RouteMessage) -> RouteKey {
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

fn family_name(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Inet => "v4",
        AddressFamily::Inet6 => "v6",
        _ => "?",
    }
}

fn opt(v: Option<u32>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

/// Delete every rule at our priorities and every route in our table, except those
/// in `keep` (the current session's). Returns a description of each deletion;
/// failures are logged.
async fn purge_table(
    handle: &Handle,
    config: &TunnelConfig,
    keep_rules: &[RuleMessage],
    keep_routes: &[RouteMessage],
) -> Vec<String> {
    let table = config.linux.routing_table;
    let prio = config.linux.rule_priority;
    let keep_rules: Vec<RuleKey> = keep_rules.iter().map(rule_key).collect();
    let keep_routes: Vec<RouteKey> = keep_routes.iter().map(route_key).collect();
    let mut removed = Vec::new();

    for family in [IpVersion::V4, IpVersion::V6] {
        let mut rules = handle.rule().get(family).execute();
        while let Some(item) = rules.next().await {
            let Ok(rule) = item else { break };
            let key = rule_key(&rule);
            let ours = key.priority == Some(prio) || key.priority == Some(prio - 1);
            if ours && !keep_rules.contains(&key) {
                match handle.rule().del(rule).execute().await {
                    Ok(()) => removed.push(key.to_string()),
                    Err(e) => debug!(error = %e, %key, "purging stale rule"),
                }
            }
        }
    }

    let v4 = RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(table)
        .build();
    let v6 = RouteMessageBuilder::<Ipv6Addr>::new()
        .table_id(table)
        .build();
    for query in [v4, v6] {
        let mut routes = handle.route().get(query).execute();
        while let Some(item) = routes.next().await {
            let Ok(route) = item else { break };
            let key = route_key(&route);
            if key.table == table && !keep_routes.contains(&key) {
                match handle.route().del(route).execute().await {
                    Ok(()) => removed.push(key.to_string()),
                    Err(e) => debug!(error = %e, %key, "purging stale route"),
                }
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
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
