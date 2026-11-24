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
//! ip rule add priority P-1 to <private range> lookup main suppress_prefixlength 0
//!                                                            # local network, unless captured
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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::StreamExt;
use ipnet::{IpNet, Ipv4Net};
use netlink_packet_route::route::{RouteMessage, RouteScope, RouteType};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage, RuleUidRange};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};
use tracing::{debug, warn};

use crate::config::{LocalNetwork, TunnelConfig};
use crate::error::{Error, Result};
use crate::platform::Teardown;

mod keys;
use keys::{RouteKey, RuleKey, route_key, rule_key};

const MAIN_TABLE: u32 = 254;
/// Metric of the kill-switch blackhole routes: anything beats it while the device
/// route (metric 0) exists.
const KILL_SWITCH_METRIC: u32 = 4096;

pub(crate) struct Routing {
    handle: Handle,
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
    kill_switch: bool,
    /// Whether the kernel has an IPv6 stack; see [`kernel_has_ipv6`].
    ipv6: bool,
}

/// Whether the kernel routes IPv6 at all. Booted with `ipv6.disable=1` it has no
/// IPv6 tables or rules, every request about them fails, and there is nothing to
/// capture or to keep from leaking: the IPv6 half of the state is then skipped.
/// (IPv6 merely disabled on interfaces by sysctl keeps its routing, and is
/// treated like any other host.)
fn kernel_has_ipv6() -> bool {
    std::path::Path::new("/proc/sys/net/ipv6").exists()
}

/// The errno the kernel answered a request with, if that is what `e` is. Never
/// read from the message: its text is the C library's, which follows the locale
/// of the process embedding nettun.
fn errno(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(m) => Some(m.raw_code().abs()),
        _ => None,
    }
}

fn exists(e: &rtnetlink::Error) -> bool {
    errno(e) == Some(libc::EEXIST)
}

/// Remove every rule at our priorities and every route in our table, with no
/// session object: what a reconnect teardown kept when no session follows, or
/// what a crashed run left, on request.
pub(crate) async fn purge(config: &TunnelConfig) -> Result<()> {
    let (conn, handle, _) = rtnetlink::new_connection().map_err(|e| open_err(&e))?;
    tokio::spawn(conn);
    for what in purge_table(&handle, config, &[], &[]).await {
        warn!(%what, "removed routing state left by a previous run");
    }
    Ok(())
}

fn routing_err(what: &str, e: &rtnetlink::Error) -> Error {
    let msg = format!("{what}: {e}");
    if matches!(errno(e), Some(libc::EPERM | libc::EACCES)) {
        Error::Permission(msg)
    } else {
        Error::Routing(msg)
    }
}

fn open_err(e: &std::io::Error) -> Error {
    let msg = format!("open netlink: {e}");
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        Error::Permission(msg)
    } else {
        Error::Routing(msg)
    }
}

impl Routing {
    pub async fn apply(config: &TunnelConfig, ifindex: u32) -> Result<Self> {
        let (conn, handle, _) = rtnetlink::new_connection().map_err(|e| open_err(&e))?;
        tokio::spawn(conn);
        let mut this = Routing {
            handle,
            rules: vec![],
            routes: vec![],
            kill_switch: config.kill_switch,
            ipv6: kernel_has_ipv6(),
        };
        if !this.ipv6 {
            if config.ipv6.is_some() {
                warn!(
                    "the kernel has no ipv6 (ipv6.disable=1): the configured ipv6 address is not assigned"
                );
            }
            debug!("the kernel has no ipv6: only ipv4 rules and routes are installed");
        }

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
        let has_v6_addr = config.ipv6.is_some();

        if let Some(v6) = config.ipv6
            && self.ipv6
        {
            self.handle
                .address()
                .add(ifindex, IpAddr::V6(v6.addr()), v6.prefix_len())
                .execute()
                .await
                .map_err(|e| routing_err("assign ipv6 address", &e))?;
        }

        // Routes into the device.
        for net in &config.routes.include {
            if matches!(net, IpNet::V6(_)) && !self.ipv6 {
                continue;
            }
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

        self.add_rules(config).await
    }

    /// Bypass rules first (lower priority number wins), then the capture rules.
    async fn add_rules(&mut self, config: &TunnelConfig) -> Result<()> {
        let table = config.linux.routing_table;
        let prio = config.linux.rule_priority;
        let mark = config.linux.fwmark;
        self.add_rule(
            self.handle.rule().add().v4().fw_mark(mark),
            MAIN_TABLE,
            prio - 1,
        )
        .await?;
        if self.ipv6 {
            self.add_rule(
                self.handle.rule().add().v6().fw_mark(mark),
                MAIN_TABLE,
                prio - 1,
            )
            .await?;
        }
        for net in &config.routes.exclude {
            self.add_destination_rule(net, None, prio - 1).await?;
        }
        // The local network: a destination in a private range follows the main
        // table when that table has a route more specific than its default one
        // (an on-link subnet, a static route), and falls through to the capture
        // rule otherwise. Limited to the private ranges, so a network handing out
        // an on-link route for public addresses takes nothing out of the tunnel.
        if config.routes.local_network == LocalNetwork::Direct {
            for range in crate::config::local_ranges() {
                self.add_destination_rule(&range, Some(0), prio - 1).await?;
            }
            // Local discovery (mDNS, SSDP, limited broadcast) is local network by
            // nature and the relay drops it anyway. A socket bound to an interface
            // never consults the rules; one that is not would send, and join
            // groups, on the device. No `suppress_prefixlength` here: the main
            // table's default route is the usual way out. IPv6 multicast is
            // routed by the local table, ahead of every rule of ours.
            for dst in [
                Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
                Ipv4Net::new_assert(Ipv4Addr::BROADCAST, 32),
            ] {
                self.add_destination_rule(&IpNet::V4(dst), None, prio - 1)
                    .await?;
            }
        }
        for &uid in &config.linux.bypass_uids {
            for v6 in [false, true] {
                if v6 && !self.ipv6 {
                    continue;
                }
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
        if self.ipv6 {
            self.add_rule(self.handle.rule().add().v6(), table, prio)
                .await?;
        }
        Ok(())
    }

    /// `to <net> lookup main`: `net` bypasses the capture rule. With
    /// `suppress_prefixlen`, only through routes of the main table longer than
    /// that, so `Some(0)` ignores its default route. An IPv6 prefix is skipped on
    /// a kernel without IPv6.
    async fn add_destination_rule(
        &mut self,
        net: &IpNet,
        suppress_prefixlen: Option<u32>,
        priority: u32,
    ) -> Result<()> {
        let suppress = suppress_prefixlen.map(RuleAttribute::SuppressPrefixLen);
        match net {
            IpNet::V4(n) => {
                let mut req = self
                    .handle
                    .rule()
                    .add()
                    .v4()
                    .destination_prefix(n.addr(), n.prefix_len());
                req.message_mut().attributes.extend(suppress);
                self.add_rule(req, MAIN_TABLE, priority).await
            }
            IpNet::V6(n) if self.ipv6 => {
                let mut req = self
                    .handle
                    .rule()
                    .add()
                    .v6()
                    .destination_prefix(n.addr(), n.prefix_len());
                req.message_mut().attributes.extend(suppress);
                self.add_rule(req, MAIN_TABLE, priority).await
            }
            IpNet::V6(_) => Ok(()),
        }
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
            Err(e) => return Err(routing_err(&format!("add route {msg:?}"), &e)),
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
            Err(e) => return Err(routing_err(&format!("add rule {msg:?}"), &e)),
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
                Err(e) => return Err(routing_err("restore route", &e)),
            }
        }
        for msg in &self.rules {
            let mut req = self.handle.rule().add();
            *req.message_mut() = msg.clone();
            match req.execute().await {
                Ok(()) => restored += 1,
                Err(e) if exists(&e) => {}
                Err(e) => return Err(routing_err("restore rule", &e)),
            }
        }
        Ok(restored)
    }

    async fn remove_inner(&mut self) -> Result<()> {
        let mut first_err = None;
        for rule in self.rules.drain(..).rev() {
            if let Err(e) = self.handle.rule().del(rule).execute().await {
                debug!(error = %e, "deleting rule");
                first_err.get_or_insert(routing_err("delete rule", &e));
            }
        }
        // Device routes vanish with the link; only the unreachable ones survive it.
        // Deleting all is harmless: ESRCH just means it is already gone.
        for route in self.routes.drain(..).rev() {
            if let Err(e) = self.handle.route().del(route).execute().await
                && errno(&e) != Some(libc::ESRCH)
            {
                debug!(error = %e, "deleting route");
                first_err.get_or_insert(routing_err("delete route", &e));
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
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
