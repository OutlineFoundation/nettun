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
//! Routes through IP Helper. Windows has no policy routing, so capture works by
//! metric instead of by rule:
//!
//! ```text
//! interface metric 0 on the device (v4 and v6)
//! route <include> dev <tun> metric 0           # per included prefix, on-link
//! route <exclude> via <physical gw> metric 0   # per excluded prefix
//! route <on-link prefix> dev <tun> metric 0    # shadow: see below
//! ```
//!
//! A more specific route always wins on Windows, and every physical interface
//! comes with an on-link route for its subnet: that is what keeps the local
//! network reachable, and also what lets a network pull traffic out of the tunnel
//! by announcing a subnet that covers public addresses. So every on-link prefix
//! of another interface that is captured and is not local network left direct
//! (`routes.local_network`) gets a *shadow*: the same prefix on the device at
//! metric 0, which wins on metric. With `direct` the prefixes inside the private
//! ranges are left alone; with `tunnel` they are shadowed too.
//!
//! Every interface also comes with routes for multicast (`224.0.0.0/4`, `ff00::/8`)
//! and limited broadcast, and the device's would win on metric: discovery from a
//! socket that names no interface would go into the device, where the relay drops
//! it. With `direct` their metric on the device is raised so that the physical
//! interface's win.
//!
//! A metric-0 default route on the device beats the physical one (automatic
//! metrics start at 5), excluded prefixes are more specific than anything we put on
//! the device, and protected sockets bind to the physical interface with
//! `IP_UNICAST_IF`, which confines their route lookup to that interface. IPv6
//! prefixes are captured even when the device has no IPv6 address: the adapter then
//! holds only a link-local address, so the stack reports those destinations as
//! unreachable instead of leaking them around the tunnel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipnet::{IpNet, Ipv6Net};
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
    DeleteUnicastIpAddressEntry, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
    MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW, SetIpForwardEntry2,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual,
    MIB_IPPROTO_NETMGMT,
};

use crate::config::{LocalNetwork, TunnelConfig, local_ranges};
use crate::error::{Error, Result};

use super::{state, sys};

/// Metric of the device's own multicast and broadcast routes while the local
/// network stays direct: behind those of any physical interface.
const DISCOVERY_METRIC: u32 = 9000;

/// Whether `row` is one of the routes the system gives every interface for
/// multicast and limited broadcast.
fn is_discovery(row: &MIB_IPFORWARD_ROW2) -> bool {
    match (
        sys::ip_of(&row.DestinationPrefix.Prefix),
        row.DestinationPrefix.PrefixLength,
    ) {
        (Some(IpAddr::V4(a)), 4) => a == Ipv4Addr::new(224, 0, 0, 0),
        (Some(IpAddr::V4(a)), 32) => a == Ipv4Addr::BROADCAST,
        (Some(IpAddr::V6(a)), 8) => a == Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
        _ => false,
    }
}

/// How long to wait for the IPv6 interface row before concluding IPv6 is disabled.
const IPV6_INTERFACE_WAIT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// On-link route into the device.
    Include,
    /// Route through the physical default gateway, recomputed when the network changes.
    Exclude,
    /// The device's copy of an on-link prefix of another interface, so that the
    /// prefix does not take traffic out of the tunnel.
    Shadow,
}

struct Installed {
    net: IpNet,
    kind: Kind,
    row: MIB_IPFORWARD_ROW2,
}

pub(crate) struct Routing {
    luid: u64,
    index: u32,
    routes: Vec<Installed>,
    /// Excluded prefixes that had no physical default route to go through when
    /// they were due (started or reconnected while offline); `ensure` installs
    /// them once one exists.
    waiting: Vec<IpNet>,
    /// What decides which on-link prefixes get a shadow: the captured and the
    /// excluded prefixes, and whether the local network stays direct.
    include: Vec<IpNet>,
    exclude: Vec<IpNet>,
    local_network: LocalNetwork,
    v6_address: Option<MIB_UNICASTIPADDRESS_ROW>,
    /// The name the exclude routes are recorded under while the session runs: the
    /// interface's (see `save_state` and [`state`]).
    state_name: String,
}

/// Delete the routes a previous run recorded under `name` and did not get to
/// remove, then the record. Returns how many were removed.
fn purge_recorded(name: &str) -> usize {
    let text = match state::read(name) {
        Ok(Some(text)) => text,
        Ok(None) => return 0,
        Err(e) => {
            debug!(error = %e, "could not read the route record");
            return 0;
        }
    };
    let mut removed = 0usize;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(luid), Some(net), Some(hop)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(luid), Ok(net), Ok(hop)) = (
            luid.parse::<u64>(),
            net.parse::<IpNet>(),
            hop.parse::<IpAddr>(),
        ) else {
            continue;
        };
        let index = sys::interface_index(luid).unwrap_or(0);
        let row = route_row(luid, index, &net, hop);
        // SAFETY: `row` is fully initialised.
        match unsafe { DeleteIpForwardEntry2(&row) } {
            NO_ERROR => removed += 1,
            rc if gone(rc) => {}
            rc => {
                debug!(route = %describe(&row), error = %sys::os_error(rc), "purging recorded route");
            }
        }
    }
    if let Err(e) = state::remove(name) {
        debug!(error = %e, "could not remove the route record");
    }
    if removed > 0 {
        warn!(removed, "removed stale routes recorded by a previous run");
    }
    removed
}

/// Remove the exclude routes a crashed run recorded for this configuration, without
/// a session. The device routes died with the adapter.
pub(crate) fn purge(config: &TunnelConfig) -> usize {
    purge_recorded(&config.interface_name)
}

fn describe(row: &MIB_IPFORWARD_ROW2) -> String {
    let dst =
        sys::ip_of(&row.DestinationPrefix.Prefix).map_or_else(|| "?".into(), |a| a.to_string());
    let via = sys::ip_of(&row.NextHop).map_or_else(|| "?".into(), |a| a.to_string());
    format!(
        "{dst}/{} via {via} if {} metric {}",
        row.DestinationPrefix.PrefixLength, row.InterfaceIndex, row.Metric
    )
}

fn route_row(luid: u64, index: u32, net: &IpNet, next_hop: IpAddr) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: fills a live struct with the documented defaults for a new route.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = sys::luid(luid);
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sys::sockaddr(net.network());
    row.DestinationPrefix.PrefixLength = net.prefix_len();
    row.NextHop = sys::sockaddr(next_hop);
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    // The system's BOOLEAN defaults, rewritten as values Rust may read as `bool`
    // (see `sys::flag`); the compiler never sees the kernel's bytes afterwards.
    row.Loopback = false;
    row.AutoconfigureAddress = false;
    row.Publish = false;
    row.Immortal = true;
    row
}

fn gone(rc: u32) -> bool {
    matches!(rc, ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND)
}

impl Routing {
    pub fn apply(config: &TunnelConfig, luid: u64) -> Result<Self> {
        let index = sys::interface_index(luid)
            .map_err(|e| Error::Routing(format!("interface index of the device: {e}")))?;
        let mut this = Routing {
            luid,
            index,
            routes: vec![],
            waiting: vec![],
            include: config.routes.include.clone(),
            exclude: config.routes.exclude.clone(),
            local_network: config.routes.local_network,
            v6_address: None,
            state_name: config.interface_name.clone(),
        };

        // A previous run that died without teardown leaves its routes on an adapter
        // of the same name, which Wintun reopens rather than recreates, and its
        // exclude routes on the physical interface, which outlive everything.
        this.purge_stale();
        purge_recorded(&this.state_name);

        if let Err(e) = this.apply_inner(config) {
            if let Err(cleanup) = this.remove() {
                warn!(error = %cleanup, "cleanup after failed routing setup was incomplete");
            }
            return Err(e);
        }
        this.save_state();
        Ok(this)
    }

    /// Record the exclude routes, the only ones that survive the adapter, so a run
    /// that dies without teardown can be cleaned up at the next start.
    fn save_state(&self) {
        use std::fmt::Write as _;
        let mut text = String::new();
        for r in self.routes.iter().filter(|r| r.kind == Kind::Exclude) {
            let hop = sys::ip_of(&r.row.NextHop).unwrap_or(sys::unspecified(family(&r.net)));
            let _ = writeln!(
                text,
                "{} {} {hop}",
                sys::luid_value(r.row.InterfaceLuid),
                r.net
            );
        }
        let recorded = if text.is_empty() {
            state::remove(&self.state_name)
        } else {
            state::write(&self.state_name, &text)
        };
        if let Err(e) = recorded {
            warn!(error = %e, "could not record routes; a crash would leave them behind");
        }
    }

    fn apply_inner(&mut self, config: &TunnelConfig) -> Result<()> {
        let captures_v6 = config.captures_ipv6();

        // Metric 0 on the device, so its routes win ties with any physical interface
        // and its DNS servers are consulted first.
        match sys::set_interface_metric(self.luid, AF_INET, 0, Duration::ZERO) {
            Ok(true) => {}
            Ok(false) => return Err(Error::Routing("device has no IPv4 interface".into())),
            Err(e) => return Err(Error::Routing(format!("set ipv4 interface metric: {e}"))),
        }
        if captures_v6 || config.ipv6.is_some() {
            match sys::set_interface_metric(self.luid, AF_INET6, 0, IPV6_INTERFACE_WAIT) {
                Ok(true) => {}
                Ok(false) => warn!("ipv6 is disabled on this host; ipv6 prefixes are not routed"),
                Err(e) => return Err(Error::Routing(format!("set ipv6 interface metric: {e}"))),
            }
        }

        if let Some(v6) = config.ipv6 {
            self.add_v6_address(v6)?;
        }

        for net in &config.routes.include {
            if matches!(net, IpNet::V6(_)) && config.ipv6.is_none() {
                debug!(prefix = %net, "captured without an ipv6 address: destinations are unreachable, not leaked");
            }
            let row = route_row(self.luid, self.index, net, sys::unspecified(family(net)));
            self.add_route(*net, Kind::Include, row)?;
        }

        for net in &config.routes.exclude {
            if let Some(gw) = self.exclude_gateway(net)? {
                let row = route_row(gw.luid, gw.index, net, gw.next_hop);
                self.add_route(*net, Kind::Exclude, row)?;
            } else {
                warn!(prefix = %net, "no physical default route yet; the exclude route is added when one appears");
                self.waiting.push(*net);
            }
        }
        self.add_shadows();
        self.demote_discovery();
        Ok(())
    }

    /// With the local network left direct, put the device's multicast and
    /// broadcast routes behind the physical interface's, so that discovery from a
    /// socket naming no interface stays on the local network. The routes are the
    /// system's and go with the adapter: nothing to undo. Best effort.
    fn demote_discovery(&self) {
        if self.local_network != LocalNetwork::Direct {
            return;
        }
        let table = match sys::ForwardTable::load(AF_UNSPEC) {
            Ok(t) => t,
            Err(e) => {
                debug!(error = %e, "could not read the routing table for discovery routes");
                return;
            }
        };
        for row in table.rows() {
            if sys::luid_value(row.InterfaceLuid) != self.luid
                || !is_discovery(row)
                || row.Metric == DISCOVERY_METRIC
            {
                continue;
            }
            let mut copy = std::mem::MaybeUninit::<MIB_IPFORWARD_ROW2>::uninit();
            // SAFETY: `row` is a live row of the table and `copy` has room for one;
            // the bytes are copied as the system wrote them (its BOOLEANs are never
            // read as `bool`, see `sys::flag`), only the metric is rewritten, and
            // the call reads one fully initialised row.
            let rc = unsafe {
                std::ptr::copy_nonoverlapping(row, copy.as_mut_ptr(), 1);
                (&raw mut (*copy.as_mut_ptr()).Metric).write(DISCOVERY_METRIC);
                SetIpForwardEntry2(copy.as_ptr())
            };
            if rc == NO_ERROR {
                debug!(route = %describe(row), "discovery route put behind the physical interface's");
            } else {
                warn!(route = %describe(row), error = %sys::os_error(rc), "could not demote a discovery route; multicast from sockets naming no interface goes into the device");
            }
        }
    }

    /// The on-link prefixes of other interfaces that would beat the device's
    /// routes and must not: captured, not excluded, and not local network left
    /// direct. Never a default route, a host route (the interface's own address,
    /// its broadcast address), multicast, loopback or link-local.
    fn prefixes_to_shadow(&self) -> Vec<IpNet> {
        let table = match sys::ForwardTable::load(AF_UNSPEC) {
            Ok(t) => t,
            Err(e) => {
                debug!(error = %e, "could not read the routing table for on-link prefixes");
                return Vec::new();
            }
        };
        let local = local_ranges();
        let mut out: Vec<IpNet> = Vec::new();
        for row in table.rows() {
            if sys::luid_value(row.InterfaceLuid) == self.luid || sys::flag(&row.Loopback) {
                continue;
            }
            let (Some(dst), Some(hop)) = (
                sys::ip_of(&row.DestinationPrefix.Prefix),
                sys::ip_of(&row.NextHop),
            ) else {
                continue;
            };
            let Ok(net) = IpNet::new(dst, row.DestinationPrefix.PrefixLength) else {
                continue;
            };
            let link_local = match dst {
                IpAddr::V4(a) => a.is_link_local(),
                IpAddr::V6(a) => a.is_unicast_link_local(),
            };
            if !hop.is_unspecified()
                || net.prefix_len() == 0
                || net.prefix_len() == net.max_prefix_len()
                || dst.is_multicast()
                || dst.is_loopback()
                || link_local
            {
                continue;
            }
            let net = net.trunc();
            let captured = self.include.iter().any(|i| i.contains(&net));
            let excluded = self.exclude.iter().any(|e| e.contains(&net));
            let left_direct = self.local_network == LocalNetwork::Direct
                && local.iter().any(|r| r.contains(&net));
            if captured && !excluded && !left_direct && !out.contains(&net) {
                out.push(net);
            }
        }
        out
    }

    /// Install the shadows that are missing. Best effort: a prefix that cannot be
    /// shadowed is logged, the session goes on. Returns how many were added.
    fn add_shadows(&mut self) -> usize {
        let mut added = 0;
        for net in self.prefixes_to_shadow() {
            if self
                .routes
                .iter()
                .any(|r| r.net == net && r.kind != Kind::Exclude)
            {
                continue;
            }
            let row = route_row(self.luid, self.index, &net, sys::unspecified(family(&net)));
            match self.add_route(net, Kind::Shadow, row) {
                Ok(()) => {
                    debug!(prefix = %net, "on-link prefix of another interface shadowed on the device");
                    added += 1;
                }
                Err(e) => {
                    warn!(prefix = %net, error = %e, "could not shadow an on-link prefix; it bypasses the tunnel");
                }
            }
        }
        added
    }

    /// Today's physical default gateway for an excluded prefix.
    fn exclude_gateway(&self, net: &IpNet) -> Result<Option<sys::DefaultRoute>> {
        sys::default_route(family(net), self.luid)
            .map_err(|e| Error::Routing(format!("read routing table: {e}")))
    }

    fn add_v6_address(&mut self, net: Ipv6Net) -> Result<()> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: fills a live struct with the documented defaults for a new address.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = sys::luid(self.luid);
        row.InterfaceIndex = self.index;
        row.Address = sys::sockaddr(IpAddr::V6(net.addr()));
        row.OnLinkPrefixLength = net.prefix_len();
        row.DadState = IpDadStatePreferred;
        row.PrefixOrigin = IpPrefixOriginManual;
        row.SuffixOrigin = IpSuffixOriginManual;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row.SkipAsSource = false; // see `route_row`
        // SAFETY: `row` is fully initialised.
        match unsafe { CreateUnicastIpAddressEntry(&row) } {
            NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => {}
            rc => return Err(sys::routing_err("assign ipv6 address", rc)),
        }
        self.v6_address = Some(row);
        Ok(())
    }

    fn add_route(&mut self, net: IpNet, kind: Kind, row: MIB_IPFORWARD_ROW2) -> Result<()> {
        // SAFETY: `row` is fully initialised.
        match unsafe { CreateIpForwardEntry2(&row) } {
            NO_ERROR => debug!(route = %describe(&row), "route added"),
            // Left by a run that died, or identical to one the user keeps; either way
            // it is what we would have added, and we remove it at teardown.
            ERROR_OBJECT_ALREADY_EXISTS => {
                debug!(route = %describe(&row), "route already present; adopting it");
            }
            rc => {
                return Err(sys::routing_err(
                    &format!("add route {}", describe(&row)),
                    rc,
                ));
            }
        }
        self.routes.push(Installed { net, kind, row });
        Ok(())
    }

    /// Delete routes an earlier run left on the device. Only routes added through
    /// the management API are touched: the on-link and host routes Windows derives
    /// from the address are the adapter's own.
    fn purge_stale(&self) {
        let table = match sys::ForwardTable::load(AF_UNSPEC) {
            Ok(t) => t,
            Err(e) => {
                debug!(error = %e, "could not read the routing table for stale routes");
                return;
            }
        };
        let mut removed = 0usize;
        for row in table.rows() {
            if sys::luid_value(row.InterfaceLuid) != self.luid
                || row.Protocol != MIB_IPPROTO_NETMGMT
            {
                continue;
            }
            // SAFETY: `row` is a row of a table the system filled in.
            match unsafe { DeleteIpForwardEntry2(row) } {
                NO_ERROR => removed += 1,
                rc => {
                    debug!(route = %describe(row), error = %sys::os_error(rc), "purging stale route");
                }
            }
        }
        if removed > 0 {
            warn!(removed, "removed stale routes from a previous run");
        }
    }

    /// Re-add every route this session installed, skipping the ones still present.
    /// Excluded prefixes follow the physical default gateway, which may have moved,
    /// or appeared since they were due. Returns how many routes had to be restored
    /// or added.
    pub fn ensure(&mut self) -> Result<usize> {
        let mut restored = 0;
        let mut moved = false;
        for i in 0..self.routes.len() {
            if self.routes[i].kind == Kind::Exclude {
                let net = self.routes[i].net;
                if let Some(gw) = self.exclude_gateway(&net)? {
                    let fresh = route_row(gw.luid, gw.index, &net, gw.next_hop);
                    let old = &self.routes[i].row;
                    if gw.luid != sys::luid_value(old.InterfaceLuid)
                        || Some(gw.next_hop) != sys::ip_of(&old.NextHop)
                    {
                        debug!(route = %describe(&fresh), "default gateway moved; moving exclude route");
                        // SAFETY: `old` is the row we created earlier.
                        let rc = unsafe { DeleteIpForwardEntry2(old) };
                        if rc != NO_ERROR && !gone(rc) {
                            debug!(error = %sys::os_error(rc), "deleting the old exclude route");
                        }
                        self.routes[i].row = fresh;
                        moved = true;
                    }
                }
            }
            let row = &self.routes[i].row;
            // SAFETY: `row` is fully initialised.
            match unsafe { CreateIpForwardEntry2(row) } {
                NO_ERROR => restored += 1,
                ERROR_OBJECT_ALREADY_EXISTS => {}
                rc => {
                    return Err(sys::routing_err(
                        &format!("restore route {}", describe(row)),
                        rc,
                    ));
                }
            }
        }
        // Excludes that had no gateway to go through: the network is back.
        let mut i = 0;
        while i < self.waiting.len() {
            let net = self.waiting[i];
            if let Some(gw) = self.exclude_gateway(&net)? {
                let row = route_row(gw.luid, gw.index, &net, gw.next_hop);
                self.add_route(net, Kind::Exclude, row)?;
                self.waiting.swap_remove(i);
                restored += 1;
                moved = true;
            } else {
                i += 1;
            }
        }
        if moved {
            self.save_state();
        }
        // The network may have brought new on-link prefixes.
        restored += self.add_shadows();
        // The system adds the device's IPv6 multicast route when that interface
        // comes up, which may be after the session started.
        self.demote_discovery();
        Ok(restored)
    }

    pub fn remove(&mut self) -> Result<()> {
        let mut first_err = None;
        // Device routes vanish with the adapter; the exclude routes live on the
        // physical interface and must go explicitly.
        self.waiting.clear();
        for installed in self.routes.drain(..).rev() {
            // SAFETY: the row is the one we created earlier.
            let rc = unsafe { DeleteIpForwardEntry2(&installed.row) };
            if rc != NO_ERROR && !gone(rc) {
                debug!(route = %describe(&installed.row), error = %sys::os_error(rc), "deleting route");
                first_err.get_or_insert(sys::routing_err("delete route", rc));
            }
        }
        if let Some(row) = self.v6_address.take() {
            // SAFETY: the row is the one we created earlier.
            let rc = unsafe { DeleteUnicastIpAddressEntry(&row) };
            if rc != NO_ERROR && !gone(rc) {
                debug!(error = %sys::os_error(rc), "deleting ipv6 address");
            }
        }
        if let Err(e) = state::remove(&self.state_name) {
            debug!(error = %e, "could not remove the route record");
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

fn family(net: &IpNet) -> windows_sys::Win32::Networking::WinSock::ADDRESS_FAMILY {
    sys::family_of(net.addr())
}
