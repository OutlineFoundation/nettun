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
use std::net::{IpAddr, SocketAddr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Smallest MTU the userspace stack accepts (IPv6 minimum, RFC 8200).
pub const MIN_MTU: u16 = 1280;
/// Linux `IFNAMSIZ` minus the trailing NUL.
const MAX_INTERFACE_NAME: usize = 15;

/// Device, addressing, routing and DNS settings. This is the document the C ABI
/// accepts as JSON.
///
/// Every field has a default so a host can send `{}` and get a working full-tunnel
/// setup with a private `10.85.0.0/24` address. The transport is not part of it:
/// transports are code, not configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunnelConfig {
    /// Name of the device when the library creates it. Ignored for host-provided fds.
    pub interface_name: String,
    /// IPv4 address and prefix assigned to the device.
    pub ipv4: Ipv4Net,
    /// Optional IPv6 address and prefix. When absent and `routes.include` covers
    /// `::/0`, IPv6 traffic is blackholed instead of leaking around the tunnel.
    pub ipv6: Option<Ipv6Net>,
    /// Device MTU. Must be at least [`MIN_MTU`].
    pub mtu: u16,
    /// DNS servers to install for the device. Empty leaves system DNS untouched.
    pub dns: Vec<IpAddr>,
    /// Which destinations go through the tunnel.
    pub routes: Routes,
    /// Linux policy-routing knobs. Ignored elsewhere.
    pub linux: LinuxConfig,
    /// Windows knobs. Ignored elsewhere.
    pub windows: WindowsConfig,
    /// What to do when a running session fails (device gone, packet transport error).
    pub reconnect: ReconnectConfig,
    /// Split tunneling at the relay, by name and by address (`Dialers` transports
    /// only). Off by default.
    pub split: SplitConfig,
    /// Fail closed: while the session reconnects, keep capturing and drop the captured
    /// prefixes instead of letting them fall through to the physical network, and
    /// reuse that state at the next start instead of purging it. Removed on `stop`
    /// and when reconnection is given up. Linux (blackhole routes behind the device
    /// routes) and Windows (a persistent WFP block, see `windows.kill_switch_allow`);
    /// host-provided devices refuse it (on Android and in a Network Extension the
    /// host's VPN API provides it).
    pub kill_switch: bool,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            interface_name: "nettun0".into(),
            ipv4: "10.85.0.2/24".parse().expect("valid default"),
            ipv6: None,
            mtu: 1500,
            dns: vec![],
            routes: Routes::default(),
            linux: LinuxConfig::default(),
            windows: WindowsConfig::default(),
            reconnect: ReconnectConfig::default(),
            split: SplitConfig::default(),
            kill_switch: false,
        }
    }
}

impl TunnelConfig {
    /// Parse and validate the JSON document the C ABI accepts.
    pub fn from_json(json: &str) -> Result<Self> {
        let config: TunnelConfig =
            serde_json::from_str(json).map_err(|e| Error::InvalidConfig(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    /// Reject values no platform could apply; called by every start.
    pub fn validate(&self) -> Result<()> {
        if self.interface_name.is_empty() || self.interface_name.len() > MAX_INTERFACE_NAME {
            return Err(Error::InvalidConfig(format!(
                "interface_name must be 1 to {MAX_INTERFACE_NAME} bytes"
            )));
        }
        if self.interface_name.contains(['/', ' ', '\0']) {
            return Err(Error::InvalidConfig(
                "interface_name contains invalid characters".into(),
            ));
        }
        if self.mtu < MIN_MTU {
            return Err(Error::InvalidConfig(format!(
                "mtu must be at least {MIN_MTU}"
            )));
        }
        if self.ipv4.prefix_len() >= 31 {
            return Err(Error::InvalidConfig(
                "ipv4 prefix must be /30 or wider".into(),
            ));
        }
        if self.routes.include.is_empty() {
            return Err(Error::InvalidConfig(
                "routes.include must not be empty".into(),
            ));
        }
        if self.linux.fwmark == 0 {
            return Err(Error::InvalidConfig("linux.fwmark must be non-zero".into()));
        }
        if self.linux.rule_priority < 2 {
            return Err(Error::InvalidConfig(
                "linux.rule_priority must be at least 2".into(),
            ));
        }
        if matches!(self.linux.routing_table, 0 | 253..=255) {
            return Err(Error::InvalidConfig(
                "linux.routing_table must not be a reserved table (0, 253, 254, 255)".into(),
            ));
        }
        if self.split.mode != SplitMode::Off {
            if self.split.domains.is_empty() && self.split.prefixes.is_empty() {
                return Err(Error::InvalidConfig(
                    "split: list domains or prefixes".into(),
                ));
            }
            if let Some(bad) = self
                .split
                .domains
                .iter()
                .find(|d| !crate::split::valid_domain(d))
            {
                return Err(Error::InvalidConfig(format!(
                    "split: invalid domain {bad:?}"
                )));
            }
            if let Some(bad) = self
                .split
                .prefixes
                .iter()
                .find(|p| parse_prefix(p).is_none())
            {
                return Err(Error::InvalidConfig(format!(
                    "split: {bad:?} is not a prefix or an address"
                )));
            }
        }
        if self.split.mode != SplitMode::Off && !self.split.domains.is_empty() {
            if self.split.upstream.is_empty() {
                return Err(Error::InvalidConfig(
                    "split: upstream must list at least one resolver".into(),
                ));
            }
            for s in &self.split.upstream {
                if parse_upstream(s).is_none() {
                    return Err(Error::InvalidConfig(format!(
                        "split: {s:?} is not an IP address or ip:port"
                    )));
                }
            }
            for s in &self.split.direct_upstream {
                if s != SYSTEM_UPSTREAM && parse_upstream(s).is_none() {
                    return Err(Error::InvalidConfig(format!(
                        "split: {s:?} is not an IP address, ip:port or \"{SYSTEM_UPSTREAM}\""
                    )));
                }
            }
            let gateways = self.gateway_addrs();
            if !self.dns.iter().any(|d| gateways.contains(d)) {
                return Err(Error::InvalidConfig(format!(
                    "split: dns must include the device gateway ({}) so that nettun sees the names",
                    gateways[0]
                )));
            }
            let fake = IpNet::V4(crate::split::fake_range());
            if !self.routes.include.iter().any(|n| n.contains(&fake)) {
                return Err(Error::InvalidConfig(format!(
                    "split: routes.include must cover {fake}, the synthetic address range"
                )));
            }
        }
        Ok(())
    }

    /// The IPv4 address of the device itself.
    pub fn ipv4_addr(&self) -> std::net::Ipv4Addr {
        self.ipv4.addr()
    }

    /// The addresses nettun itself answers for on the device: the first host of each
    /// configured subnet (the "gateway", `10.85.0.1` by default), or the second when
    /// the device holds the first. Pinging one proves that packets reach the relay.
    /// An IPv6 subnet too small to hold one besides the device has none.
    pub fn gateway_addrs(&self) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(2);
        let v4 = u32::from(self.ipv4.network());
        let first = std::net::Ipv4Addr::from(v4 + 1);
        out.push(IpAddr::V4(if first == self.ipv4.addr() {
            std::net::Ipv4Addr::from(v4 + 2)
        } else {
            first
        }));
        if let Some(v6) = &self.ipv6 {
            // A /127 or /128 (what a host-provided device often carries) may
            // have no address left for a gateway: then there is none.
            let net = u128::from(v6.network());
            let gateway = [1u128, 2]
                .into_iter()
                .filter_map(|n| net.checked_add(n))
                .map(std::net::Ipv6Addr::from)
                .find(|a| *a != v6.addr() && v6.contains(a));
            out.extend(gateway.map(IpAddr::V6));
        }
        out
    }

    /// Whether the include list asks for IPv6 traffic to be captured.
    pub fn captures_ipv6(&self) -> bool {
        self.routes
            .include
            .iter()
            .any(|n| matches!(n, IpNet::V6(_)))
    }
}

/// Destinations captured by the tunnel. `exclude` always wins over `include`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Routes {
    /// Prefixes routed into the device. Defaults to everything, v4 and v6.
    pub include: Vec<IpNet>,
    /// Prefixes kept on the physical network. Put the transport server here when it is
    /// reached by a process the library cannot protect.
    pub exclude: Vec<IpNet>,
    /// What happens to the local network: destinations in a private range
    /// ([`local_ranges`]) that the machine reaches on-link. `direct` (the default)
    /// leaves them on the physical network, so printers, file servers and the
    /// router stay reachable; `tunnel` captures them like everything else. Either
    /// way a network cannot widen "local" beyond the private ranges: an on-link
    /// route for public addresses, which a hostile access point can hand out, does
    /// not take traffic out of the tunnel. Where the host owns the routes (Android,
    /// iOS, macOS) this is the host's to apply.
    pub local_network: LocalNetwork,
}

/// See [`Routes::local_network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalNetwork {
    /// On-link destinations in the private ranges stay on the physical network.
    #[default]
    Direct,
    /// The local network is captured like any other destination.
    Tunnel,
}

impl std::str::FromStr for LocalNetwork {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s {
            "direct" => Ok(LocalNetwork::Direct),
            "tunnel" => Ok(LocalNetwork::Tunnel),
            other => Err(format!("{other:?} is neither \"direct\" nor \"tunnel\"")),
        }
    }
}

/// The ranges a local network may be in: the private IPv4 ranges (RFC 1918), IPv4
/// and IPv6 link-local, and the IPv6 unique local addresses. A destination
/// outside them is never treated as local, whatever the network claims.
pub fn local_ranges() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fe80::/10",
        "fc00::/7",
    ]
    .iter()
    .map(|s| s.parse().expect("valid constant"))
    .collect()
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            include: vec![
                "0.0.0.0/0".parse().expect("valid default"),
                "::/0".parse().expect("valid default"),
            ],
            exclude: vec![],
            local_network: LocalNetwork::Direct,
        }
    }
}

/// Reconnect policy for a session that fails while running.
///
/// The tunnel moves to `reconnecting`, tears the failed session down, and
/// re-establishes it up to `max_attempts` times with exponential backoff starting at
/// `initial_backoff_ms`, capped at `max_backoff_ms`, with jitter (see
/// [`ReconnectConfig::backoff`]). `max_attempts = 0` disables it.
/// Only sessions nettun can recreate are retried: devices it created itself and
/// host-driven packet devices, not host-provided descriptors, which are gone once
/// closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReconnectConfig {
    /// How many times to retry; 0 disables reconnection.
    pub max_attempts: u32,
    /// Base of the delay before the first retry; doubles each time.
    pub initial_backoff_ms: u64,
    /// Ceiling of the delay; never below `initial_backoff_ms`.
    pub max_backoff_ms: u64,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff_ms: 500,
            max_backoff_ms: 10_000,
        }
    }
}

impl ReconnectConfig {
    /// The wait before retry `attempt` (counted from 1): `initial_backoff_ms`
    /// doubled per attempt and capped at `max_backoff_ms`, then "equal jitter",
    /// half of that plus a random share of the other half, so clients cut off at
    /// the same moment do not retry in lockstep. `random` is any 64-bit value.
    pub fn backoff(&self, attempt: u32, random: u64) -> std::time::Duration {
        let base = self.initial_backoff_ms.max(1);
        let cap = self.max_backoff_ms.max(base);
        let doublings = u32::min(attempt.saturating_sub(1), 32);
        let full = base.saturating_mul(1u64 << doublings).min(cap);
        let half = full / 2;
        std::time::Duration::from_millis(half + random % (full - half + 1))
    }
}

/// Policy-routing parameters used by the Linux implementation.
///
/// Traffic is captured with `ip rule`s: packets carrying `fwmark`, or sent by one of
/// `bypass_uids`, keep using the main table; everything else looks up `routing_table`,
/// which holds the device routes. `SocketProtector` sets `SO_MARK` to `fwmark`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinuxConfig {
    /// Routing table holding the device routes (not 0, 253, 254 or 255).
    pub routing_table: u32,
    /// Priority of the capture rules; `rule_priority - 1` holds the bypass rules.
    pub rule_priority: u32,
    /// Mark set on protected sockets, non-zero.
    pub fwmark: u32,
    /// Users whose traffic never enters the tunnel. Run an external proxy process as
    /// one of these when the library cannot mark its sockets.
    pub bypass_uids: Vec<u32>,
    /// Where reverse-path filtering is strict (`rp_filter=1`), set
    /// `net.ipv4.conf.all.rp_filter` to loose (2) for the session and restore it
    /// afterwards. Strict filtering drops every reply to a socket that bypasses
    /// the tunnel, so without this the tunnel carries nothing on such a host. On
    /// by default; off leaves the setting alone and logs a warning.
    pub loosen_rp_filter: bool,
}

impl Default for LinuxConfig {
    fn default() -> Self {
        Self {
            routing_table: 7113,
            rule_priority: 7113,
            fwmark: 0x6e74,
            bypass_uids: vec![],
            loosen_rp_filter: true,
        }
    }
}

/// Parameters used by the Windows implementation.
///
/// The device is a Wintun adapter; `wintun.dll` must be loadable by the host process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WindowsConfig {
    /// Path to `wintun.dll`. Absent, the library is looked up the way `LoadLibrary`
    /// does: the executable's directory, then the system directories and `PATH`.
    pub wintun_path: Option<String>,
    /// When `dns` is set, install Windows Filtering Platform rules that permit DNS
    /// only through the device and loopback. Without them Windows also queries the
    /// servers of other interfaces, so names leak to the local resolver.
    pub dns_filter: bool,
    /// When `dns` is set, flush the DNS client cache when the session starts and
    /// ends, so answers from one resolver do not outlive the session.
    pub flush_dns_cache: bool,
    /// With `kill_switch`: ports that may still be reached off the device (outbound
    /// to that remote port, inbound to that local port), for things like a remote
    /// shell the operator must keep. Loopback, DHCP, `ICMPv6` and the executable
    /// that embeds nettun are always allowed; the last is matched by its path, so
    /// it covers every process started from that file.
    pub kill_switch_allow: Vec<KillSwitchAllow>,
}

impl Default for WindowsConfig {
    fn default() -> Self {
        Self {
            wintun_path: None,
            dns_filter: true,
            flush_dns_cache: true,
            kill_switch_allow: vec![],
        }
    }
}

/// One port the Windows kill switch leaves open, in both directions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchAllow {
    /// Transport protocol of the port.
    pub protocol: AllowProtocol,
    /// Remote port for outbound, local port for inbound connections.
    pub port: u16,
}

/// Protocol of a [`KillSwitchAllow`] entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl std::str::FromStr for KillSwitchAllow {
    type Err = String;

    /// `tcp:22` or `udp:123`.
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let (proto, port) = s
            .split_once(':')
            .ok_or_else(|| format!("{s}: expected PROTOCOL:PORT"))?;
        let protocol = match proto.to_ascii_lowercase().as_str() {
            "tcp" => AllowProtocol::Tcp,
            "udp" => AllowProtocol::Udp,
            other => return Err(format!("{other}: expected tcp or udp")),
        };
        let port = port.parse().map_err(|e| format!("{port}: {e}"))?;
        Ok(KillSwitchAllow { protocol, port })
    }
}

/// Split tunneling at the relay, by name and by address. `Dialers` transports only.
///
/// `mode` names the side the listed `domains` and `prefixes` are on; every flow
/// the relay sees is decided there, and the non-default path is dialed directly
/// over protected sockets, or through the transport. Names: nettun answers DNS on
/// the device's gateway address (so `dns` must list it when `domains` is set): a
/// name under one of `domains` takes the path opposite to `mode`'s default, by
/// way of a synthetic address from `198.18.0.0/15` (which `routes.include` must
/// cover) that the relay maps back to the name when the connection arrives. Every
/// other name is resolved by the `upstream` servers through the default path.
/// Addresses: a flow to an address inside one of `prefixes` takes the opposite
/// path too, whatever resolved it, so applications with their own encrypted
/// resolver or address literals are covered; unlike `routes.exclude`, the traffic
/// still enters the device and no route changes, which is what thousands of
/// prefixes (a country's) need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SplitConfig {
    /// `off`, or which side the listed domains are on: `exclude` sends them
    /// directly and everything else through the tunnel; `include` the reverse.
    pub mode: SplitMode,
    /// Domains, each covering its subdomains (`bank.example` covers
    /// `www.bank.example`); a leading `*.` is accepted.
    pub domains: Vec<String>,
    /// Prefixes (`203.0.113.0/24`, `2001:db8::/32`, or a bare address) whose flows
    /// take the opposite path to `mode`'s default, decided per flow at the relay.
    pub prefixes: Vec<String>,
    /// Resolvers for names going through the tunnel, reached through it, as
    /// `ip` or `ip:port`. Also the default for `direct_upstream`.
    pub upstream: Vec<String>,
    /// Resolvers for names going directly, reached directly; empty means `upstream`.
    /// `"system"` stands for the resolvers the network handed out, read when the
    /// session starts (Linux and Windows with nettun's own device; a host-provided
    /// device never knows them, so list them there).
    pub direct_upstream: Vec<String>,
    /// Answer Firefox's canary domain (`use-application-dns.net`) with NXDOMAIN,
    /// which makes a Firefox in its default DNS-over-HTTPS mode use the system
    /// resolver, so its names reach the rules. Firefox re-checks on every
    /// network change, so a tunnel start is enough. Users who turned DNS over
    /// HTTPS on explicitly are not affected. On by default.
    pub firefox_canary: bool,
}

impl Default for SplitConfig {
    fn default() -> Self {
        Self {
            mode: SplitMode::Off,
            domains: vec![],
            prefixes: vec![],
            upstream: vec![],
            direct_upstream: vec![],
            firefox_canary: true,
        }
    }
}

impl SplitConfig {
    /// The tunnel-path resolvers as addresses (validated).
    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstream
            .iter()
            .filter_map(|s| parse_upstream(s))
            .collect()
    }

    /// The address rules, parsed (validated).
    pub fn prefix_nets(&self) -> Vec<IpNet> {
        self.prefixes
            .iter()
            .filter_map(|p| parse_prefix(p))
            .collect()
    }

    /// Whether `direct_upstream` names the network's own resolvers.
    pub fn wants_system_upstreams(&self) -> bool {
        self.direct_upstream.iter().any(|s| s == SYSTEM_UPSTREAM)
    }

    /// The direct-path resolvers as addresses (validated), in order and without
    /// repeats, with `"system"` standing for `system` on port 53; `upstream` when
    /// unset.
    pub fn direct_upstreams_with(&self, system: &[IpAddr]) -> Vec<SocketAddr> {
        if self.direct_upstream.is_empty() {
            return self.upstreams();
        }
        let mut out: Vec<SocketAddr> = Vec::new();
        for s in &self.direct_upstream {
            if s == SYSTEM_UPSTREAM {
                out.extend(system.iter().map(|ip| SocketAddr::new(*ip, 53)));
            } else if let Some(a) = parse_upstream(s) {
                out.push(a);
            }
        }
        let mut seen = std::collections::HashSet::new();
        out.retain(|a| seen.insert(*a));
        out
    }
}

/// The word in `split.direct_upstream` that stands for the network's own resolvers.
pub const SYSTEM_UPSTREAM: &str = "system";

/// `addr/len`, or a bare address as a host prefix.
fn parse_prefix(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// `ip` (port 53) or `ip:port`.
fn parse_upstream(s: &str) -> Option<SocketAddr> {
    s.parse::<SocketAddr>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
}

/// Which side of the split the listed domains and prefixes are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SplitMode {
    /// No split at the relay.
    #[default]
    Off,
    /// What is listed goes directly, everything else through the tunnel.
    Exclude,
    /// What is listed goes through the tunnel, everything else directly.
    Include,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn empty_json_uses_defaults() {
        let c = TunnelConfig::from_json("{}").unwrap();
        assert_eq!(c, TunnelConfig::default());
        assert_eq!(c.interface_name, "nettun0");
        assert!(c.captures_ipv6());
    }

    #[test]
    fn gateway_is_the_first_host_unless_the_device_holds_it() {
        let c = TunnelConfig::default();
        assert_eq!(
            c.gateway_addrs(),
            vec!["10.85.0.1".parse::<IpAddr>().unwrap()]
        );
        let c = TunnelConfig {
            ipv4: "10.85.0.1/24".parse().unwrap(),
            ipv6: Some("fd00:85::1/64".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            c.gateway_addrs(),
            vec![
                "10.85.0.2".parse::<IpAddr>().unwrap(),
                "fd00:85::2".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn an_ipv6_subnet_without_room_has_no_gateway() {
        let v4: IpAddr = "10.85.0.1".parse().unwrap();
        let gateways = |v6: &str| {
            TunnelConfig {
                ipv6: Some(v6.parse().unwrap()),
                ..Default::default()
            }
            .gateway_addrs()
        };
        assert_eq!(gateways("fd00:85::2/128"), vec![v4]);
        assert_eq!(gateways("fd00:85::1/127"), vec![v4]);
        assert_eq!(
            gateways("fd00:85::/127"),
            vec![v4, "fd00:85::1".parse().unwrap()]
        );
        // The last subnet of the address space: no overflow.
        assert_eq!(
            gateways("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
            vec![v4]
        );
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        assert!(TunnelConfig::from_json(r#"{"nope":1}"#).is_err());
        let t = TunnelConfig {
            mtu: 1000,
            ..Default::default()
        };
        assert!(t.validate().is_err());
        let t = TunnelConfig {
            interface_name: "way-too-long-interface-name".into(),
            ..Default::default()
        };
        assert!(t.validate().is_err());
        let t = TunnelConfig {
            linux: LinuxConfig {
                routing_table: 254,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(t.validate().is_err());
    }

    #[test]
    fn round_trips_json() {
        let c = TunnelConfig {
            dns: vec!["1.1.1.1".parse().unwrap()],
            linux: LinuxConfig {
                bypass_uids: vec![990],
                ..Default::default()
            },
            ..Default::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(TunnelConfig::from_json(&json).unwrap(), c);
    }

    #[test]
    fn backoff_doubles_caps_and_jitters_within_the_upper_half() {
        let r = ReconnectConfig {
            max_attempts: 9,
            initial_backoff_ms: 500,
            max_backoff_ms: 4000,
        };
        let ms = |attempt, random| u64::try_from(r.backoff(attempt, random).as_millis()).unwrap();
        // Attempt n waits between half of min(500 * 2^(n-1), cap) and all of it.
        for (attempt, full) in [
            (1, 500),
            (2, 1000),
            (3, 2000),
            (4, 4000),
            (5, 4000),
            (40, 4000),
        ] {
            assert_eq!(ms(attempt, 0), full / 2, "attempt {attempt}, no jitter");
            assert_eq!(
                ms(attempt, full - full / 2),
                full,
                "attempt {attempt}, full jitter"
            );
            for random in [1, 7, 12345, u64::MAX] {
                let w = ms(attempt, random);
                assert!(
                    w >= full / 2 && w <= full,
                    "attempt {attempt}: {w} outside [{}, {full}]",
                    full / 2
                );
            }
        }
        // A ceiling below the base is raised to it; a zero base waits a millisecond.
        let low = ReconnectConfig {
            initial_backoff_ms: 800,
            max_backoff_ms: 100,
            ..Default::default()
        };
        assert_eq!(low.backoff(3, 0).as_millis(), 400);
        let zero = ReconnectConfig {
            initial_backoff_ms: 0,
            ..Default::default()
        };
        assert!(zero.backoff(1, u64::MAX).as_millis() <= 1);
    }
}
