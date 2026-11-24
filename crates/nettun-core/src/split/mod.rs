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
//! Split tunneling at the relay, by name and by address, for the `Dialers` shape.
//!
//! Every flow the relay accepts is decided here, so the non-default path needs no
//! route: it is dialed directly over a protected socket, or through the transport.
//!
//! By address: a flow whose destination is inside one of the configured prefixes
//! takes the other path. This is what a country-sized list needs, since thousands
//! of routes in the kernel are a cost and `routes.exclude` cannot follow names.
//!
//! By name: routing decides by address, and a name maps to addresses that change
//! and that many names share, so rules by name are applied where the name is
//! known: at resolution and at connection time. nettun answers DNS on the
//! device's gateway address. A name the rules put on the *other* path than the
//! default gets a synthetic address from [`fake_range`] and the mapping is
//! remembered; when a connection to that address arrives, the relay knows the
//! exact name and dials it on its path, by name. Every other name is forwarded
//! to the upstream resolver of the default path and its traffic follows the
//! default path by address, as without the feature. Applications that resolve
//! through their own encrypted resolver or connect to address literals never ask
//! nettun; only the address rules reach them. The feature is off unless
//! `split.mode` is set.

mod direct;
mod dns;
mod policy;
mod pool;
mod prefixes;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use ipnet::Ipv4Net;

use crate::config::{SplitMode, TunnelConfig};
use crate::transport::{Destination, DialContext, StreamDialer};

pub(crate) use direct::DirectDialer;
pub(crate) use dns::{Resolver, serve_tcp, serve_udp};
pub(crate) use policy::Rules;
pub use policy::valid_domain;
pub(crate) use pool::{Lease, Pool};

/// Synthetic addresses handed out for names on the non-default path:
/// `198.18.0.0/15`, reserved for benchmarking and never routed on the internet.
pub fn fake_range() -> Ipv4Net {
    Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 0), 15).expect("valid constant")
}

/// Which way a flow goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    /// Through the transport.
    Tunnel,
    /// Over the physical network, from a protected socket.
    Direct,
}

/// What the relay does with a flow to `dst`.
pub(crate) enum Decision {
    /// Dial through the transport, by address or by name. The lease, for a
    /// synthetic address, lives as long as the flow.
    Tunnel(Destination, Option<Lease>),
    /// Dial directly, by address or by name (resolved on the direct path).
    Direct(Destination, Option<Lease>),
    /// A synthetic address nothing was mapped to; the flow is refused.
    Refuse,
}

/// The split-tunnel state of one session.
pub(crate) struct Split {
    rules: Rules,
    /// Address rules, decided per flow.
    prefixes: prefixes::Prefixes,
    default_path: Path,
    /// Shared with the sessions before and after this one; see [`Pool`].
    pool: Arc<Pool>,
    gateways: Vec<IpAddr>,
    /// Resolvers for the tunnel path, reached through the transport.
    upstream: Vec<SocketAddr>,
    /// The direct path: a dialer over protected sockets that resolves names on it.
    pub(crate) direct: Arc<DirectDialer>,
    /// Whether to answer Firefox's DNS-over-HTTPS canary with NXDOMAIN.
    firefox_canary: bool,
}

impl Split {
    /// `None` when the feature is off. The configuration was validated;
    /// `direct_upstreams` are its direct-path resolvers with `"system"` expanded,
    /// `pool` the tunnel's synthetic addresses, which outlive the session.
    pub fn new(
        config: &TunnelConfig,
        direct_upstreams: Vec<SocketAddr>,
        pool: Arc<Pool>,
    ) -> Option<Arc<Self>> {
        let default_path = match config.split.mode {
            SplitMode::Off => return None,
            SplitMode::Exclude => Path::Tunnel,
            SplitMode::Include => Path::Direct,
        };
        Some(Arc::new(Self {
            rules: Rules::new(&config.split.domains),
            prefixes: prefixes::Prefixes::new(&config.split.prefix_nets()),
            default_path,
            pool,
            gateways: config.gateway_addrs(),
            upstream: config.split.upstreams(),
            direct: Arc::new(DirectDialer::new(direct_upstreams)),
            firefox_canary: config.split.firefox_canary,
        }))
    }

    pub fn default_path(&self) -> Path {
        self.default_path
    }

    /// Whether Firefox's canary domain is answered with NXDOMAIN.
    pub fn firefox_canary(&self) -> bool {
        self.firefox_canary
    }

    /// The path of a name: the non-default one when a rule matches.
    pub fn path_for(&self, name: &str) -> Path {
        if self.rules.matches(name) {
            match self.default_path {
                Path::Tunnel => Path::Direct,
                Path::Direct => Path::Tunnel,
            }
        } else {
            self.default_path
        }
    }

    /// Whether `dst` is a DNS query to the device's gateway, for nettun to answer.
    /// Only with name rules: by address alone, nettun stays out of resolution.
    pub fn is_dns(&self, dst: SocketAddr) -> bool {
        self.rules.has_any() && dst.port() == 53 && self.gateways.contains(&dst.ip())
    }

    /// The path of an address under the address rules.
    fn path_for_ip(&self, ip: IpAddr) -> Path {
        if self.prefixes.contains(ip) {
            match self.default_path {
                Path::Tunnel => Path::Direct,
                Path::Direct => Path::Tunnel,
            }
        } else {
            self.default_path
        }
    }

    /// The synthetic address for `name` (allocated on first use); `None` when
    /// every address is held by another name.
    pub fn fake_for(&self, name: &str) -> Option<Ipv4Addr> {
        self.pool.assign(name)
    }

    /// What to do with a flow to `dst`.
    pub fn decide(&self, dst: SocketAddr) -> Decision {
        if let IpAddr::V4(ip) = dst.ip()
            && fake_range().contains(&ip)
        {
            let Some((name, lease)) = self.pool.lease(ip) else {
                return Decision::Refuse;
            };
            let target = Destination::Name {
                host: name.clone(),
                port: dst.port(),
            };
            return match self.path_for(&name) {
                Path::Tunnel => Decision::Tunnel(target, Some(lease)),
                Path::Direct => Decision::Direct(target, Some(lease)),
            };
        }
        match self.path_for_ip(dst.ip()) {
            Path::Tunnel => Decision::Tunnel(Destination::Ip(dst), None),
            Path::Direct => Decision::Direct(Destination::Ip(dst), None),
        }
    }

    /// The upstream resolvers of `path`.
    pub fn upstreams(&self, path: Path) -> &[SocketAddr] {
        match path {
            Path::Tunnel => &self.upstream,
            Path::Direct => self.direct.upstreams(),
        }
    }

    /// Resolve `host` to an address on `path`, for flows that need an address
    /// (UDP): through `tunnel` on the tunnel path, directly otherwise.
    pub async fn resolve(
        &self,
        path: Path,
        tunnel: &dyn StreamDialer,
        ctx: &DialContext,
        host: &str,
    ) -> std::io::Result<IpAddr> {
        match path {
            Path::Tunnel => dns::resolve_a(tunnel, ctx, &self.upstream, host).await,
            Path::Direct => self.direct.resolve(ctx, host).await,
        }
    }
}
