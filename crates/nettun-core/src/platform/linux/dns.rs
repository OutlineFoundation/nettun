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
//! Per-link DNS through systemd-resolved's D-Bus API (`org.freedesktop.resolve1`).
//!
//! The device's servers are set on its link, the link is made the default DNS route
//! and given the route-only domain `~.`, so every lookup goes through the tunnel.
//! Systems without resolved are not supported yet: leave `dns` empty to skip DNS
//! configuration there. A `/etc/resolv.conf` fallback is a tracked follow-up.

use std::net::IpAddr;

use tracing::{debug, warn};
use zbus::Connection;

use crate::error::{Error, Result};

#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Manager {
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addresses: Vec<(i32, Vec<u8>)>) -> zbus::Result<()>;
    fn set_link_domains(&self, ifindex: i32, domains: Vec<(&str, bool)>) -> zbus::Result<()>;
    fn set_link_default_route(&self, ifindex: i32, enable: bool) -> zbus::Result<()>;
    fn revert_link(&self, ifindex: i32) -> zbus::Result<()>;
}

pub(crate) struct Dns {
    ifindex: i32,
}

fn dns_err(what: &str, e: &zbus::Error) -> Error {
    let msg = e.to_string();
    if msg.contains("ServiceUnknown") || msg.contains("NameHasNoOwner") {
        Error::Dns(
            "systemd-resolved is not running (org.freedesktop.resolve1 unavailable); \
             leave `dns` empty to skip DNS configuration"
                .into(),
        )
    } else {
        Error::Dns(format!("{what}: {msg}"))
    }
}

async fn manager() -> Result<ManagerProxy<'static>> {
    let conn = Connection::system()
        .await
        .map_err(|e| Error::Dns(format!("connecting to the system bus: {e}")))?;
    ManagerProxy::new(&conn)
        .await
        .map_err(|e| dns_err("resolve1 proxy", &e))
}

impl Dns {
    pub async fn apply(ifindex: u32, servers: &[IpAddr]) -> Result<Self> {
        let ifindex = i32::try_from(ifindex)
            .map_err(|_| Error::Dns(format!("interface index {ifindex} out of range")))?;
        let proxy = manager().await?;
        let addresses: Vec<(i32, Vec<u8>)> = servers
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
                IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
            })
            .collect();
        proxy
            .set_link_dns(ifindex, addresses)
            .await
            .map_err(|e| dns_err("SetLinkDNS", &e))?;
        // "~." in resolvectl terms: route every name through this link.
        proxy
            .set_link_domains(ifindex, vec![(".", true)])
            .await
            .map_err(|e| dns_err("SetLinkDomains", &e))?;
        proxy
            .set_link_default_route(ifindex, true)
            .await
            .map_err(|e| dns_err("SetLinkDefaultRoute", &e))?;
        debug!(ifindex, ?servers, "dns configured via systemd-resolved");
        Ok(Dns { ifindex })
    }

    pub async fn restore(self) {
        // resolved forgets per-link settings when the link disappears, and the device
        // is usually gone by now. Revert explicitly for the case where it is not.
        let proxy = match manager().await {
            Ok(p) => p,
            Err(e) => {
                debug!(error = %e, "resolved unavailable during dns revert");
                return;
            }
        };
        if let Err(e) = proxy.revert_link(self.ifindex).await {
            let msg = e.to_string();
            if msg.contains("NoSuchLink") || msg.contains("No such") {
                debug!(
                    ifindex = self.ifindex,
                    "link already gone, dns settings dropped"
                );
            } else {
                warn!(error = %msg, "could not revert dns settings");
            }
        }
    }
}
