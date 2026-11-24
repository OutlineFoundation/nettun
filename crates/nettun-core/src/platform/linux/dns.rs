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
//! DNS for the session: per-link through systemd-resolved's D-Bus API
//! (`org.freedesktop.resolve1`) when it runs, `/etc/resolv.conf` otherwise.
//!
//! With resolved, the device's servers are set on its link, the link is made the
//! default DNS route and given the route-only domain `~.`, so every lookup goes
//! through the tunnel and the link's removal undoes it. Without resolved, the file
//! is replaced for the session (see [`super::resolvconf`]).
//!
//! Resolved running does not mean applications ask it: they read the file, and
//! only a file naming resolved's stub alone sends them there. Any other file (a
//! static one, a network manager's, resolved's list of upstream servers) is
//! replaced for the session as well, so that both kinds of application reach the
//! tunnel's servers.

use std::net::IpAddr;

use tracing::{debug, info, warn};
use zbus::Connection;

use super::resolvconf::{self, FileDns};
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

pub(crate) enum Dns {
    Resolved {
        ifindex: i32,
        /// `/etc/resolv.conf` replaced as well, when it did not point at resolved.
        file: Option<FileDns>,
    },
    File(FileDns),
}

/// Whether the error means resolved is simply not there, as opposed to refusing us.
fn resolved_absent(e: &Error) -> bool {
    let msg = e.to_string();
    msg.contains("ServiceUnknown")
        || msg.contains("NameHasNoOwner")
        || msg.contains("UnitMasked")
        || msg.contains("connecting to the system bus")
}

/// Bound on configuring DNS through resolved: a start must fail rather than wait
/// on a daemon that never answers.
const RESOLVED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn dns_err(what: &str, e: &zbus::Error) -> Error {
    Error::Dns(format!("{what}: {e}"))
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
    /// Configure `servers` for the session, through resolved when it runs and
    /// through `/etc/resolv.conf` when it does not.
    pub async fn apply(ifindex: u32, servers: &[IpAddr]) -> Result<Self> {
        let resolved =
            tokio::time::timeout(RESOLVED_TIMEOUT, Self::apply_resolved(ifindex, servers))
                .await
                .unwrap_or_else(|_| {
                    Err(Error::Dns(
                        "systemd-resolved did not answer in time".to_owned(),
                    ))
                });
        match resolved {
            Ok(ifindex) => {
                // Applications that read the file never ask resolved when the
                // file names other servers, so the file gets ours too.
                let file = if resolvconf::bypasses_resolved() {
                    info!(
                        "/etc/resolv.conf does not point at systemd-resolved, replacing it for the session"
                    );
                    Some(FileDns::apply(servers)?)
                } else {
                    None
                };
                Ok(Dns::Resolved { ifindex, file })
            }
            Err(e) if resolved_absent(&e) => {
                info!(reason = %e, "systemd-resolved unavailable, using /etc/resolv.conf");
                FileDns::apply(servers).map(Dns::File)
            }
            Err(e) => Err(e),
        }
    }

    async fn apply_resolved(ifindex: u32, servers: &[IpAddr]) -> Result<i32> {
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
        Ok(ifindex)
    }

    /// Whether this configuration can be overwritten behind our back and needs
    /// [`Dns::ensure`] polled: only the file; resolved keeps per-link state.
    pub fn needs_watching(&self) -> bool {
        matches!(self, Dns::File(_) | Dns::Resolved { file: Some(_), .. })
    }

    /// Re-assert the configuration if something else replaced it.
    pub fn ensure(&self) -> bool {
        match self {
            Dns::File(file)
            | Dns::Resolved {
                file: Some(file), ..
            } => file.ensure(),
            Dns::Resolved { file: None, .. } => false,
        }
    }

    pub async fn restore(&self) {
        let ifindex = match self {
            Dns::File(file) => return file.restore(),
            Dns::Resolved { ifindex, file } => {
                if let Some(file) = file {
                    file.restore();
                }
                *ifindex
            }
        };
        // resolved forgets per-link settings when the link disappears, and the device
        // is usually gone by now. Revert explicitly for the case where it is not.
        let proxy = match manager().await {
            Ok(p) => p,
            Err(e) => {
                debug!(error = %e, "resolved unavailable during dns revert");
                return;
            }
        };
        if let Err(e) = proxy.revert_link(ifindex).await {
            let msg = e.to_string();
            if msg.contains("NoSuchLink") || msg.contains("No such") {
                debug!(ifindex, "link already gone, dns settings dropped");
            } else {
                warn!(error = %msg, "could not revert dns settings");
            }
        }
    }
}
