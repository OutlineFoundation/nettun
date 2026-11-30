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
//! Linux adapter: `/dev/net/tun`, policy routing over rtnetlink, DNS through
//! systemd-resolved's D-Bus API, `SO_MARK` socket protection, and a netlink monitor
//! that restores routing state after network changes.
//!
//! Capturing traffic with policy rules instead of replacing the default route keeps
//! the physical routes intact, so marked sockets and excluded prefixes keep working
//! and teardown is a matter of deleting two rules.

mod dns;
mod monitor;
mod resolvconf;
mod routing;
mod rpfilter;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tracing::{debug, warn};
use tun::AbstractDevice;

use crate::config::TunnelConfig;
use crate::error::{Error, Result};

use super::{Notify, PlatformSession, RawFd, SocketProtector, Teardown, TunDevice, adopt_fd};

fn kill_switch_needs_our_device(config: &TunnelConfig) -> Result<()> {
    if config.kill_switch {
        return Err(Error::Unsupported(
            "kill_switch needs a device nettun creates and routes itself; use start".into(),
        ));
    }
    Ok(())
}

pub(crate) struct LinuxSession {
    routing: Option<Arc<Mutex<routing::Routing>>>,
    dns: Option<Arc<dns::Dns>>,
    /// Re-asserts `/etc/resolv.conf` when a network manager rewrites it. Rewrites
    /// are not netlink events, so this polls; the file is tiny and the interval
    /// bounds the leak window.
    dns_watch: Option<tokio::task::JoinHandle<()>>,
    monitor: Option<monitor::Monitor>,
    /// Set when strict reverse-path filtering was loosened for the session.
    rp_filter: Option<rpfilter::RpFilter>,
    protector: Arc<dyn SocketProtector>,
    /// The resolvers the system had before the session, for `direct_upstream:
    /// "system"`; read before `/etc/resolv.conf` is touched.
    system_resolvers: Vec<std::net::IpAddr>,
}

const DNS_WATCH_INTERVAL: Duration = Duration::from_secs(2);
/// Bound on each teardown step that waits for another party (resolved over D-Bus,
/// the kernel over netlink): a stop must return even when one never answers.
/// What a step left behind is what a crash leaves, and the next start removes it.
const TEARDOWN_STEP: Duration = Duration::from_secs(5);

/// Sets `SO_MARK` so policy routing sends the socket's packets through the main table.
pub(crate) struct FwmarkProtector {
    mark: u32,
}

impl SocketProtector for FwmarkProtector {
    fn protect(&self, fd: RawFd, _destination: Option<std::net::IpAddr>) -> io::Result<()> {
        // The mark sends every packet of the socket through the main table, which
        // routes it by its own destination: nothing to choose here.
        let mark = self.mark;
        // SAFETY: fd is a caller-supplied descriptor; setsockopt validates it and
        // reports EBADF/ENOTSOCK rather than touching unrelated memory. The option
        // value is a u32 read from a live stack variable of the right size.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw const mark).cast::<libc::c_void>(),
                libc::socklen_t::try_from(size_of::<u32>()).unwrap_or(4),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl LinuxSession {
    fn bare(config: &TunnelConfig, protector: Option<Arc<dyn SocketProtector>>) -> Self {
        let protector = protector.unwrap_or_else(|| {
            Arc::new(FwmarkProtector {
                mark: config.linux.fwmark,
            })
        });
        LinuxSession {
            routing: None,
            dns: None,
            dns_watch: None,
            monitor: None,
            rp_filter: None,
            protector,
            system_resolvers: Vec::new(),
        }
    }
}

impl PlatformSession for LinuxSession {
    async fn establish(config: &TunnelConfig, notify: Notify) -> Result<(Self, TunDevice)> {
        // Like the routing purge below: a run that died may have left the system's
        // resolver pointing into a tunnel that no longer exists.
        resolvconf::restore_stale();
        rpfilter::restore_stale();
        let system_resolvers = resolvconf::system_nameservers();
        let mut tun_cfg = tun::Configuration::default();
        tun_cfg
            .tun_name(&config.interface_name)
            .address(config.ipv4.addr())
            .netmask(config.ipv4.netmask())
            .mtu(config.mtu)
            .up();
        let device = tun::create(&tun_cfg)?;
        let ifindex = device.tun_index().map_err(|e| Error::Tun(e.to_string()))?;
        let ifindex = u32::try_from(ifindex)
            .map_err(|_| Error::Tun(format!("interface index {ifindex} out of range")))?;
        debug!(name = %config.interface_name, ifindex, "tun device created");

        let mut session = LinuxSession::bare(config, None);
        session.system_resolvers = system_resolvers;

        // From here on, every failure must undo what succeeded.
        if config.linux.loosen_rp_filter {
            session.rp_filter = rpfilter::RpFilter::apply();
        } else {
            rpfilter::warn_if_strict();
        }
        let routing = match routing::Routing::apply(config, ifindex).await {
            Ok(r) => Arc::new(Mutex::new(r)),
            Err(e) => {
                drop(device);
                session.teardown(Teardown::Stop).await;
                return Err(e);
            }
        };
        session.routing = Some(routing.clone());
        if !config.dns.is_empty() {
            match dns::Dns::apply(ifindex, &config.dns).await {
                Ok(d) => {
                    let dns = Arc::new(d);
                    if dns.needs_watching() {
                        let dns = dns.clone();
                        session.dns_watch = Some(tokio::spawn(async move {
                            loop {
                                tokio::time::sleep(DNS_WATCH_INTERVAL).await;
                                dns.ensure();
                            }
                        }));
                    }
                    session.dns = Some(dns);
                }
                Err(e) => {
                    drop(device);
                    session.teardown(Teardown::Stop).await;
                    return Err(e);
                }
            }
        }
        // Best effort: a tunnel without the monitor still works, it just will not
        // heal itself after a network manager flushes rules.
        match monitor::Monitor::start(routing, ifindex, notify) {
            Ok(m) => session.monitor = Some(m),
            Err(e) => warn!(error = %e, "network monitor unavailable"),
        }
        Ok((session, device))
    }

    async fn adopt(
        config: &TunnelConfig,
        fd: RawFd,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<(Self, TunDevice)> {
        kill_switch_needs_our_device(config)?;
        let device = adopt_fd(fd)?;
        Ok((LinuxSession::bare(config, protector), device))
    }

    fn detached(
        config: &TunnelConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self> {
        kill_switch_needs_our_device(config)?;
        Ok(LinuxSession::bare(config, protector))
    }

    fn protector(&self) -> Arc<dyn SocketProtector> {
        self.protector.clone()
    }

    fn system_resolvers(&self) -> Vec<std::net::IpAddr> {
        self.system_resolvers.clone()
    }

    async fn teardown(self, mode: Teardown) {
        // Each step is logged: a teardown that stalls must show where.
        if let Some(monitor) = self.monitor {
            monitor.stop();
        }
        if let Some(watch) = self.dns_watch {
            watch.abort();
        }
        if let Some(dns) = self.dns {
            debug!("teardown: reverting dns");
            if tokio::time::timeout(TEARDOWN_STEP, dns.restore())
                .await
                .is_err()
            {
                warn!("reverting dns did not finish in time; left for the next start");
            }
        }
        if let Some(routing) = self.routing {
            debug!("teardown: removing rules and routes");
            let removed = tokio::time::timeout(TEARDOWN_STEP, async {
                routing.lock().await.remove(mode).await
            })
            .await;
            match removed {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!(error = %e, "incomplete routing cleanup"),
                Err(_) => warn!(
                    "removing rules and routes did not finish in time; left for the next start"
                ),
            }
        }
        debug!("teardown: platform state removed");
        if let Some(rp_filter) = self.rp_filter {
            rp_filter.restore();
        }
    }

    async fn abandon(config: &TunnelConfig) {
        if let Err(e) = routing::purge(config).await {
            warn!(error = %e, "could not remove the kill switch state");
        }
    }

    async fn cleanup(config: &TunnelConfig) -> Result<()> {
        resolvconf::restore_stale();
        rpfilter::restore_stale();
        routing::purge(config).await
    }
}
