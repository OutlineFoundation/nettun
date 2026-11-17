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
//! Windows adapter: a Wintun adapter through the `tun` crate (which also sets the
//! address, MTU and DNS servers), routes through IP Helper, socket protection by
//! binding to the physical interface, DNS leak protection and an opt-in kill switch
//! through the Windows Filtering Platform, and a notification monitor that restores
//! routing state after network changes.
//!
//! The library creates the device itself; there is no descriptor a host could hand
//! over, so `start_with_fd` is not available here. The process must run elevated
//! and `wintun.dll` must be loadable (see [`WindowsConfig`](crate::WindowsConfig)).

mod dns;
mod killswitch;
mod monitor;
mod protect;
mod routing;
mod state;
mod sys;
mod wfp;

use std::sync::Arc;

use parking_lot::Mutex;
use tracing::{debug, warn};
use tun::AbstractDeviceExt;

use crate::config::TunnelConfig;
use crate::error::{Error, Result};

use super::{Notify, PlatformSession, RawFd, SocketProtector, Teardown, TunDevice};

fn kill_switch_needs_our_device(config: &TunnelConfig) -> Result<()> {
    if config.kill_switch {
        return Err(Error::Unsupported(
            "kill_switch needs a device nettun creates; use start".into(),
        ));
    }
    Ok(())
}

pub(crate) struct WindowsSession {
    routing: Option<Arc<Mutex<routing::Routing>>>,
    kill_switch: Option<killswitch::KillSwitch>,
    dns: Option<dns::DnsFilter>,
    /// Flush the resolver cache at teardown too, so the session's answers go with it.
    flush_dns: bool,
    monitor: Option<monitor::Monitor>,
    protector: Arc<dyn SocketProtector>,
    /// The physical interfaces' DNS servers at establishment, for
    /// `direct_upstream: "system"`.
    system_resolvers: Vec<std::net::IpAddr>,
}

impl WindowsSession {
    fn bare(tun_luid: u64, protector: Option<Arc<dyn SocketProtector>>) -> Self {
        let protector =
            protector.unwrap_or_else(|| Arc::new(protect::InterfaceProtector { tun_luid }));
        WindowsSession {
            routing: None,
            kill_switch: None,
            dns: None,
            flush_dns: false,
            monitor: None,
            protector,
            system_resolvers: Vec::new(),
        }
    }
}

fn flush_dns_cache() {
    match dns::flush_resolver_cache() {
        Ok(()) => debug!("dns cache flushed"),
        Err(e) => warn!(error = %e, "could not flush the dns cache"),
    }
}

impl PlatformSession for WindowsSession {
    async fn establish(config: &TunnelConfig, notify: Notify) -> Result<(Self, TunDevice)> {
        let mut tun_cfg = tun::Configuration::default();
        tun_cfg
            .tun_name(&config.interface_name)
            .address(config.ipv4.addr())
            .netmask(config.ipv4.netmask())
            .mtu(config.mtu)
            .up();
        let dns = config.dns.clone();
        let wintun = config.windows.wintun_path.clone();
        tun_cfg.platform_config(|p| {
            if let Some(path) = &wintun {
                p.wintun_file(path);
            }
            if !dns.is_empty() {
                p.dns_servers(&dns);
            }
        });
        // Loads wintun.dll, creates (or reopens) the adapter and waits for its IPv4
        // interface; a few hundred milliseconds, seconds on first driver install.
        let device = tun::create(&tun_cfg)?;
        let luid = device.tun_luid();
        debug!(name = %config.interface_name, luid, "wintun adapter created");

        let mut session = WindowsSession::bare(luid, None);
        match dns::system_servers(luid) {
            Ok(servers) => session.system_resolvers = servers,
            Err(e) => debug!(error = %e, "could not read the system's resolvers"),
        }

        // From here on, every failure must undo what succeeded. The kill switch goes
        // first, so nothing leaks while the routes are being installed either.
        if config.kill_switch {
            match killswitch::KillSwitch::apply(config, luid) {
                Ok(k) => session.kill_switch = Some(k),
                Err(e) => {
                    drop(device);
                    return Err(e);
                }
            }
        } else {
            match killswitch::purge() {
                Ok(0) => {}
                Ok(n) => warn!(
                    filters = n,
                    "removed kill switch filters left by a previous run"
                ),
                Err(e) => debug!(error = %e, "could not check for leftover kill switch filters"),
            }
        }
        let routing = match routing::Routing::apply(config, luid) {
            Ok(r) => Arc::new(Mutex::new(r)),
            Err(e) => {
                drop(device);
                session.teardown(Teardown::Stop).await;
                return Err(e);
            }
        };
        session.routing = Some(routing.clone());
        if !config.dns.is_empty() {
            if config.windows.dns_filter {
                match dns::DnsFilter::apply(luid) {
                    Ok(f) => session.dns = Some(f),
                    Err(e) => {
                        drop(device);
                        session.teardown(Teardown::Stop).await;
                        return Err(e);
                    }
                }
            }
            if config.windows.flush_dns_cache {
                session.flush_dns = true;
                flush_dns_cache();
            }
        }
        // Best effort: a tunnel without the monitor still works, it just will not
        // heal itself after a network change.
        match monitor::Monitor::start(routing, luid, notify) {
            Ok(m) => session.monitor = Some(m),
            Err(e) => warn!(error = %e, "network monitor unavailable"),
        }
        Ok((session, device))
    }

    async fn adopt(
        _config: &TunnelConfig,
        _fd: RawFd,
        _protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<(Self, TunDevice)> {
        Err(Error::Unsupported(
            "Windows has no device descriptor to adopt; use start, not start_with_fd".into(),
        ))
    }

    fn detached(
        config: &TunnelConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self> {
        kill_switch_needs_our_device(config)?;
        Ok(WindowsSession::bare(0, protector))
    }

    fn protector(&self) -> Arc<dyn SocketProtector> {
        self.protector.clone()
    }

    fn system_resolvers(&self) -> Vec<std::net::IpAddr> {
        self.system_resolvers.clone()
    }

    async fn teardown(self, mode: Teardown) {
        if let Some(monitor) = self.monitor {
            monitor.stop();
        }
        // Closing the session removes the filters.
        drop(self.dns);
        if self.flush_dns {
            flush_dns_cache();
        }
        if let Some(routing) = self.routing
            && let Err(e) = routing.lock().remove()
        {
            warn!(error = %e, "incomplete routing cleanup");
        }
        // Last, after the routes: with the block still up until here, nothing
        // escapes through the physical interface while the routes come down.
        if let Some(ks) = self.kill_switch {
            match mode {
                Teardown::Reconnect => ks.keep(),
                Teardown::Stop => {
                    if let Err(e) = ks.remove() {
                        warn!(error = %e, "could not remove the kill switch");
                    }
                }
            }
        }
    }

    async fn abandon(config: &TunnelConfig) {
        if !config.kill_switch {
            return;
        }
        match killswitch::purge() {
            Ok(n) => debug!(filters = n, "kill switch removed"),
            Err(e) => warn!(error = %e, "could not remove the kill switch"),
        }
    }

    async fn cleanup(config: &TunnelConfig) -> Result<()> {
        let routes = routing::purge(config);
        let filters = killswitch::purge()?;
        if routes > 0 || filters > 0 {
            warn!(routes, filters, "removed state left by a previous run");
        }
        Ok(())
    }
}
