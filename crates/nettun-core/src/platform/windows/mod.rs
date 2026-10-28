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
//! binding to the physical interface, and a notification monitor that restores
//! routing state after network changes.
//!
//! The library creates the device itself; there is no descriptor a host could hand
//! over, so `start_with_fd` is not available here. The process must run elevated
//! and `wintun.dll` must be loadable (see [`WindowsConfig`](crate::WindowsConfig)).

mod monitor;
mod protect;
mod routing;
mod sys;

use std::sync::Arc;

use parking_lot::Mutex;
use tracing::{debug, warn};
use tun::AbstractDeviceExt;

use crate::config::TunnelConfig;
use crate::error::{Error, Result};

use super::{Notify, PlatformSession, RawFd, SocketProtector, TunDevice};

pub(crate) struct WindowsSession {
    routing: Option<Arc<Mutex<routing::Routing>>>,
    monitor: Option<monitor::Monitor>,
    protector: Arc<dyn SocketProtector>,
}

impl WindowsSession {
    fn bare(tun_luid: u64, protector: Option<Arc<dyn SocketProtector>>) -> Self {
        let protector =
            protector.unwrap_or_else(|| Arc::new(protect::InterfaceProtector { tun_luid }));
        WindowsSession {
            routing: None,
            monitor: None,
            protector,
        }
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

        // From here on, every failure must undo what succeeded.
        let routing = match routing::Routing::apply(config, luid) {
            Ok(r) => Arc::new(Mutex::new(r)),
            Err(e) => {
                drop(device);
                session.teardown().await;
                return Err(e);
            }
        };
        session.routing = Some(routing.clone());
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
        _config: &TunnelConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self> {
        Ok(WindowsSession::bare(0, protector))
    }

    fn protector(&self) -> Arc<dyn SocketProtector> {
        self.protector.clone()
    }

    async fn teardown(self) {
        if let Some(monitor) = self.monitor {
            monitor.stop();
        }
        if let Some(routing) = self.routing
            && let Err(e) = routing.lock().remove()
        {
            warn!(error = %e, "incomplete routing cleanup");
        }
    }
}
