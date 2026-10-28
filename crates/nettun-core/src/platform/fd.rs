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
//! Adapter for platforms where only the host can create the device: Android, iOS,
//! and macOS when running inside a Network Extension.

use std::sync::Arc;

use crate::config::TunnelConfig;
use crate::error::{Error, Result};

use super::{
    NoopProtector, Notify, PlatformSession, RawFd, SocketProtector, Teardown, TunDevice, adopt_fd,
};

fn host_owns_kill_switch(config: &TunnelConfig) -> Result<()> {
    if config.kill_switch {
        return Err(Error::Unsupported(
            "kill_switch: the host's VPN API owns the device and its leak protection on this platform"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) struct FdSession {
    protector: Arc<dyn SocketProtector>,
}

impl PlatformSession for FdSession {
    async fn establish(_config: &TunnelConfig, _notify: Notify) -> Result<(Self, TunDevice)> {
        Err(Error::Unsupported(format!(
            "{} cannot create tun devices from a library; use start_with_fd",
            std::env::consts::OS
        )))
    }

    async fn adopt(
        config: &TunnelConfig,
        fd: RawFd,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<(Self, TunDevice)> {
        host_owns_kill_switch(config)?;
        let device = adopt_fd(fd)?;
        let protector = match protector {
            Some(p) => p,
            None => {
                #[cfg(target_os = "android")]
                tracing::warn!(
                    "no socket protector supplied on Android; transport sockets will be routed \
                     into the tunnel unless VpnService.protect is applied by the host"
                );
                Arc::new(NoopProtector)
            }
        };
        Ok((Self { protector }, device))
    }

    fn detached(
        config: &TunnelConfig,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self> {
        host_owns_kill_switch(config)?;
        Ok(Self {
            protector: protector.unwrap_or_else(|| Arc::new(NoopProtector)),
        })
    }

    fn protector(&self) -> Arc<dyn SocketProtector> {
        self.protector.clone()
    }

    async fn teardown(self, _mode: Teardown) {}
}
