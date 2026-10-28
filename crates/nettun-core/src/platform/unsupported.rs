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
//! Placeholder for platforms without an adapter yet (BSDs).

use std::sync::Arc;

use crate::config::TunnelConfig;
use crate::error::{Error, Result};

use super::{Notify, PlatformSession, RawFd, SocketProtector, Teardown, TunDevice};

pub(crate) struct UnsupportedSession;

fn unsupported() -> Error {
    Error::Unsupported(format!(
        "no nettun platform adapter for {}",
        std::env::consts::OS
    ))
}

impl PlatformSession for UnsupportedSession {
    async fn establish(_config: &TunnelConfig, _notify: Notify) -> Result<(Self, TunDevice)> {
        Err(unsupported())
    }

    async fn adopt(
        _config: &TunnelConfig,
        _fd: RawFd,
        _protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<(Self, TunDevice)> {
        Err(unsupported())
    }

    fn detached(
        _config: &TunnelConfig,
        _protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self> {
        Err(unsupported())
    }

    fn protector(&self) -> Arc<dyn SocketProtector> {
        unreachable!("no session can exist on an unsupported platform")
    }

    async fn teardown(self, _mode: Teardown) {}
}
