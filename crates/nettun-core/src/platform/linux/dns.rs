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
//! Per-link DNS through systemd-resolved.
//!
//! Current implementation shells out to `resolvectl`, which is what the vast majority
//! of desktop distributions ship. Talking D-Bus directly (`org.freedesktop.resolve1`)
//! and a `/etc/resolv.conf` fallback for resolved-less systems are tracked as follow-ups.

use std::net::IpAddr;

use tokio::process::Command;
use tracing::{debug, warn};

use crate::error::{Error, Result};

pub(crate) struct Dns {
    interface: String,
}

async fn resolvectl(args: &[&str]) -> Result<()> {
    let output = Command::new("resolvectl")
        .args(args)
        .output()
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::Dns(
                    "resolvectl not found: systemd-resolved is required for DNS configuration \
                 (leave `dns` empty to skip it)"
                        .into(),
                )
            } else {
                Error::Dns(format!("running resolvectl: {e}"))
            }
        })?;
    if !output.status.success() {
        return Err(Error::Dns(format!(
            "resolvectl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

impl Dns {
    pub async fn apply(interface: &str, servers: &[IpAddr]) -> Result<Self> {
        let servers: Vec<String> = servers.iter().map(ToString::to_string).collect();
        let mut args = vec!["dns", interface];
        args.extend(servers.iter().map(String::as_str));
        resolvectl(&args).await?;
        // Route every lookup to this link and make it the default route for DNS.
        resolvectl(&["domain", interface, "~."]).await?;
        resolvectl(&["default-route", interface, "yes"]).await?;
        debug!(interface, ?servers, "dns configured via systemd-resolved");
        Ok(Dns {
            interface: interface.to_string(),
        })
    }

    pub async fn restore(self) {
        // resolved forgets per-link settings when the link disappears, and the device
        // is usually gone by now. Revert explicitly for the case where it is not.
        if let Err(e) = resolvectl(&["revert", &self.interface]).await {
            let msg = e.to_string();
            if msg.contains("resolve interface") {
                debug!(interface = %self.interface, "link already gone, dns settings dropped");
            } else {
                warn!(error = %msg, "could not revert dns settings");
            }
        }
    }
}
