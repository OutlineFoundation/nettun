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
//! Watches rtnetlink for link, address, route and rule changes.
//!
//! On every burst of changes the host gets an [`Event::NetworkChanged`] and nettun
//! re-adds any of its own rules and routes that disappeared, so a network manager
//! flushing policy rules or a stray `ip rule del` cannot silently leak traffic.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use rtnetlink::MulticastGroup;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::error::{Error, Result};
use crate::event::Event;
use crate::platform::{Notify, PlatformSignal};
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::RouteNetlinkMessage;

use super::routing::Routing;

/// Changes arrive in bursts (one message per address, route and link); wait this long
/// after the last one before acting.
const DEBOUNCE: Duration = Duration::from_millis(300);
/// Our own restores generate notifications; ignore them for this long afterwards.
const QUIET: Duration = Duration::from_millis(500);

/// True when `msg` announces that our own device is gone.
fn is_our_dellink(msg: &NetlinkMessage<RouteNetlinkMessage>, ifindex: u32) -> bool {
    matches!(&msg.payload, NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(m)) if m.header.index == ifindex)
}

pub(crate) struct Monitor {
    task: JoinHandle<()>,
}

impl Monitor {
    pub fn start(routing: Arc<Mutex<Routing>>, ifindex: u32, notify: Notify) -> Result<Self> {
        let (conn, _handle, mut messages) = rtnetlink::new_multicast_connection(&[
            MulticastGroup::Link,
            MulticastGroup::Ipv4Ifaddr,
            MulticastGroup::Ipv4Route,
            MulticastGroup::Ipv4Rule,
            MulticastGroup::Ipv6Ifaddr,
            MulticastGroup::Ipv6Route,
            MulticastGroup::Ipv6Rule,
        ])
        .map_err(|e| Error::Routing(format!("netlink monitor: {e}")))?;
        tokio::spawn(conn);

        let task = tokio::spawn(async move {
            while let Some((first, _)) = messages.next().await {
                let mut lost = is_our_dellink(&first, ifindex);
                // Debounce: swallow the rest of the burst.
                let deadline = tokio::time::Instant::now() + DEBOUNCE;
                loop {
                    match tokio::time::timeout_at(deadline, messages.next()).await {
                        Ok(Some((m, _))) => lost |= is_our_dellink(&m, ifindex),
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }
                if lost {
                    warn!(ifindex, "device removed from the system");
                    notify(PlatformSignal::DeviceLost);
                    return;
                }
                debug!("network change observed");
                notify(PlatformSignal::Event(Event::NetworkChanged));
                match routing.lock().await.ensure().await {
                    Ok(0) => {}
                    Ok(n) => warn!(
                        restored = n,
                        "routing state was missing and has been restored"
                    ),
                    Err(e) => warn!(error = %e, "could not restore routing state"),
                }
                let quiet = tokio::time::Instant::now() + QUIET;
                loop {
                    match tokio::time::timeout_at(quiet, messages.next()).await {
                        Ok(Some(_)) => continue,
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }
            }
        });
        Ok(Monitor { task })
    }

    pub fn stop(self) {
        self.task.abort();
    }
}
