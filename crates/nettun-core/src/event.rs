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
use serde::{Deserialize, Serialize};

use crate::error::ErrorKind;

/// Lifecycle state of a [`Tunnel`](crate::Tunnel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// No session; `start` is allowed.
    Disconnected,
    /// A session is being established.
    Connecting,
    /// Traffic flows.
    Connected,
    /// The session failed and nettun is re-establishing it (see
    /// [`ReconnectConfig`](crate::config::ReconnectConfig)). `stop` is allowed.
    Reconnecting,
    /// `stop` is tearing the session down.
    Disconnecting,
}

/// Asynchronous notifications delivered to the host through an [`EventSink`].
///
/// Serialized as `{"type": "...", ...}` for the C ABI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// The tunnel moved to a new state.
    StateChanged {
        /// The new state.
        state: State,
    },
    /// The tunnel failed while running. A `state_changed` follows: to `reconnecting`
    /// when the session will be re-established, to `disconnected` otherwise, and
    /// again to `disconnected` if reconnecting is given up.
    Error {
        /// Classification of the failure.
        kind: ErrorKind,
        /// Human-readable detail.
        message: String,
    },
    /// The platform saw links, addresses, routes or rules change. nettun has already
    /// restored its own routing state if any of it went missing.
    NetworkChanged,
}

/// Receiver for [`Event`]s.
///
/// Events are delivered from a dedicated thread owned by the tunnel, never from the
/// tunnel's own runtime threads, so a sink may call back into the [`Tunnel`](crate::Tunnel)
/// (including `stop`) without deadlocking.
pub trait EventSink: Send + Sync + 'static {
    /// Called for every event, in order, from the tunnel's event thread.
    fn on_event(&self, event: Event);
}

impl<F> EventSink for F
where
    F: Fn(Event) + Send + Sync + 'static,
{
    fn on_event(&self, event: Event) {
        self(event);
    }
}

/// Sink that drops every event.
pub struct NullSink;

impl EventSink for NullSink {
    fn on_event(&self, _event: Event) {}
}
