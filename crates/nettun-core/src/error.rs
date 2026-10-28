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

use crate::event::State;

/// Result of every fallible operation in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable, language-neutral classification of an [`Error`]. Serialized as a
/// `snake_case` string and mirrored as an integer code in the C ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// The configuration was rejected; see [`Error::InvalidConfig`].
    InvalidConfig,
    /// See [`Error::Unsupported`].
    Unsupported,
    /// See [`Error::Permission`].
    Permission,
    /// See [`Error::InvalidState`].
    InvalidState,
    /// See [`Error::Tun`].
    Tun,
    /// See [`Error::Routing`].
    Routing,
    /// See [`Error::Dns`].
    Dns,
    /// See [`Error::Transport`].
    Transport,
    /// See [`Error::Io`].
    Io,
    /// See [`Error::Internal`].
    Internal,
}

/// Everything that can go wrong, with a [`kind`](Error::kind) for hosts that
/// branch on it and a message for humans.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The JSON or the values in a [`TunnelConfig`](crate::TunnelConfig) are not
    /// acceptable; nothing was started.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// This platform cannot do what was asked (create a device, adopt a
    /// descriptor, run a kill switch); try another start method or platform.
    #[error("not supported on this platform: {0}")]
    Unsupported(String),
    /// The process lacks the privileges the platform needs (root,
    /// `CAP_NET_ADMIN`, an elevated token).
    #[error("insufficient privileges: {0}")]
    Permission(String),
    /// The call does not apply to the tunnel's current [`State`].
    #[error("invalid state: expected {expected}, tunnel is {actual:?}")]
    InvalidState {
        /// The state the call needs, e.g. `disconnected` for `start`.
        expected: &'static str,
        /// The state the tunnel is in.
        actual: State,
    },
    /// Creating, configuring or reading the TUN device failed.
    #[error("tun device: {0}")]
    Tun(String),
    /// Installing or removing routes, rules or filters failed.
    #[error("routing: {0}")]
    Routing(String),
    /// Configuring the system's DNS failed.
    #[error("dns: {0}")]
    Dns(String),
    /// The transport reported a failure that ends the session.
    #[error("transport: {0}")]
    Transport(String),
    /// An I/O error outside the categories above.
    #[error("i/o: {0}")]
    Io(#[source] std::io::Error),
    /// A bug in nettun; please report the message.
    #[error("internal: {0}")]
    Internal(String),
}

impl Error {
    /// The language-neutral classification of this error.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Error::InvalidConfig(_) => ErrorKind::InvalidConfig,
            Error::Unsupported(_) => ErrorKind::Unsupported,
            Error::Permission(_) => ErrorKind::Permission,
            Error::InvalidState { .. } => ErrorKind::InvalidState,
            Error::Tun(_) => ErrorKind::Tun,
            Error::Routing(_) => ErrorKind::Routing,
            Error::Dns(_) => ErrorKind::Dns,
            Error::Transport(_) => ErrorKind::Transport,
            Error::Io(_) => ErrorKind::Io,
            Error::Internal(_) => ErrorKind::Internal,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            Error::Permission(e.to_string())
        } else {
            Error::Io(e)
        }
    }
}

impl From<tun::Error> for Error {
    fn from(e: tun::Error) -> Self {
        match e {
            tun::Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
                Error::Permission(format!("creating the tun device: {io}"))
            }
            other => Error::Tun(other.to_string()),
        }
    }
}
