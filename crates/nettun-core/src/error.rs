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

pub type Result<T> = std::result::Result<T, Error>;

/// Stable, language-neutral classification of an [`Error`]. Serialized as a
/// snake_case string and mirrored as an integer code in the C ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    InvalidConfig,
    Unsupported,
    Permission,
    InvalidState,
    Tun,
    Routing,
    Dns,
    Transport,
    Io,
    Internal,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("not supported on this platform: {0}")]
    Unsupported(String),
    #[error("insufficient privileges: {0}")]
    Permission(String),
    #[error("invalid state: expected {expected}, tunnel is {actual:?}")]
    InvalidState {
        expected: &'static str,
        actual: State,
    },
    #[error("tun device: {0}")]
    Tun(String),
    #[error("routing: {0}")]
    Routing(String),
    #[error("dns: {0}")]
    Dns(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("i/o: {0}")]
    Io(#[source] std::io::Error),
    #[error("internal: {0}")]
    Internal(String),
}

impl Error {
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
