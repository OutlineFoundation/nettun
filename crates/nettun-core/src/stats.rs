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
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Point-in-time traffic counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Bytes sent to the transport (device to transport direction).
    pub tx_bytes: u64,
    /// Bytes received from the transport (transport to device direction).
    pub rx_bytes: u64,
    /// TCP sessions opened since the tunnel started.
    pub tcp_sessions: u64,
    /// UDP sessions opened since the tunnel started.
    pub udp_sessions: u64,
    /// Sessions currently relaying.
    pub active_sessions: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tcp_sessions: AtomicU64,
    pub udp_sessions: AtomicU64,
    pub active_sessions: AtomicU64,
}

impl Counters {
    pub fn snapshot(&self) -> Stats {
        Stats {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tcp_sessions: self.tcp_sessions.load(Ordering::Relaxed),
            udp_sessions: self.udp_sessions.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.tcp_sessions.store(0, Ordering::Relaxed);
        self.udp_sessions.store(0, Ordering::Relaxed);
        self.active_sessions.store(0, Ordering::Relaxed);
    }
}
