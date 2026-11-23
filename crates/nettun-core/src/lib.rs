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
//! # nettun-core
//!
//! Transport-agnostic VPN tunnel plumbing.
//!
//! `nettun` owns the parts of a VPN client that every app rewrites per platform and
//! welds to one protocol: the TUN device, routes, DNS, socket protection and a
//! userspace TCP/IP relay. It does **not** implement any VPN protocol. Packets leaving
//! the device are handed to a [`Transport`](transport::Transport): dialers for
//! proxy-shaped engines, a packet pump for VPN-shaped ones, or the device itself for
//! engines that want to drive it.
//!
//! Three ways to obtain the device:
//!
//! - [`Tunnel::start`]: the library creates and configures the device itself. Linux
//!   and Windows. Needs `CAP_NET_ADMIN` or root, an elevated process on Windows.
//! - [`Tunnel::start_with_fd`]: the host hands over a device it created. This is the
//!   only option on Android (`VpnService`).
//! - [`Tunnel::start_with_packets`]: no descriptor at all; the host moves packets
//!   through callbacks. iOS (`NEPacketTunnelProvider`).
//!
//! The public API is synchronous on purpose: a tokio runtime lives inside the
//! [`Tunnel`], so the C ABI and every language binding can call it from any thread.

/// The configuration document and its validation.
pub mod config;
/// The device as a packet stream, and host-driven packet pipes.
pub mod device;
/// Errors and their language-neutral kinds.
pub mod error;
/// Lifecycle states and events.
pub mod event;
/// The relay between the device and the transport.
pub mod netstack;
/// Platform adapters and socket protection.
pub mod platform;
/// Split tunneling at the relay, by name and by address.
pub mod split;
/// Traffic counters.
pub mod stats;
/// The transport traits and shapes.
pub mod transport;
/// The engine.
pub mod tunnel;

pub use config::{
    AllowProtocol, KillSwitchAllow, LinuxConfig, LocalNetwork, ReconnectConfig, Routes,
    SplitConfig, SplitMode, TunnelConfig, WindowsConfig,
};
pub use device::PacketSink;
pub use error::{Error, ErrorKind, Result};
pub use event::{Event, EventSink, State};
pub use platform::{RawFd, SocketProtector};
pub use stats::Stats;
pub use transport::{
    Destination, DeviceConsumer, DeviceHandle, DialContext, PacketConn, PacketListener,
    PacketTransport, StreamConn, StreamDialer, Transport,
};
pub use tunnel::{Tunnel, cleanup};

/// Library version, taken from the crate manifest.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
