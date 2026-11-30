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
//! Platform adapters: how a TUN device comes to exist and how sockets stay out of it.
//!
//! Each OS module exposes a `Session` type implementing `PlatformSession`. The
//! generic engine never names an OS; it calls `Session::establish` (library-created
//! device) or `Session::adopt` (host-created device) and tears the session down
//! afterwards.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use crate::config::TunnelConfig;
use crate::error::Result;

/// OS handle for a socket or device. `int` on Unix, `SOCKET`/`HANDLE` on Windows.
#[cfg(unix)]
pub type RawFd = std::os::fd::RawFd;
/// OS handle for a socket or device. `int` on Unix, `SOCKET`/`HANDLE` on Windows.
#[cfg(windows)]
pub type RawFd = std::os::windows::raw::SOCKET;

/// Keeps a socket out of the tunnel so a transport connection does not loop back
/// into the device it serves.
///
/// Implementations: `SO_MARK` on Linux, `VpnService.protect` on Android (supplied by
/// the host through [`Tunnel::start_with_fd`](crate::Tunnel::start_with_fd)),
/// `IP_UNICAST_IF` binding to the physical interface on Windows, host callback on
/// macOS.
pub trait SocketProtector: Send + Sync + 'static {
    /// Keep `fd` out of the tunnel; must run before the socket connects or binds.
    ///
    /// `destination` is where the socket is about to connect, when one address is
    /// known. Windows needs it to bind the socket to the interface that routes
    /// there; without it the socket goes to the default-route interface. The other
    /// platforms route a protected socket per packet and ignore it.
    fn protect(&self, fd: RawFd, destination: Option<IpAddr>) -> io::Result<()>;
}

impl<F> SocketProtector for F
where
    F: Fn(RawFd) -> io::Result<()> + Send + Sync + 'static,
{
    fn protect(&self, fd: RawFd, _destination: Option<IpAddr>) -> io::Result<()> {
        self(fd)
    }
}

/// Protector that does nothing. Correct when the transport is reached over loopback
/// or the host guarantees its own bypass.
pub struct NoopProtector;

impl SocketProtector for NoopProtector {
    fn protect(&self, _fd: RawFd, _destination: Option<IpAddr>) -> io::Result<()> {
        Ok(())
    }
}

/// What a platform session can report on its own while a session runs.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))] // only Linux and Windows have a monitor
pub(crate) enum PlatformSignal {
    /// Forwarded to the host as is.
    Event(crate::event::Event),
    /// The device nettun created was removed from the system; the session is dead
    /// and the engine should reconnect or tear down.
    DeviceLost,
}

/// How a platform session delivers [`PlatformSignal`]s to the engine.
pub(crate) type Notify = Arc<dyn Fn(PlatformSignal) + Send + Sync>;

/// A configured TUN device, synchronous. The engine wraps it for async I/O or hands
/// its descriptor to a [`DeviceConsumer`](crate::transport::DeviceConsumer).
pub(crate) type TunDevice = tun::Device;

/// Why a session is being torn down. With `kill_switch` set, a Linux session keeps
/// its capture rules and blackhole routes through a `Reconnect` teardown so nothing
/// leaks until the next session is up, and only a `Stop` removes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Teardown {
    Stop,
    Reconnect,
}

/// Contract every OS adapter fulfils. Kept crate-private so the engine owns the
/// sequencing (device first, routes second, teardown in reverse).
pub(crate) trait PlatformSession: Send + Sized + 'static {
    /// Create and configure a device, routes and DNS from `config`. `notify` delivers
    /// events the platform observes on its own, such as network changes.
    async fn establish(config: &TunnelConfig, notify: Notify) -> Result<(Self, TunDevice)>;

    /// Wrap a device the host already created and configured. `protector` is the
    /// host's bypass hook when the OS needs one (Android); `None` picks the platform
    /// default.
    async fn adopt(
        config: &TunnelConfig,
        fd: RawFd,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<(Self, TunDevice)>;

    /// A session without a device, for host-driven packet devices: only socket
    /// protection is provided. `protector` overrides the platform default.
    fn detached(config: &TunnelConfig, protector: Option<Arc<dyn SocketProtector>>)
    -> Result<Self>;

    /// The protector transport connections must use for this session.
    fn protector(&self) -> Arc<dyn SocketProtector>;

    /// The resolvers the network handed out, for `split.direct_upstream: "system"`:
    /// what the system resolved with before the session, upstream servers rather
    /// than a local stub. Empty when unknown, which a host-provided device always
    /// is.
    fn system_resolvers(&self) -> Vec<IpAddr> {
        Vec::new()
    }

    /// Undo routes and DNS. The device has already been dropped when this runs.
    async fn teardown(self, mode: Teardown);

    /// Remove whatever a `Reconnect` teardown kept, once no session will follow
    /// (reconnection given up, or stopped while reconnecting).
    async fn abandon(_config: &TunnelConfig) {}

    /// Remove everything a crashed run left on the system for this configuration,
    /// without starting a session: what the next start would clean up, on request.
    /// Platforms where the host owns the device have nothing to do.
    async fn cleanup(_config: &TunnelConfig) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::LinuxSession as Session;

#[cfg(any(target_os = "android", target_os = "macos", target_os = "ios"))]
pub(crate) mod fd;
#[cfg(any(target_os = "android", target_os = "macos", target_os = "ios"))]
pub(crate) use fd::FdSession as Session;

#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
pub(crate) use windows::WindowsSession as Session;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
pub(crate) mod unsupported;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
pub(crate) use unsupported::UnsupportedSession as Session;

/// Build an async device around a host-provided descriptor. Shared by every Unix adapter.
#[cfg(unix)]
pub(crate) fn adopt_fd(fd: RawFd) -> Result<TunDevice> {
    if fd < 0 {
        return Err(crate::Error::InvalidConfig(format!("invalid tun fd {fd}")));
    }
    let mut cfg = tun::Configuration::default();
    cfg.raw_fd(fd);
    #[cfg(target_os = "linux")]
    cfg.platform_config(|p| {
        // The host already configured address, MTU and link state.
        p.ensure_root_privileges(false);
    });
    Ok(tun::create(&cfg)?)
}
