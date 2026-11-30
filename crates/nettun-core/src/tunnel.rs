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
//! The engine: a synchronous handle around an internal tokio runtime that owns one
//! session at a time.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;

use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::TunnelConfig;
use crate::device::{DeviceIo, PacketInjector, PacketPipe, PacketSink};
use crate::error::{Error, Result};
use crate::event::{Event, EventSink, State};
use crate::netstack::Relay;
use crate::platform::{PlatformSession, RawFd, Session, SocketProtector, Teardown};
use crate::stats::{Counters, Stats};
use crate::transport::{DeviceConsumer, DeviceHandle, DialContext, Transport};

/// Remove everything a crashed run left on the system for `config`, without
/// starting a session: the routing state, filters, DNS files and route records
/// the next start would otherwise clean up. Needs the same privileges as a start.
/// Not for use while a tunnel with this configuration runs: it would take that
/// session's state down too.
pub fn cleanup(config: &TunnelConfig) -> Result<()> {
    config.validate()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Internal(format!("runtime: {e}")))?;
    rt.block_on(Session::cleanup(config))
}

/// One tunnel. Create it, start it one of three ways, stop it, drop it.
///
/// All methods are safe to call from any thread, including from inside an
/// [`EventSink`] callback. The exception is a thread of an async runtime, which
/// is where the transport's own methods run: `start`, `stop` and dropping the
/// tunnel block, and must be handed to another thread from there.
pub struct Tunnel {
    inner: Arc<Inner>,
    /// Owned by the handle, not by `Inner`: tasks on it hold `Inner`, and a
    /// runtime cannot be shut down from one of its own tasks. `None` only while
    /// `Drop` shuts it down.
    runtime: Option<tokio::runtime::Runtime>,
    /// The thread delivering events to the sink; joined by `Drop`, so no event
    /// reaches the host after the tunnel is freed. `None` only while `Drop` runs.
    events_thread: Option<thread::JoinHandle<()>>,
}

/// What travels to the event thread.
enum Delivery {
    Event(Event),
    /// The tunnel is being dropped: deliver nothing more, whoever still sends.
    Close,
}

/// The sending side of the event thread's queue.
#[derive(Clone)]
struct Events(mpsc::Sender<Delivery>);

impl Events {
    /// Queue `event` for the sink; dropped silently once the tunnel is gone.
    fn send(&self, event: Event) {
        let _ = self.0.send(Delivery::Event(event));
    }

    fn close(&self) {
        let _ = self.0.send(Delivery::Close);
    }
}

struct Inner {
    config: TunnelConfig,
    transport: Transport,
    /// Serializes start/stop so concurrent callers see consistent states.
    op_lock: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    active: Mutex<Option<Active>>,
    /// How the current session was started, so a failed one can be re-established.
    source: Mutex<Option<DeviceSource>>,
    counters: Arc<Counters>,
    events: Events,
    /// Synthetic addresses of split tunneling by name. Kept for the life of the
    /// tunnel, not of a session: applications cache the addresses they were
    /// given, and after a reconnect each must still name the same host.
    split_pool: Arc<crate::split::Pool>,
}

struct Active {
    platform: Session,
    protector: Arc<dyn SocketProtector>,
    cancel: CancellationToken,
    /// The resolvers the network handed out, as the platform session read them
    /// at start. Empty with a host-provided device.
    system_resolvers: Vec<IpAddr>,
    /// Cancelled once the relay task has ended. `None` for device handoff, which
    /// has no relay.
    relay_done: Option<CancellationToken>,
    /// Per-connection relay tasks; drained at teardown while the runtime is alive.
    sessions: Option<tokio_util::task::TaskTracker>,
    /// Device kept alive for a [`DeviceConsumer`]; closed on stop.
    held_device: Option<tun::Device>,
    consumer: Option<Arc<dyn DeviceConsumer>>,
    injector: Option<PacketInjector>,
}

/// Where the device comes from.
#[derive(Clone)]
enum DeviceSource {
    /// nettun creates and configures it. Desktop OSes, needs privileges.
    Platform,
    /// The host created it. nettun takes ownership of the descriptor.
    Fd(RawFd, Option<Arc<dyn SocketProtector>>),
    /// The host reads and writes packets itself; no descriptor involved.
    Packets(Arc<dyn PacketSink>, Option<Arc<dyn SocketProtector>>),
}

impl Tunnel {
    /// Validate `config`, create the runtime and the event thread. Nothing runs
    /// until a start method is called.
    pub fn new(
        config: TunnelConfig,
        transport: Transport,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self> {
        config.validate()?;
        // Refused before anything touches the system: establishing a session would
        // create the adapter and routes only to find there is nothing to hand over.
        if cfg!(windows) && matches!(transport, Transport::DeviceHandoff(_)) {
            return Err(Error::Unsupported(HANDOFF_UNSUPPORTED_ON_WINDOWS.into()));
        }
        if config.split.mode != crate::config::SplitMode::Off
            && !matches!(transport, Transport::Dialers { .. })
        {
            return Err(Error::Unsupported(
                "split needs a Dialers transport: only there does nettun see each flow".into(),
            ));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nettun")
            .enable_all()
            .build()
            .map_err(|e| Error::Internal(format!("tokio runtime: {e}")))?;

        // Events are delivered from their own thread so a sink can call back into
        // the tunnel without blocking a runtime worker.
        let (tx, rx) = mpsc::channel::<Delivery>();
        let events_thread = thread::Builder::new()
            .name("nettun-events".into())
            .spawn(move || {
                for delivery in rx {
                    match delivery {
                        Delivery::Event(event) => sink.on_event(event),
                        Delivery::Close => break,
                    }
                }
            })
            .map_err(|e| Error::Internal(format!("event thread: {e}")))?;

        Ok(Self {
            inner: Arc::new(Inner {
                config,
                transport,
                op_lock: tokio::sync::Mutex::new(()),
                state: Mutex::new(State::Disconnected),
                active: Mutex::new(None),
                source: Mutex::new(None),
                counters: Arc::new(Counters::default()),
                events: Events(tx),
                split_pool: Arc::new(crate::split::Pool::new(crate::split::fake_range())),
            }),
            runtime: Some(runtime),
            events_thread: Some(events_thread),
        })
    }

    /// Create the device, routes and DNS, then run. Needs privileges on desktop OSes.
    pub fn start(&self) -> Result<()> {
        self.start_from(DeviceSource::Platform)
    }

    /// Run over a device the host created. nettun takes ownership of `fd` and closes
    /// it on stop; `dup` it first if the host needs to keep it. `protector` is the
    /// host's bypass hook (`VpnService.protect` on Android); `None` picks the
    /// platform default.
    pub fn start_with_fd(
        &self,
        fd: RawFd,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<()> {
        self.start_from(DeviceSource::Fd(fd, protector))
    }

    /// Run over a host-driven device with no descriptor, as on iOS. Outbound packets
    /// arrive at `sink`; inbound ones are fed with [`Tunnel::inject_packet`].
    pub fn start_with_packets(
        &self,
        sink: Arc<dyn PacketSink>,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<()> {
        self.start_from(DeviceSource::Packets(sink, protector))
    }

    fn start_from(&self, source: DeviceSource) -> Result<()> {
        let inner = self.inner.clone();
        self.rt().block_on(async move { inner.start(source).await })
    }

    /// Stop relaying and undo routes and DNS. Idempotent.
    pub fn stop(&self) -> Result<()> {
        let inner = self.inner.clone();
        self.rt().block_on(async move {
            let _guard = inner.op_lock.lock().await;
            inner.shutdown(None).await;
            Ok(())
        })
    }

    /// Feed one inbound IP packet when started with [`Tunnel::start_with_packets`].
    /// Returns `false` if the packet was dropped because the relay is behind.
    pub fn inject_packet(&self, packet: &[u8]) -> Result<bool> {
        let injector = self
            .inner
            .active
            .lock()
            .as_ref()
            .and_then(|a| a.injector.clone());
        match injector {
            Some(i) => Ok(i.inject(packet)),
            None => Err(Error::InvalidState {
                expected: "connected with a packet device",
                actual: self.state(),
            }),
        }
    }

    /// The current lifecycle state.
    pub fn state(&self) -> State {
        *self.inner.state.lock()
    }

    /// Traffic counters of the current session (zero when none).
    pub fn stats(&self) -> Stats {
        self.inner.counters.snapshot()
    }

    /// The resolvers the physical network handed out, read when the session
    /// started. A host whose transport names its server asks these over protected
    /// sockets: the system resolver points at the tunnel while it is up. Empty
    /// without a session and with a host-provided device, where the host knows
    /// the network.
    pub fn system_resolvers(&self) -> Vec<IpAddr> {
        self.inner
            .active
            .lock()
            .as_ref()
            .map(|a| a.system_resolvers.clone())
            .unwrap_or_default()
    }

    /// Keep `fd` out of the tunnel. Only valid while connected. `destination` is
    /// the address the socket is about to connect to, when there is one (see
    /// [`SocketProtector::protect`]).
    pub fn protect_socket(&self, fd: RawFd, destination: Option<IpAddr>) -> Result<()> {
        let protector = self
            .inner
            .active
            .lock()
            .as_ref()
            .map(|a| a.protector.clone());
        match protector {
            Some(p) => p.protect(fd, destination).map_err(Error::from),
            None => Err(Error::InvalidState {
                expected: "connected",
                actual: self.state(),
            }),
        }
    }

    /// The configuration this tunnel was created with.
    pub fn config(&self) -> &TunnelConfig {
        &self.inner.config
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        self.runtime
            .as_ref()
            .expect("runtime lives as long as the tunnel")
    }
}

/// How long `Drop` waits for the runtime's blocking tasks and for the event thread.
const DROP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

impl Drop for Tunnel {
    /// Stops the session whatever else still refers to the engine (a reconnect in
    /// its backoff does), shuts the runtime down so that no task outlives the
    /// handle, and ends event delivery.
    fn drop(&mut self) {
        let in_runtime = tokio::runtime::Handle::try_current().is_ok();
        if in_runtime {
            // Dropped from a transport callback running on a runtime: nothing here
            // may block, so the session cannot be torn down in order.
            if self.state() != State::Disconnected {
                error!(
                    "tunnel dropped inside an async context while running; \
                     its system state is left for the next start or a cleanup"
                );
            }
        } else if self.state() != State::Disconnected
            && let Err(e) = self.stop()
        {
            warn!(error = %e, "stopping tunnel on drop");
        }
        if let Some(rt) = self.runtime.take() {
            if in_runtime {
                rt.shutdown_background();
            } else {
                // Waits for every blocking task; a host callback that never
                // returns would hang the caller forever. Bound the wait and
                // detach the rest.
                rt.shutdown_timeout(DROP_WAIT);
            }
        }
        // Let the delivery thread drain what is queued and stop, so the host sees
        // no callback after the handle is freed. Bounded for the same reason, and
        // skipped when the sink itself is dropping the tunnel from a callback.
        self.inner.events.close();
        if let Some(handle) = self.events_thread.take()
            && handle.thread().id() != thread::current().id()
            && !in_runtime
        {
            let deadline = std::time::Instant::now() + DROP_WAIT;
            while !handle.is_finished() && std::time::Instant::now() < deadline {
                thread::sleep(std::time::Duration::from_millis(1));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

impl Inner {
    fn set_state(&self, state: State) {
        let changed = {
            let mut cur = self.state.lock();
            if *cur == state {
                false
            } else {
                *cur = state;
                true
            }
        };
        if changed {
            debug!(?state, "state changed");
            self.events.send(Event::StateChanged { state });
        }
    }

    async fn start(self: Arc<Self>, source: DeviceSource) -> Result<()> {
        let _guard = self.op_lock.lock().await;
        let current = *self.state.lock();
        if current != State::Disconnected {
            return Err(Error::InvalidState {
                expected: "disconnected",
                actual: current,
            });
        }
        self.set_state(State::Connecting);
        *self.source.lock() = Some(source.clone());
        match self.establish(source).await {
            Ok(()) => {
                self.set_state(State::Connected);
                info!(transport = self.transport.kind(), "tunnel connected");
                Ok(())
            }
            Err(e) => {
                error!(error = %e, "tunnel failed to start");
                self.shutdown(None).await;
                Err(e)
            }
        }
    }

    /// Called by the watcher when the relay dies on its own. Re-establishes the
    /// session per the reconnect policy, or brings the tunnel down.
    fn on_relay_failure(self: Arc<Self>, err: Error) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        // Boxed: the platform notifier inside `establish` spawns this same future,
        // which would otherwise make its `Send`-ness self-referential.
        Box::pin(self.on_relay_failure_impl(err))
    }

    async fn on_relay_failure_impl(self: Arc<Self>, err: Error) {
        let source = self.source.lock().clone();
        let reconnectable = matches!(
            source,
            Some(DeviceSource::Platform | DeviceSource::Packets(..))
        );
        let max = self.config.reconnect.max_attempts;
        {
            let _guard = self.op_lock.lock().await;
            if *self.state.lock() != State::Connected {
                return; // a stop is already in progress
            }
            if !reconnectable || max == 0 {
                error!(error = %err, "session failed, tearing down");
                self.shutdown(Some(&err)).await;
                return;
            }
            error!(error = %err, "session failed, reconnecting");
            self.events.send(Event::Error {
                kind: err.kind(),
                message: err.to_string(),
            });
            self.set_state(State::Reconnecting);
            self.teardown_session(Teardown::Reconnect).await;
        }

        let Some(source) = source else { return };
        for attempt in 1..=max {
            let wait = self.config.reconnect.backoff(attempt, random_u64());
            debug!(attempt, ?wait, "waiting before reconnecting");
            tokio::time::sleep(wait).await;
            let _guard = self.op_lock.lock().await;
            if *self.state.lock() != State::Reconnecting {
                return; // stopped meanwhile
            }
            match self.establish(source.clone()).await {
                Ok(()) => {
                    self.set_state(State::Connected);
                    info!(attempt, "tunnel reconnected");
                    return;
                }
                Err(e) => {
                    warn!(attempt, error = %e, "reconnect attempt failed");
                    self.teardown_session(Teardown::Reconnect).await;
                }
            }
        }
        let _guard = self.op_lock.lock().await;
        if *self.state.lock() == State::Reconnecting {
            self.events.send(Event::Error {
                kind: err.kind(),
                message: format!("gave up reconnecting after {max} attempts: {err}"),
            });
            if self.config.kill_switch {
                Session::abandon(&self.config).await;
            }
            self.set_state(State::Disconnected);
            info!("tunnel disconnected");
        }
    }

    async fn establish(self: &Arc<Self>, source: DeviceSource) -> Result<()> {
        let cfg = &self.config;

        // 1. Device and platform session.
        let (platform, device, packet_sink) = match source {
            DeviceSource::Platform => {
                let events = self.events.clone();
                let weak = Arc::downgrade(self);
                let notify: crate::platform::Notify = Arc::new(move |signal| match signal {
                    crate::platform::PlatformSignal::Event(e) => events.send(e),
                    crate::platform::PlatformSignal::DeviceLost => {
                        if let Some(inner) = weak.upgrade() {
                            tokio::spawn(inner.on_relay_failure(Error::Tun(
                                "device removed from the system".into(),
                            )));
                        }
                    }
                });
                let (s, d) = Session::establish(cfg, notify).await?;
                (s, Some(d), None)
            }
            DeviceSource::Fd(fd, protector) => {
                let (s, d) = Session::adopt(cfg, fd, protector).await?;
                (s, Some(d), None)
            }
            DeviceSource::Packets(sink, protector) => {
                (Session::detached(cfg, protector)?, None, Some(sink))
            }
        };
        let protector = platform.protector();
        let system_resolvers = platform.system_resolvers();
        let ctx = Arc::new(DialContext::new(protector.clone()));
        self.counters.reset();
        let cancel = CancellationToken::new();

        // Registered before the relay is wired so that any failure below is torn down
        // by the caller's shutdown, platform state included.
        *self.active.lock() = Some(Active {
            platform,
            protector,
            cancel: cancel.clone(),
            system_resolvers: system_resolvers.clone(),
            relay_done: None,
            sessions: None,
            held_device: None,
            consumer: None,
            injector: None,
        });
        let with_active = |f: &mut dyn FnMut(&mut Active)| {
            if let Some(a) = self.active.lock().as_mut() {
                f(a);
            }
        };

        // 2. Hand the device to its consumer: the relay or an external engine.
        if let Transport::DeviceHandoff(consumer) = &self.transport {
            let Some(device) = device else {
                return Err(Error::Unsupported(
                    "device handoff needs a descriptor-backed device; use start or start_with_fd"
                        .into(),
                ));
            };
            let handle = DeviceHandle::Fd(device_fd(&device)?);
            consumer
                .attach(handle, &ctx)
                .map_err(|e| Error::Transport(format!("attach device: {e}")))?;
            let mut device = Some(device);
            with_active(&mut |a| {
                a.held_device = device.take();
                a.consumer = Some(consumer.clone());
            });
        } else {
            let io = match (device, packet_sink) {
                (Some(d), _) => {
                    DeviceIo::Tun(tun::AsyncDevice::new(d).map_err(|e| Error::Tun(e.to_string()))?)
                }
                (None, Some(sink)) => {
                    let (pipe, inj) = PacketPipe::new(sink);
                    with_active(&mut |a| a.injector = Some(inj.clone()));
                    DeviceIo::Pipe(pipe)
                }
                (None, None) => return Err(Error::Internal("no device".into())),
            };
            // The direct path's resolvers; "system" is whatever the network gave
            // the machine, minus our own gateway should a crashed run have left it.
            let direct_upstreams = if cfg.split.mode != crate::config::SplitMode::Off
                && cfg.split.wants_system_upstreams()
            {
                let gateways = cfg.gateway_addrs();
                let found: Vec<IpAddr> = system_resolvers
                    .iter()
                    .copied()
                    .filter(|ip| !gateways.contains(ip))
                    .collect();
                if found.is_empty() {
                    return Err(Error::Unsupported(
                        "split: direct_upstream \"system\" found no resolver: a host-provided \
                         device never knows the network's, and this network may have none; \
                         list the resolvers instead"
                            .into(),
                    ));
                }
                info!(resolvers = ?found, "direct-path resolvers taken from the system");
                cfg.split.direct_upstreams_with(&found)
            } else {
                cfg.split.direct_upstreams_with(&[])
            };
            let sessions = tokio_util::task::TaskTracker::new();
            let relay = Relay {
                device: io,
                mtu: cfg.mtu,
                echo_addrs: cfg.gateway_addrs(),
                drop_addrs: vec![IpAddr::V4(cfg.ipv4.broadcast())],
                transport: self.transport.clone(),
                split: crate::split::Split::new(cfg, direct_upstreams, self.split_pool.clone()),
                ctx,
                counters: self.counters.clone(),
                cancel: cancel.clone(),
                sessions: sessions.clone(),
            };
            let mut relay_done = Some(self.watch(tokio::spawn(relay.run()), cancel));
            let mut sessions = Some(sessions);
            with_active(&mut |a| {
                a.relay_done = relay_done.take();
                a.sessions = sessions.take();
            });
        }
        Ok(())
    }

    /// Watch the relay task: if it dies on its own, reconnect or bring the tunnel
    /// down and tell the host. The returned token is cancelled when the relay
    /// task has ended, whichever way.
    fn watch(
        self: &Arc<Self>,
        relay: JoinHandle<Result<()>>,
        cancel: CancellationToken,
    ) -> CancellationToken {
        let done = CancellationToken::new();
        let ended = done.clone();
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let result = relay_task_result(relay.await);
            // Before anything else: the teardown this very task may start below
            // waits for it.
            ended.cancel();
            if cancel.is_cancelled() {
                return;
            }
            let err = match result {
                Ok(()) => Error::Internal("relay exited unexpectedly".into()),
                Err(e) => e,
            };
            if let Some(inner) = weak.upgrade() {
                inner.on_relay_failure(err).await;
            }
        });
        done
    }

    /// Tear the active session down and report `Disconnected`. Caller holds `op_lock`.
    async fn shutdown(&self, cause: Option<&Error>) {
        if self.active.lock().is_none() {
            // Stopped between reconnect attempts: a kill switch is still in place.
            if self.config.kill_switch && *self.state.lock() == State::Reconnecting {
                Session::abandon(&self.config).await;
            }
            self.set_state(State::Disconnected);
            return;
        }
        self.set_state(State::Disconnecting);
        if let Some(e) = cause {
            self.events.send(Event::Error {
                kind: e.kind(),
                message: e.to_string(),
            });
        }
        self.teardown_session(Teardown::Stop).await;
        self.set_state(State::Disconnected);
        info!("tunnel disconnected");
    }

    /// Stop the relay, detach consumers, close the device and undo platform state.
    /// No state transitions; callers decide what the tunnel becomes afterwards.
    async fn teardown_session(&self, mode: Teardown) {
        let Some(active) = self.active.lock().take() else {
            return;
        };
        active.cancel.cancel();
        // The relay owns the device; it must be gone before routes are removed.
        // Its end is signalled rather than joined: when a relay failure triggered
        // this, the task that would be joined is the one running here.
        if let Some(done) = &active.relay_done
            && tokio::time::timeout(std::time::Duration::from_secs(2), done.cancelled())
                .await
                .is_err()
        {
            warn!("relay did not stop in time");
        }
        // Per-connection tasks observe the cancellation and close their transport
        // side; wait for them here rather than leaving them to the runtime's drop.
        if let Some(sessions) = &active.sessions {
            sessions.close();
            if tokio::time::timeout(std::time::Duration::from_secs(3), sessions.wait())
                .await
                .is_err()
            {
                warn!(
                    remaining = sessions.len(),
                    "relay sessions did not finish in time"
                );
            }
        }
        if let Some(consumer) = &active.consumer {
            consumer.detach();
        }
        drop(active.held_device);
        debug!("relay and its connections stopped, removing platform state");
        active.platform.teardown(mode).await;
    }
}

/// A random value for backoff jitter: the standard library's per-process random
/// hasher over the clock, so no dependency and no shared generator.
fn random_u64() -> u64 {
    use std::hash::BuildHasher as _;
    std::collections::hash_map::RandomState::new().hash_one(std::time::Instant::now())
}

/// Why `DeviceHandoff` is refused on Windows: a Wintun adapter is driven through
/// a session of ring buffers owned by the process that opened it, not through a
/// descriptor another engine could take over. An engine that drives Wintun itself
/// (wireguard-go does) creates its own adapter; nettun's other two shapes fit.
const HANDOFF_UNSUPPORTED_ON_WINDOWS: &str = "device handoff: Wintun has no descriptor to hand over; use a Dialers or Packets transport on Windows";

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // the Windows twin is the fallible one
fn device_fd(device: &tun::Device) -> Result<RawFd> {
    Ok(std::os::fd::AsRawFd::as_raw_fd(device))
}

#[cfg(windows)]
fn device_fd(_device: &tun::Device) -> Result<RawFd> {
    Err(Error::Unsupported(HANDOFF_UNSUPPORTED_ON_WINDOWS.into()))
}

fn relay_task_result(r: std::result::Result<Result<()>, tokio::task::JoinError>) -> Result<()> {
    match r {
        Ok(r) => r,
        Err(e) if e.is_cancelled() => Ok(()),
        Err(e) => Err(Error::Internal(format!("relay task panicked: {e}"))),
    }
}
