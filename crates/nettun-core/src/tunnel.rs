//! The engine: a synchronous handle around an internal tokio runtime that owns one
//! session at a time.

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
use crate::platform::{PlatformSession, RawFd, Session, SocketProtector};
use crate::stats::{Counters, Stats};
use crate::transport::{DeviceConsumer, DeviceHandle, DialContext, Transport};

/// One tunnel. Create it, start it one of three ways, stop it, drop it.
///
/// All methods are safe to call from any thread, including from inside an
/// [`EventSink`] callback.
pub struct Tunnel {
    inner: Arc<Inner>,
}

struct Inner {
    config: TunnelConfig,
    transport: Transport,
    runtime: tokio::runtime::Runtime,
    /// Serializes start/stop so concurrent callers see consistent states.
    op_lock: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    active: Mutex<Option<Active>>,
    counters: Arc<Counters>,
    events: mpsc::Sender<Event>,
}

struct Active {
    platform: Session,
    protector: Arc<dyn SocketProtector>,
    cancel: CancellationToken,
    /// Watcher over the relay task. `None` for device handoff, which has no relay.
    relay: Option<JoinHandle<Result<()>>>,
    /// Device kept alive for a [`DeviceConsumer`]; closed on stop.
    held_device: Option<tun::Device>,
    consumer: Option<Arc<dyn DeviceConsumer>>,
    injector: Option<PacketInjector>,
}

/// Where the device comes from.
enum DeviceSource {
    /// nettun creates and configures it. Desktop OSes, needs privileges.
    Platform,
    /// The host created it. nettun takes ownership of the descriptor.
    Fd(RawFd, Option<Arc<dyn SocketProtector>>),
    /// The host reads and writes packets itself; no descriptor involved.
    Packets(Arc<dyn PacketSink>, Option<Arc<dyn SocketProtector>>),
}

impl Tunnel {
    pub fn new(
        config: TunnelConfig,
        transport: Transport,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self> {
        config.validate()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nettun")
            .enable_all()
            .build()
            .map_err(|e| Error::Internal(format!("tokio runtime: {e}")))?;

        // Events are delivered from their own thread so a sink can call back into
        // the tunnel without blocking a runtime worker.
        let (tx, rx) = mpsc::channel::<Event>();
        thread::Builder::new()
            .name("nettun-events".into())
            .spawn(move || {
                for event in rx {
                    sink.on_event(event);
                }
            })
            .map_err(|e| Error::Internal(format!("event thread: {e}")))?;

        Ok(Self {
            inner: Arc::new(Inner {
                config,
                transport,
                runtime,
                op_lock: tokio::sync::Mutex::new(()),
                state: Mutex::new(State::Disconnected),
                active: Mutex::new(None),
                counters: Arc::new(Counters::default()),
                events: tx,
            }),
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
        self.inner
            .runtime
            .block_on(async move { inner.start(source).await })
    }

    /// Stop relaying and undo routes and DNS. Idempotent.
    pub fn stop(&self) -> Result<()> {
        let inner = self.inner.clone();
        self.inner.runtime.block_on(async move {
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

    pub fn state(&self) -> State {
        *self.inner.state.lock()
    }

    pub fn stats(&self) -> Stats {
        self.inner.counters.snapshot()
    }

    /// Keep `fd` out of the tunnel. Only valid while connected.
    pub fn protect_socket(&self, fd: RawFd) -> Result<()> {
        let protector = self
            .inner
            .active
            .lock()
            .as_ref()
            .map(|a| a.protector.clone());
        match protector {
            Some(p) => p.protect(fd).map_err(Error::from),
            None => Err(Error::InvalidState {
                expected: "connected",
                actual: self.state(),
            }),
        }
    }

    pub fn config(&self) -> &TunnelConfig {
        &self.inner.config
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1
            && self.state() != State::Disconnected
            && let Err(e) = self.stop()
        {
            warn!(error = %e, "stopping tunnel on drop");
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
            let _ = self.events.send(Event::StateChanged { state });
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

    async fn establish(self: &Arc<Self>, source: DeviceSource) -> Result<()> {
        let cfg = &self.config;

        // 1. Device and platform session.
        let (platform, device, packet_sink) = match source {
            DeviceSource::Platform => {
                let events = self.events.clone();
                let notify: crate::platform::Notify = Arc::new(move |e| {
                    let _ = events.send(e);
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
        let ctx = Arc::new(DialContext::new(protector.clone()));
        self.counters.reset();
        let cancel = CancellationToken::new();

        let mut active = Active {
            platform,
            protector,
            cancel: cancel.clone(),
            relay: None,
            held_device: None,
            consumer: None,
            injector: None,
        };

        // 2. Hand the device to its consumer: the relay or an external engine.
        if let Transport::DeviceHandoff(consumer) = &self.transport {
            let Some(device) = device else {
                return Err(Error::Unsupported(
                    "device handoff needs a descriptor-backed device; use start or start_with_fd"
                        .into(),
                ));
            };
            let handle = DeviceHandle::Fd(device_fd(&device));
            consumer
                .attach(handle, &ctx)
                .map_err(|e| Error::Transport(format!("attach device: {e}")))?;
            active.held_device = Some(device);
            active.consumer = Some(consumer.clone());
        } else {
            let io = match (device, packet_sink) {
                (Some(d), _) => {
                    DeviceIo::Tun(tun::AsyncDevice::new(d).map_err(|e| Error::Tun(e.to_string()))?)
                }
                (None, Some(sink)) => {
                    let (pipe, inj) = PacketPipe::new(sink);
                    active.injector = Some(inj);
                    DeviceIo::Pipe(pipe)
                }
                (None, None) => return Err(Error::Internal("no device".into())),
            };
            let relay = Relay {
                device: io,
                mtu: cfg.mtu,
                transport: self.transport.clone(),
                ctx,
                counters: self.counters.clone(),
                cancel: cancel.clone(),
            };
            active.relay = Some(self.watch(tokio::spawn(relay.run()), cancel));
        }

        *self.active.lock() = Some(active);
        Ok(())
    }

    /// Wrap the relay task: if it dies on its own, bring the tunnel down and tell the host.
    fn watch(
        self: &Arc<Self>,
        mut relay: JoinHandle<Result<()>>,
        cancel: CancellationToken,
    ) -> JoinHandle<Result<()>> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let result = relay_task_result((&mut relay).await);
            if cancel.is_cancelled() {
                return result;
            }
            let err = match result {
                Ok(()) => Error::Internal("relay exited unexpectedly".into()),
                Err(e) => e,
            };
            if let Some(inner) = weak.upgrade() {
                error!(error = %err, "relay failed, tearing down");
                let _guard = inner.op_lock.lock().await;
                inner.shutdown(Some(&err)).await;
            }
            Err(err)
        })
    }

    /// Tear the active session down. Caller holds `op_lock`.
    async fn shutdown(&self, cause: Option<&Error>) {
        let Some(active) = self.active.lock().take() else {
            self.set_state(State::Disconnected);
            return;
        };
        self.set_state(State::Disconnecting);
        if let Some(e) = cause {
            let _ = self.events.send(Event::Error {
                kind: e.kind(),
                message: e.to_string(),
            });
        }
        active.cancel.cancel();
        // The relay owns the device; it must be gone before routes are removed. The
        // watcher may be the current task when a relay failure triggered this, so
        // poll for completion instead of awaiting the handle.
        if let Some(relay) = &active.relay {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while !relay.is_finished() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await;
        }
        if let Some(consumer) = &active.consumer {
            consumer.detach();
        }
        drop(active.held_device);
        active.platform.teardown().await;
        self.set_state(State::Disconnected);
        info!("tunnel disconnected");
    }
}

#[cfg(unix)]
fn device_fd(device: &tun::Device) -> RawFd {
    std::os::fd::AsRawFd::as_raw_fd(device)
}

#[cfg(windows)]
fn device_fd(_device: &tun::Device) -> RawFd {
    // Wintun has no descriptor; handoff on Windows arrives with the Windows adapter.
    0
}

fn relay_task_result(r: std::result::Result<Result<()>, tokio::task::JoinError>) -> Result<()> {
    match r {
        Ok(r) => r,
        Err(e) if e.is_cancelled() => Ok(()),
        Err(e) => Err(Error::Internal(format!("relay task panicked: {e}"))),
    }
}
