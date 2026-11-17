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
//! Watches IP Helper route and interface notifications.
//!
//! On every burst of changes the host gets an [`Event::NetworkChanged`] and nettun
//! re-adds any of its routes that disappeared and moves the exclude routes to the
//! new default gateway. The interface notifications also tell us when the adapter
//! itself is removed from the system.

use std::ffi::c_void;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MibAddInstance, MibDeleteInstance, NotifyIpInterfaceChange, NotifyRouteChange2,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

use crate::error::{Error, Result};
use crate::event::Event;
use crate::platform::{Notify, PlatformSignal};

use super::routing::Routing;
use super::sys;

/// Changes arrive in bursts (one callback per route and per interface family);
/// collect them for this long after the first one before acting.
const DEBOUNCE: Duration = Duration::from_millis(300);
/// Our own restores generate notifications; for this long afterwards they do not
/// start a new round. What arrives in that window cannot be told from someone
/// else's change, so the state is checked once more when it closes.
const QUIET: Duration = Duration::from_millis(500);

enum Change {
    Network,
    DeviceLost,
}

/// Shared with the system callbacks through a raw pointer; freed after both
/// notifications are cancelled, which guarantees no callback is still running.
struct Context {
    tx: mpsc::UnboundedSender<Change>,
    luid: u64,
}

unsafe extern "system" fn on_route(
    context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: `context` is the Box<Context> leaked in `start` and outlives the
    // registration (see `Drop for Monitor`).
    let ctx = unsafe { &*context.cast::<Context>() };
    let _ = ctx.tx.send(Change::Network);
}

unsafe extern "system" fn on_interface(
    context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as in `on_route`; `row` is null only for the initial notification,
    // which we do not request, and is checked anyway.
    let ctx = unsafe { &*context.cast::<Context>() };
    // SAFETY: a non-null `row` points at a MIB_IPINTERFACE_ROW the system filled
    // in for the duration of the callback.
    let ours = !row.is_null() && sys::luid_value(unsafe { (*row).InterfaceLuid }) == ctx.luid;
    let change = if kind == MibDeleteInstance && ours {
        Change::DeviceLost
    } else if kind == MibAddInstance || kind == MibDeleteInstance {
        Change::Network
    } else {
        // Parameter changes (metrics, MTU, our own edits) are not network changes.
        return;
    };
    let _ = ctx.tx.send(change);
}

/// Re-add whatever is missing from our routing state, and say so.
fn restore(routing: &Mutex<Routing>) {
    match routing.lock().ensure() {
        Ok(0) => {}
        Ok(n) => warn!(
            restored = n,
            "routing state was missing and has been restored"
        ),
        Err(e) => warn!(error = %e, "could not restore routing state"),
    }
}

pub(crate) struct Monitor {
    task: JoinHandle<()>,
    route_handle: HANDLE,
    interface_handle: HANDLE,
    context: *mut Context,
}

// SAFETY: the raw handles and the context pointer are only dereferenced by the
// system (until cancelled) and by `Drop`, never concurrently from two threads.
unsafe impl Send for Monitor {}

impl Monitor {
    pub fn start(routing: Arc<Mutex<Routing>>, luid: u64, notify: Notify) -> Result<Self> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let context = Box::into_raw(Box::new(Context { tx, luid }));
        let mut route_handle: HANDLE = std::ptr::null_mut();
        let mut interface_handle: HANDLE = std::ptr::null_mut();
        // SAFETY: the callbacks and the context outlive the registrations; both are
        // released in `Drop`, in that order.
        let rc = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route),
                context.cast(),
                false,
                &mut route_handle,
            )
        };
        if rc != NO_ERROR {
            // SAFETY: nothing holds the context yet.
            drop(unsafe { Box::from_raw(context) });
            return Err(Error::Routing(format!(
                "route change notifications: {}",
                sys::os_error(rc)
            )));
        }
        // SAFETY: as above.
        let rc = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface),
                context.cast(),
                false,
                &mut interface_handle,
            )
        };
        if rc != NO_ERROR {
            // SAFETY: cancelling waits for in-flight callbacks, after which the
            // context is unreferenced.
            unsafe {
                CancelMibChangeNotify2(route_handle);
                drop(Box::from_raw(context));
            }
            return Err(Error::Routing(format!(
                "interface change notifications: {}",
                sys::os_error(rc)
            )));
        }

        let task = tokio::spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut lost = matches!(first, Change::DeviceLost);
                // Debounce: swallow the rest of the burst.
                let deadline = tokio::time::Instant::now() + DEBOUNCE;
                loop {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(c)) => lost |= matches!(c, Change::DeviceLost),
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }
                if lost {
                    warn!(luid, "device removed from the system");
                    notify(PlatformSignal::DeviceLost);
                    return;
                }
                debug!("network change observed");
                notify(PlatformSignal::Event(Event::NetworkChanged));
                restore(&routing);
                let quiet = tokio::time::Instant::now() + QUIET;
                let mut seen = false;
                loop {
                    match tokio::time::timeout_at(quiet, rx.recv()).await {
                        Ok(Some(c)) => {
                            seen = true;
                            lost |= matches!(c, Change::DeviceLost);
                        }
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }
                if lost {
                    warn!(luid, "device removed from the system");
                    notify(PlatformSignal::DeviceLost);
                    return;
                }
                // Echoes of our own restore, or a route removed right behind it:
                // either way one more check is cheap, and what it restores comes
                // back as a new burst.
                if seen {
                    restore(&routing);
                }
            }
        });
        Ok(Monitor {
            task,
            route_handle,
            interface_handle,
            context,
        })
    }

    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.task.abort();
        // SAFETY: cancelling blocks until any running callback returns, so the
        // context is unreferenced once both calls complete and can be freed.
        unsafe {
            CancelMibChangeNotify2(self.route_handle);
            CancelMibChangeNotify2(self.interface_handle);
            drop(Box::from_raw(self.context));
        }
    }
}
