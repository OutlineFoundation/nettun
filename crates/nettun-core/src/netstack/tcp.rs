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
//! One TCP flow: dial through the chosen dialer, copy each direction on its own
//! so half-closes are passed on, and close the device side with the care ipstack
//! needs (see [`close_device_side`]).

use std::net::SocketAddr;
use std::sync::Arc;

use ipstack::IpStackTcpStream;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace};

use super::counters::{Counted, SessionGuard};
use super::{CLOSE_POLL, GRACEFUL_CLOSE};
use crate::stats::Counters;
use crate::transport::{Destination, DialContext, StreamDialer};

pub(super) async fn relay_tcp(
    mut local: IpStackTcpStream,
    dialer: Arc<dyn StreamDialer>,
    target: Destination,
    ctx: Arc<DialContext>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
) {
    let _guard = SessionGuard::new(counters.clone());
    let dst = local.peer_addr();
    let remote = tokio::select! {
        () = cancel.cancelled() => {
            close_device_side(&mut local, dst).await;
            return;
        }
        r = dialer.dial_stream(&ctx, target) => match r {
            Ok(r) => r,
            Err(e) => {
                debug!(%dst, error = %e, "stream dial failed");
                close_device_side(&mut local, dst).await;
                return;
            }
        },
    };
    let remote = Counted {
        inner: remote,
        counters,
    };
    // Each direction is copied on its own so that a half-close is passed on as
    // soon as one side finishes: the host's EOF becomes a FIN to the device (see
    // `close_device_side`), the device's FIN a shutdown of the host stream. The
    // halves are declared device first so that, dropped in reverse order below,
    // the host connection closes first: a blocking host read only returns once
    // its connection is closed.
    let (mut device_rd, mut device_wr) = tokio::io::split(local);
    let (mut host_rd, mut host_wr) = tokio::io::split(remote);
    let device_to_host = async {
        let r = tokio::io::copy(&mut device_rd, &mut host_wr).await;
        let _ = host_wr.shutdown().await;
        r
    };
    let host_to_device = async {
        let r = tokio::io::copy(&mut host_rd, &mut device_wr).await;
        close_device_side(&mut device_wr, dst).await;
        r
    };
    tokio::select! {
        () = cancel.cancelled() => {
            // Torn down: no graceful close, the device is going away.
            trace!(%dst, "tcp relay cancelled");
        }
        (to_host, to_device) = async { tokio::join!(device_to_host, host_to_device) } => {
            if let Err(e) = to_host.and(to_device) {
                trace!(%dst, error = %e, "tcp relay ended with error");
            }
        }
    }
}

/// Send the FIN to the device and wait for the close to complete, for at most
/// [`GRACEFUL_CLOSE`].
///
/// ipstack sends the FIN from `poll_shutdown` only while the connection is
/// established with nothing in flight, and it does not wake a pending shutdown
/// when either changes afterwards: the device's ACK of the last data arriving
/// after the host closed, or a handshake completing after the dial behind it
/// failed. One `shutdown()` call would then park until the bound expires and the
/// device would be left with a half-open connection, so the call is repeated at
/// short intervals; each repetition polls the state again.
pub(super) async fn close_device_side<W: AsyncWrite + Unpin>(device: &mut W, dst: SocketAddr) {
    let deadline = tokio::time::Instant::now() + GRACEFUL_CLOSE;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            trace!(%dst, "device side did not close in time");
            return;
        }
        if tokio::time::timeout(left.min(CLOSE_POLL), device.shutdown())
            .await
            .is_ok()
        {
            return;
        }
    }
}
