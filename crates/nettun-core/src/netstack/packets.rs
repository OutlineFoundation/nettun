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
//! The packets mode: raw IP pumped both ways between the device and the
//! transport, nothing interpreted.

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::device::DeviceIo;
use crate::error::{Error, Result};
use crate::stats::Counters;
use crate::transport::PacketTransport;

/// Raw packet pump: both directions run concurrently in this task, the device
/// split in two halves.
pub(super) async fn run_packets(
    device: DeviceIo,
    mtu: u16,
    transport: Arc<dyn PacketTransport>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
) -> Result<()> {
    let (mut rd, mut wr) = tokio::io::split(device);
    let buf_len = usize::from(mtu) + 64;

    let outbound = {
        let transport = transport.clone();
        let counters = counters.clone();
        async move {
            let mut buf = vec![0u8; buf_len];
            loop {
                let n = rd.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<(), io::Error>(());
                }
                // Counted before it is handed over, so the host never holds a
                // packet the counters do not show yet.
                counters.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                transport.send(&buf[..n]).await?;
            }
        }
    };
    let inbound = async move {
        let mut buf = vec![0u8; buf_len];
        loop {
            let n = transport.recv(&mut buf).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            counters.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            wr.write_all(&buf[..n]).await?;
        }
    };

    tokio::select! {
        () = cancel.cancelled() => Ok(()),
        r = outbound => r.map_err(|e| Error::Transport(format!("packet transport send: {e}"))),
        r = inbound => r.map_err(|e| Error::Transport(format!("packet transport recv: {e}"))),
    }
}
