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
//! The kill switch: a persistent Windows Filtering Platform sublayer that blocks
//! every connection, inbound and outbound, except on the device, on loopback,
//! DHCP, `ICMPv6` (neighbour discovery), whatever `windows.kill_switch_allow` lists,
//! and anything the executable embedding nettun does itself, which is how the
//! transport's own sockets get out (WFP cannot see `IP_UNICAST_IF`). That permit
//! is an app id, the path of the executable: it covers every process started from
//! the same file, not only this one.
//!
//! Unlike the DNS filter this session is not dynamic: the filters outlive the
//! process so a crash, or the gap between reconnect attempts, leaks nothing. They
//! are removed on a clean stop, when reconnection is given up, and by the next start
//! without the flag. They do not survive a reboot.

use tracing::{info, warn};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
};
use windows_sys::core::GUID;

use crate::config::{AllowProtocol, TunnelConfig};
use crate::error::{Error, Result};

use super::wfp::{self, AppId, Condition, Engine};

const PROVIDER_KEY: GUID = GUID::from_u128(0x6e65_7474_756e_4f75_746c_696e_6531_0003);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6e65_7474_756e_4f75_746c_696e_6531_0004);
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];
/// (layer, inbound, ipv6), in the order of `LAYERS`.
const LAYER_SHAPES: [(GUID, bool, bool); 4] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, false),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false, true),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, true, false),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, true),
];
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const PERMIT: u8 = 15;

pub(crate) struct KillSwitch {
    engine: Engine,
}

impl KillSwitch {
    /// Install the filters for the device `luid`, replacing any left by an earlier
    /// run, in one transaction so the block never lapses in between.
    pub fn apply(config: &TunnelConfig, luid: u64) -> Result<Self> {
        Self::install(config, luid).map_err(as_routing)
    }

    fn install(config: &TunnelConfig, luid: u64) -> Result<Self> {
        let engine = Engine::open(false)?;
        let app = AppId::current_process()?;
        let allow = &config.windows.kill_switch_allow;
        engine.transaction(|e| {
            let leftover = e.remove_provider(PROVIDER_KEY, SUBLAYER_KEY, &LAYERS)?;
            if leftover > 0 {
                warn!(
                    filters = leftover,
                    "replacing kill switch filters left by a previous run"
                );
            }
            e.add_provider(PROVIDER_KEY, "nettun kill switch")?;
            e.add_sublayer(
                SUBLAYER_KEY,
                PROVIDER_KEY,
                "nettun kill switch",
                u16::MAX - 1,
            )?;
            let mut luid_slot = luid;
            for (layer, inbound, v6) in LAYER_SHAPES {
                let mut permits: Vec<(&str, Vec<Condition>)> = vec![
                    (
                        "nettun: kill switch, permit the tunnel device",
                        vec![wfp::local_interface_is(&mut luid_slot)],
                    ),
                    (
                        "nettun: kill switch, permit loopback",
                        vec![wfp::is_loopback()],
                    ),
                    (
                        "nettun: kill switch, permit this executable",
                        vec![app.is()],
                    ),
                ];
                if v6 {
                    permits.push((
                        "nettun: kill switch, permit ICMPv6",
                        vec![wfp::protocol_is(IPPROTO_ICMPV6)],
                    ));
                    permits.push((
                        "nettun: kill switch, permit DHCPv6",
                        vec![
                            wfp::protocol_is(IPPROTO_UDP),
                            if inbound {
                                wfp::local_port_is(546)
                            } else {
                                wfp::remote_port_is(547)
                            },
                        ],
                    ));
                } else {
                    permits.push((
                        "nettun: kill switch, permit DHCP",
                        vec![
                            wfp::protocol_is(IPPROTO_UDP),
                            if inbound {
                                wfp::local_port_is(68)
                            } else {
                                wfp::remote_port_is(67)
                            },
                        ],
                    ));
                }
                for rule in allow {
                    let proto = match rule.protocol {
                        AllowProtocol::Tcp => IPPROTO_TCP,
                        AllowProtocol::Udp => IPPROTO_UDP,
                    };
                    let port = if inbound {
                        wfp::local_port_is(rule.port)
                    } else {
                        wfp::remote_port_is(rule.port)
                    };
                    permits.push((
                        "nettun: kill switch, permit allowed port",
                        vec![wfp::protocol_is(proto), port],
                    ));
                }
                for (name, mut conditions) in permits {
                    e.add_filter(
                        PROVIDER_KEY,
                        SUBLAYER_KEY,
                        layer,
                        name,
                        &mut conditions,
                        FWP_ACTION_PERMIT,
                        PERMIT,
                    )?;
                }
                e.add_filter(
                    PROVIDER_KEY,
                    SUBLAYER_KEY,
                    layer,
                    "nettun: kill switch, block everything else",
                    &mut [],
                    FWP_ACTION_BLOCK,
                    0,
                )?;
            }
            Ok(())
        })?;
        info!(
            allowed_ports = allow.len(),
            "kill switch installed: off the device only loopback, DHCP, this executable and the allowed ports pass"
        );
        Ok(KillSwitch { engine })
    }

    /// A clean stop: take the filters down.
    pub fn remove(self) -> Result<()> {
        let removed = self
            .engine
            .transaction(|e| e.remove_provider(PROVIDER_KEY, SUBLAYER_KEY, &LAYERS))
            .map_err(as_routing)?;
        info!(filters = removed, "kill switch removed");
        Ok(())
    }

    /// A reconnect: the session closes, the filters stay.
    pub fn keep(self) {
        info!("kill switch stays up while reconnecting");
        drop(self);
    }
}

/// Remove filters a previous run left, with no session object. Returns how many.
pub(crate) fn purge() -> Result<usize> {
    Engine::open(false)
        .and_then(|engine| {
            engine.transaction(|e| e.remove_provider(PROVIDER_KEY, SUBLAYER_KEY, &LAYERS))
        })
        .map_err(as_routing)
}

/// The filtering-engine calls report failures as DNS errors, which is what they
/// are for the DNS filter; here the filters are routing state.
fn as_routing(e: Error) -> Error {
    match e {
        Error::Dns(message) => Error::Routing(message),
        other => other,
    }
}
