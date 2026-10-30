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
//! DNS leak protection with the Windows Filtering Platform.
//!
//! Routing does not decide where DNS queries go: the DNS client service queries the
//! servers of several interfaces in parallel and takes the first answer, so the
//! physical interface's resolver would still see every name. These filters permit
//! port 53 only on the device, on loopback, and from the process embedding nettun
//! (whose transport may resolve its own server's name after the session is up), and
//! block it everywhere else, at the ALE connect layers so sockets fail at
//! `connect`/`sendto` with `WSAEACCES` rather than timing out. They live in a dynamic session: the kernel removes them when the
//! session closes, including when the process dies, so a crash cannot leave the
//! host without DNS.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use tracing::debug;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::core::GUID;

use crate::error::Result;

use super::sys;
use super::wfp::{self, AppId, Engine};

/// Stable keys so a leftover from a session that was not dynamic (none today) could
/// be found and removed by a later version.
const PROVIDER_KEY: GUID = GUID::from_u128(0x6e65_7474_756e_4f75_746c_696e_6531_0001);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6e65_7474_756e_4f75_746c_696e_6531_0002);
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;

pub(crate) struct DnsFilter {
    _engine: Engine,
}

impl DnsFilter {
    /// Open a dynamic session and install the filters for the device `luid`.
    pub fn apply(luid: u64) -> Result<Self> {
        let engine = Engine::open(true)?;
        let app = AppId::current_process()?;
        // On failure the session closes with the engine, which removes everything.
        engine.transaction(|e| {
            e.add_provider(PROVIDER_KEY, "nettun")?;
            e.add_sublayer(SUBLAYER_KEY, PROVIDER_KEY, "nettun DNS", u16::MAX)?;
            let mut luid_slot = luid;
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                    let (p, port) = (wfp::protocol_is(proto), wfp::remote_port_is(DNS_PORT));
                    let device = wfp::local_interface_is(&mut luid_slot);
                    e.add_filter(
                        PROVIDER_KEY,
                        SUBLAYER_KEY,
                        layer,
                        "nettun: permit DNS on the tunnel device",
                        &mut [p, port, device],
                        FWP_ACTION_PERMIT,
                        15,
                    )?;
                    e.add_filter(
                        PROVIDER_KEY,
                        SUBLAYER_KEY,
                        layer,
                        "nettun: permit DNS to loopback",
                        &mut [p, port, wfp::is_loopback()],
                        FWP_ACTION_PERMIT,
                        15,
                    )?;
                    e.add_filter(
                        PROVIDER_KEY,
                        SUBLAYER_KEY,
                        layer,
                        "nettun: permit DNS from this process",
                        &mut [p, port, app.is()],
                        FWP_ACTION_PERMIT,
                        15,
                    )?;
                    e.add_filter(
                        PROVIDER_KEY,
                        SUBLAYER_KEY,
                        layer,
                        "nettun: block DNS elsewhere",
                        &mut [p, port],
                        FWP_ACTION_BLOCK,
                        0,
                    )?;
                }
            }
            Ok(())
        })?;
        debug!("dns filters installed");
        Ok(DnsFilter { _engine: engine })
    }
}

/// Drop the DNS client's cache, so names resolved before the session do not keep
/// their old answers (and the physical resolver's answers do not survive the
/// session). `DnsFlushResolverCache` is exported by `dnsapi.dll` without a header,
/// which is why it is looked up at runtime; `ipconfig /flushdns` calls the same.
pub(crate) fn flush_resolver_cache() -> io::Result<()> {
    let lib = wfp::wide("dnsapi.dll");
    // SAFETY: a NUL-terminated wide string; the module stays loaded, it is a
    // system library in use by every process that resolves names.
    let module = unsafe { LoadLibraryW(lib.as_ptr()) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a NUL-terminated ASCII name.
    let proc_ = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) };
    let Some(proc_) = proc_ else {
        return Err(io::Error::other(
            "DnsFlushResolverCache not exported by dnsapi.dll",
        ));
    };
    // SAFETY: the export takes no arguments and returns a BOOL; only the return
    // type differs from FARPROC's declared signature, both are machine words.
    let flush: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(proc_) };
    // SAFETY: calling a system function with the documented (if unofficial) signature.
    if unsafe { flush() } == 0 {
        return Err(io::Error::other("DnsFlushResolverCache failed"));
    }
    let _ = ptr::null::<u8>();
    Ok(())
}

/// The DNS servers of the physical interfaces carrying the default routes, IPv4
/// and IPv6: what the system resolved with before the session, for
/// `split.direct_upstream: "system"`. Loopback and unspecified entries are
/// dropped. Empty when no physical default route exists.
pub(crate) fn system_servers(tun_luid: u64) -> io::Result<Vec<IpAddr>> {
    let mut indexes = Vec::new();
    for family in [AF_INET, AF_INET6] {
        if let Some(route) = sys::default_route(family, tun_luid)? {
            indexes.push(route.index);
        }
    }
    if indexes.is_empty() {
        return Ok(Vec::new());
    }
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.resize(
            usize::try_from(size).map_err(|_| io::Error::other("adapter table too large"))?,
            0,
        );
        // SAFETY: `buf` holds `size` writable bytes; on overflow the call writes the
        // size it needs and we retry with it.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut size,
            )
        };
        match rc {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => {}
            code => return Err(sys::os_error(code)),
        }
    }
    let mut out: Vec<IpAddr> = Vec::new();
    // SAFETY: the buffer holds the linked list of adapters the system just wrote,
    // and every pointer followed below is one it set within the call's contract.
    unsafe {
        let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let a = &*adapter;
            let v4_index = a.Anonymous1.Anonymous.IfIndex;
            if indexes.contains(&v4_index) || indexes.contains(&a.Ipv6IfIndex) {
                let mut server = a.FirstDnsServerAddress;
                while !server.is_null() {
                    let s = &*server;
                    let sa = s.Address.lpSockaddr;
                    if !sa.is_null() {
                        // The address sits at a fixed offset of each sockaddr
                        // (after family and port, plus the flow label for v6);
                        // read by offset, as the struct pointer is only 2-aligned.
                        let len = usize::try_from(s.Address.iSockaddrLength).unwrap_or(0);
                        let bytes = std::slice::from_raw_parts(sa.cast::<u8>(), len);
                        let ip = match (*sa).sa_family {
                            AF_INET => bytes
                                .get(4..8)
                                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                                .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                            AF_INET6 => bytes
                                .get(8..24)
                                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                                .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
                            _ => None,
                        };
                        if let Some(ip) = ip
                            && !ip.is_loopback()
                            && !ip.is_unspecified()
                            && !out.contains(&ip)
                        {
                            out.push(ip);
                        }
                    }
                    server = s.Next;
                }
            }
            adapter = a.Next;
        }
    }
    Ok(out)
}
