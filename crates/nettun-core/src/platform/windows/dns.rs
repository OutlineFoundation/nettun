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
//! port 53 only on the device and on loopback, and block it everywhere else, at the
//! ALE connect layers so sockets fail at `connect`/`sendto` with `WSAEACCES` rather
//! than timing out. They live in a dynamic session: the kernel removes them when the
//! session closes, including when the process dies, so a crash cannot leave the
//! host without DNS.

use std::io;
use std::ptr;

use tracing::debug;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_VALUE0, FWPM_ACTION0, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
    FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmProviderAdd0,
    FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::error::{Error, Result};

/// Stable keys so a leftover from a session that was not dynamic (none today) could
/// be found and removed by a later version.
const PROVIDER_KEY: GUID = GUID::from_u128(0x6e65_7474_756e_4f75_746c_696e_6531_0001);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6e65_7474_756e_4f75_746c_696e_6531_0002);
/// `FWP_E_ALREADY_EXISTS`: another nettun session already registered the provider
/// or sublayer; sharing them is fine, each session owns only its filters.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;

fn dns_err(what: &str, code: u32) -> Error {
    let msg = format!("{what}: {}", io::Error::from_raw_os_error(code as i32));
    if code == ERROR_ACCESS_DENIED {
        Error::Permission(msg)
    } else {
        Error::Dns(msg)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn display(name: &mut [u16], description: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: description.as_mut_ptr(),
    }
}

fn condition(field: GUID, value: FWP_CONDITION_VALUE0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

fn u8_value(v: u8) -> FWP_CONDITION_VALUE0 {
    let mut value = FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT8,
        ..Default::default()
    };
    value.Anonymous.uint8 = v;
    value
}

fn u16_value(v: u16) -> FWP_CONDITION_VALUE0 {
    let mut value = FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT16,
        ..Default::default()
    };
    value.Anonymous.uint16 = v;
    value
}

fn u32_value(v: u32) -> FWP_CONDITION_VALUE0 {
    let mut value = FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT32,
        ..Default::default()
    };
    value.Anonymous.uint32 = v;
    value
}

/// 64-bit values are passed by pointer; `slot` must outlive the filter call.
fn u64_value(slot: &mut u64) -> FWP_CONDITION_VALUE0 {
    let mut value = FWP_CONDITION_VALUE0 {
        r#type: FWP_UINT64,
        ..Default::default()
    };
    value.Anonymous.uint64 = slot;
    value
}

fn weight(w: u8) -> FWP_VALUE0 {
    let mut value = FWP_VALUE0 {
        r#type: FWP_UINT8,
        ..Default::default()
    };
    value.Anonymous.uint8 = w;
    value
}

pub(crate) struct DnsFilter {
    engine: HANDLE,
}

// SAFETY: the engine handle is an opaque RPC binding that BFE allows to be used
// from any thread; the session owns it and closes it exactly once.
unsafe impl Send for DnsFilter {}

impl DnsFilter {
    /// Open a dynamic session and install the filters for the device `luid`.
    pub fn apply(luid: u64) -> Result<Self> {
        let mut name = wide("nettun");
        let mut description = wide("nettun DNS leak protection");
        let session = FWPM_SESSION0 {
            displayData: display(&mut name, &mut description),
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: every pointer references a live local; the engine handle is
        // written on success.
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != 0 || engine.is_null() {
            return Err(dns_err("open the filtering engine", rc));
        }
        let this = DnsFilter { engine };
        this.install(luid)?; // on failure Drop closes the session, which removes everything
        debug!("dns filters installed");
        Ok(this)
    }

    fn install(&self, luid: u64) -> Result<()> {
        // SAFETY: the engine handle is open; a failed transaction is aborted.
        let rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if rc != 0 {
            return Err(dns_err("begin filter transaction", rc));
        }
        let result = self.install_in_transaction(luid);
        // SAFETY: as above.
        let rc = unsafe {
            match result {
                Ok(()) => FwpmTransactionCommit0(self.engine),
                Err(_) => FwpmTransactionAbort0(self.engine),
            }
        };
        result?;
        if rc != 0 {
            return Err(dns_err("commit filter transaction", rc));
        }
        Ok(())
    }

    fn install_in_transaction(&self, luid: u64) -> Result<()> {
        let mut name = wide("nettun");
        let mut description = wide("nettun tunnel");
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER_KEY,
            displayData: display(&mut name, &mut description),
            ..Default::default()
        };
        // SAFETY: the struct and the strings it points to are live locals.
        match unsafe { FwpmProviderAdd0(self.engine, &provider, ptr::null_mut()) } {
            0 | FWP_E_ALREADY_EXISTS => {}
            rc => return Err(dns_err("add filter provider", rc)),
        }

        let mut provider_key = PROVIDER_KEY;
        let mut name = wide("nettun DNS");
        let mut description = wide("DNS only through the tunnel device");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: display(&mut name, &mut description),
            providerKey: &mut provider_key,
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: as above.
        match unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()) } {
            0 | FWP_E_ALREADY_EXISTS => {}
            rc => return Err(dns_err("add filter sublayer", rc)),
        }

        let mut luid_slot = luid;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            for proto in [IPPROTO_UDP, IPPROTO_TCP] {
                let port = condition(FWPM_CONDITION_IP_REMOTE_PORT, u16_value(DNS_PORT));
                let protocol = condition(FWPM_CONDITION_IP_PROTOCOL, u8_value(proto));
                let device =
                    condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, u64_value(&mut luid_slot));
                let mut loopback = condition(
                    FWPM_CONDITION_FLAGS,
                    u32_value(FWP_CONDITION_FLAG_IS_LOOPBACK),
                );
                loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;

                self.add_filter(
                    layer,
                    "nettun: permit DNS on the tunnel device",
                    &mut [protocol, port, device],
                    FWP_ACTION_PERMIT,
                    15,
                )?;
                self.add_filter(
                    layer,
                    "nettun: permit DNS to loopback",
                    &mut [protocol, port, loopback],
                    FWP_ACTION_PERMIT,
                    15,
                )?;
                self.add_filter(
                    layer,
                    "nettun: block DNS elsewhere",
                    &mut [protocol, port],
                    FWP_ACTION_BLOCK,
                    0,
                )?;
            }
        }
        Ok(())
    }

    fn add_filter(
        &self,
        layer: GUID,
        name: &str,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: u32,
        weight_level: u8,
    ) -> Result<()> {
        let mut provider_key = PROVIDER_KEY;
        let mut name_w = wide(name);
        let mut description = wide("");
        let filter = FWPM_FILTER0 {
            displayData: display(&mut name_w, &mut description),
            providerKey: &mut provider_key,
            layerKey: layer,
            subLayerKey: SUBLAYER_KEY,
            weight: weight(weight_level),
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0u64;
        // SAFETY: the filter and everything it points to (strings, conditions, the
        // u64 slot) are live for the duration of the call; BFE copies them.
        let rc = unsafe { FwpmFilterAdd0(self.engine, &filter, ptr::null_mut(), &mut id) };
        if rc != 0 {
            return Err(dns_err(&format!("add filter '{name}'"), rc));
        }
        Ok(())
    }
}

impl Drop for DnsFilter {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed exactly once; closing a dynamic
        // session removes every object it added.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// Drop the DNS client's cache, so names resolved before the session do not keep
/// their old answers (and the physical resolver's answers do not survive the
/// session). `DnsFlushResolverCache` is exported by `dnsapi.dll` without a header,
/// which is why it is looked up at runtime; `ipconfig /flushdns` calls the same.
pub(crate) fn flush_resolver_cache() -> io::Result<()> {
    let lib = wide("dnsapi.dll");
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
    Ok(())
}
