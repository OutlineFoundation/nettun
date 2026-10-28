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
//! The Windows Filtering Platform calls shared by the DNS filter and the kill
//! switch: an engine session, transactions, providers, sublayers, filters built
//! from typed conditions, and removal of everything a provider owns.

use std::ffi::c_void;
use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK,
    FWP_CONDITION_VALUE0, FWP_DATA_TYPE, FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_VALUE0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER0, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0,
    FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0,
    FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::core::GUID;

use crate::error::{Error, Result};

/// `FWP_E_ALREADY_EXISTS`: another nettun session registered the object; sharing
/// it is fine, each session owns only its filters.
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

pub(crate) fn wfp_err(what: &str, code: u32) -> Error {
    let msg = format!(
        "{what}: {}",
        io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
    );
    if code == ERROR_ACCESS_DENIED {
        Error::Permission(msg)
    } else {
        Error::Dns(msg)
    }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn display(name: &mut [u16], description: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: description.as_mut_ptr(),
    }
}

pub(crate) type Condition = FWPM_FILTER_CONDITION0;

fn condition(field: GUID, value: FWP_CONDITION_VALUE0) -> Condition {
    Condition {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

fn typed(kind: FWP_DATA_TYPE) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: kind,
        ..Default::default()
    }
}

pub(crate) fn protocol_is(proto: u8) -> Condition {
    let mut value = typed(FWP_UINT8);
    value.Anonymous.uint8 = proto;
    condition(FWPM_CONDITION_IP_PROTOCOL, value)
}

pub(crate) fn remote_port_is(port: u16) -> Condition {
    let mut value = typed(FWP_UINT16);
    value.Anonymous.uint16 = port;
    condition(FWPM_CONDITION_IP_REMOTE_PORT, value)
}

pub(crate) fn local_port_is(port: u16) -> Condition {
    let mut value = typed(FWP_UINT16);
    value.Anonymous.uint16 = port;
    condition(FWPM_CONDITION_IP_LOCAL_PORT, value)
}

/// 64-bit values are passed by pointer; `slot` must outlive the filter call.
pub(crate) fn local_interface_is(slot: &mut u64) -> Condition {
    let mut value = typed(FWP_UINT64);
    value.Anonymous.uint64 = slot;
    condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, value)
}

pub(crate) fn is_loopback() -> Condition {
    let mut value = typed(FWP_UINT32);
    value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    let mut c = condition(FWPM_CONDITION_FLAGS, value);
    c.matchType = FWP_MATCH_FLAGS_ALL_SET;
    c
}

/// The identity WFP gives an executable; `FWPM_CONDITION_ALE_APP_ID` matches it.
pub(crate) struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    /// The executable of the current process: the host that embeds nettun.
    pub fn current_process() -> Result<Self> {
        let mut path = vec![0u16; 32768];
        let len = u32::try_from(path.len()).unwrap_or(u32::MAX);
        // SAFETY: `path` is a live buffer of the stated length; NULL means this
        // process's executable.
        let n = unsafe { GetModuleFileNameW(ptr::null_mut(), path.as_mut_ptr(), len) };
        if n == 0 || n as usize >= path.len() {
            return Err(Error::Internal(format!(
                "executable path: {}",
                io::Error::last_os_error()
            )));
        }
        path.truncate(n as usize + 1);
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `path` is NUL-terminated; on success BFE allocates the blob, freed
        // in Drop.
        let rc = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) };
        if rc != 0 || blob.is_null() {
            return Err(wfp_err("app id of this executable", rc));
        }
        Ok(AppId(blob))
    }

    pub fn is(&self) -> Condition {
        let mut value = typed(FWP_BYTE_BLOB_TYPE);
        value.Anonymous.byteBlob = self.0;
        condition(FWPM_CONDITION_ALE_APP_ID, value)
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: the blob came from FwpmGetAppIdFromFileName0 and is freed once.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast::<*mut c_void>()) }
    }
}

/// An open session with the filtering engine. A dynamic session's objects vanish
/// when it closes (including when the process dies); a persistent session's stay
/// until removed explicitly.
pub(crate) struct Engine {
    handle: HANDLE,
}

// SAFETY: the engine handle is an opaque RPC binding that BFE allows to be used
// from any thread; the owner closes it exactly once.
unsafe impl Send for Engine {}

impl Engine {
    pub fn open(dynamic: bool) -> Result<Self> {
        let mut name = wide("nettun");
        let mut description = wide("nettun tunnel");
        let session = FWPM_SESSION0 {
            displayData: display(&mut name, &mut description),
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            ..Default::default()
        };
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: every pointer references a live local; the handle is written on
        // success.
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        };
        if rc != 0 || handle.is_null() {
            return Err(wfp_err("open the filtering engine", rc));
        }
        Ok(Engine { handle })
    }

    /// Run `f` inside a transaction: all of its changes land, or none.
    pub fn transaction<R>(&self, f: impl FnOnce(&Engine) -> Result<R>) -> Result<R> {
        // SAFETY: the handle is open; a failed transaction is aborted.
        let rc = unsafe { FwpmTransactionBegin0(self.handle, 0) };
        if rc != 0 {
            return Err(wfp_err("begin filter transaction", rc));
        }
        let result = f(self);
        // SAFETY: as above.
        let rc = unsafe {
            match &result {
                Ok(_) => FwpmTransactionCommit0(self.handle),
                Err(_) => FwpmTransactionAbort0(self.handle),
            }
        };
        let value = result?;
        if rc != 0 {
            return Err(wfp_err("commit filter transaction", rc));
        }
        Ok(value)
    }

    pub fn add_provider(&self, key: GUID, name: &str) -> Result<()> {
        let mut name = wide(name);
        let mut description = wide("nettun tunnel");
        let provider = FWPM_PROVIDER0 {
            providerKey: key,
            displayData: display(&mut name, &mut description),
            ..Default::default()
        };
        // SAFETY: the struct and the strings it points to are live locals.
        match unsafe { FwpmProviderAdd0(self.handle, &provider, ptr::null_mut()) } {
            0 | FWP_E_ALREADY_EXISTS => Ok(()),
            rc => Err(wfp_err("add filter provider", rc)),
        }
    }

    pub fn add_sublayer(&self, key: GUID, provider: GUID, name: &str, weight: u16) -> Result<()> {
        let mut provider_key = provider;
        let mut name = wide(name);
        let mut description = wide("nettun tunnel");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: display(&mut name, &mut description),
            providerKey: &mut provider_key,
            weight,
            ..Default::default()
        };
        // SAFETY: as above.
        match unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, ptr::null_mut()) } {
            0 | FWP_E_ALREADY_EXISTS => Ok(()),
            rc => Err(wfp_err("add filter sublayer", rc)),
        }
    }

    /// Add one filter. `weight` is 0..=15, higher wins within the sublayer.
    #[allow(clippy::too_many_arguments)]
    pub fn add_filter(
        &self,
        provider: GUID,
        sublayer: GUID,
        layer: GUID,
        name: &str,
        conditions: &mut [Condition],
        action: FWP_ACTION_TYPE,
        weight_level: u8,
    ) -> Result<()> {
        let mut provider_key = provider;
        let mut name_w = wide(name);
        let mut description = wide("");
        let mut weight = FWP_VALUE0 {
            r#type: FWP_UINT8,
            ..Default::default()
        };
        weight.Anonymous.uint8 = weight_level;
        let filter = FWPM_FILTER0 {
            displayData: display(&mut name_w, &mut description),
            providerKey: &mut provider_key,
            layerKey: layer,
            subLayerKey: sublayer,
            weight,
            numFilterConditions: u32::try_from(conditions.len()).unwrap_or(u32::MAX),
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0u64;
        // SAFETY: the filter and everything it points to (strings, conditions, the
        // values behind pointer-typed conditions) are live for the call; BFE copies
        // them.
        let rc = unsafe { FwpmFilterAdd0(self.handle, &filter, ptr::null_mut(), &mut id) };
        if rc != 0 {
            return Err(wfp_err(&format!("add filter '{name}'"), rc));
        }
        Ok(())
    }

    /// Delete every filter `provider` owns in `layers`, then its sublayer and the
    /// provider itself (both best effort: they may be shared or already gone).
    /// Returns how many filters went.
    pub fn remove_provider(
        &self,
        provider: GUID,
        sublayer: GUID,
        layers: &[GUID],
    ) -> Result<usize> {
        let mut removed = 0usize;
        for layer in layers {
            let mut provider_key = provider;
            let template = FWPM_FILTER_ENUM_TEMPLATE0 {
                providerKey: &mut provider_key,
                layerKey: *layer,
                enumType: FWP_FILTER_ENUM_OVERLAPPING,
                actionMask: 0xFFFF_FFFF,
                ..Default::default()
            };
            let mut enum_handle: HANDLE = ptr::null_mut();
            // SAFETY: the template is a live local; the handle is destroyed below.
            let rc =
                unsafe { FwpmFilterCreateEnumHandle0(self.handle, &template, &mut enum_handle) };
            if rc != 0 {
                return Err(wfp_err("enumerate filters", rc));
            }
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
                let mut count = 0u32;
                // SAFETY: BFE allocates `entries`, freed below with FwpmFreeMemory0.
                let rc = unsafe {
                    FwpmFilterEnum0(self.handle, enum_handle, 64, &mut entries, &mut count)
                };
                if rc != 0 {
                    // SAFETY: the enum handle is valid until destroyed.
                    unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
                    return Err(wfp_err("enumerate filters", rc));
                }
                if count == 0 {
                    break;
                }
                // SAFETY: `entries` holds `count` valid pointers.
                let ids: Vec<u64> = unsafe { std::slice::from_raw_parts(entries, count as usize) }
                    .iter()
                    .map(|f| unsafe { (**f).filterId })
                    .collect();
                // SAFETY: freeing what FwpmFilterEnum0 allocated, once.
                unsafe { FwpmFreeMemory0((&raw mut entries).cast()) };
                for id in ids {
                    // SAFETY: a filter id from the enumeration above.
                    if unsafe { FwpmFilterDeleteById0(self.handle, id) } == 0 {
                        removed += 1;
                    }
                }
            }
            // SAFETY: as above.
            unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
        }
        // SAFETY: keys are live locals; failures (shared or absent) are tolerated.
        unsafe {
            FwpmSubLayerDeleteByKey0(self.handle, &sublayer);
            FwpmProviderDeleteByKey0(self.handle, &provider);
        }
        Ok(removed)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed exactly once.
        unsafe { FwpmEngineClose0(self.handle) };
    }
}
