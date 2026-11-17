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
//! Where the exclude routes of a running session are recorded, so that a run
//! that dies without teardown can be cleaned up by the next one.
//!
//! The record is acted on by an elevated process (each line names a route to
//! delete), so it must sit where only administrators can write: a value per
//! interface name under `HKLM\SOFTWARE\nettun\routes`, which standard users
//! can read and not change. A file under `%ProgramData%` would not do, since any
//! user may create files and directories there. The key is volatile: it goes at
//! reboot, as the routes it lists do.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_VOLATILE, REG_SZ,
    RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegSetValueExW,
};

use super::sys;
use super::wfp::wide;

const KEY: &str = r"SOFTWARE\nettun\routes";

/// The open key; closed on drop.
struct Key(HKEY);

impl Key {
    /// Open the key, creating it (volatile) when absent. Needs an elevated
    /// process, like everything else the adapter does.
    fn open() -> io::Result<Self> {
        let path = wide(KEY);
        let mut handle: HKEY = ptr::null_mut();
        // SAFETY: `path` is NUL-terminated and `handle` a live local written on
        // success; the optional pointers are null. The 64-bit view is named so a
        // 32-bit host and a 64-bit one share the record.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
                ptr::null(),
                &mut handle,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(sys::os_error(rc));
        }
        Ok(Key(handle))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegCreateKeyExW and is closed exactly once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// The record of `name` (an interface name), if one exists.
pub(crate) fn read(name: &str) -> io::Result<Option<String>> {
    let key = Key::open()?;
    let value = wide(name);
    let mut bytes: u32 = 4096;
    loop {
        let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
        let mut len = u32::try_from(buf.len() * 2).unwrap_or(u32::MAX);
        // SAFETY: `buf` holds `len` writable bytes, `value` is NUL-terminated;
        // the call writes at most `len` bytes and the size it needs into `len`.
        let rc = unsafe {
            RegGetValueW(
                key.0,
                ptr::null(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        match rc {
            ERROR_SUCCESS => {
                buf.truncate(len as usize / 2);
                while buf.last() == Some(&0) {
                    buf.pop();
                }
                return Ok(Some(String::from_utf16_lossy(&buf)));
            }
            ERROR_FILE_NOT_FOUND => return Ok(None),
            ERROR_MORE_DATA => bytes = len,
            rc => return Err(sys::os_error(rc)),
        }
    }
}

/// Replace the record of `name` with `text`.
pub(crate) fn write(name: &str, text: &str) -> io::Result<()> {
    let key = Key::open()?;
    let value = wide(name);
    let data = wide(text);
    let len = u32::try_from(data.len() * 2).map_err(|_| io::Error::other("record too large"))?;
    // SAFETY: `data` is a live, NUL-terminated buffer of `len` bytes.
    let rc = unsafe { RegSetValueExW(key.0, value.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), len) };
    if rc != ERROR_SUCCESS {
        return Err(sys::os_error(rc));
    }
    Ok(())
}

/// Remove the record of `name`; absent is fine.
pub(crate) fn remove(name: &str) -> io::Result<()> {
    let key = Key::open()?;
    let value = wide(name);
    // SAFETY: `value` is NUL-terminated and the key open.
    match unsafe { RegDeleteValueW(key.0, value.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        rc => Err(sys::os_error(rc)),
    }
}
