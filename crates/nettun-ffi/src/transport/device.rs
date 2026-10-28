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
//! Device handoff: the host's engine receives the device descriptor and drives it;
//! nettun keeps routes, DNS and protection.

use std::io;

use nettun_core::transport::{DeviceConsumer, DeviceHandle, DialContext};

use super::Vt;

pub(super) struct FfiConsumer {
    pub(super) vt: Vt,
}

impl DeviceConsumer for FfiConsumer {
    fn attach(&self, device: DeviceHandle, _ctx: &DialContext) -> io::Result<()> {
        let f = self.vt.0.attach_device.expect("checked at build");
        #[allow(irrefutable_let_patterns)] // other handle kinds may appear per platform
        let DeviceHandle::Fd(fd) = device else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "device handle kind not supported by the C ABI",
            ));
        };
        // `RawFd` is an i32 on Unix and a u64 socket handle on Windows.
        #[allow(clippy::cast_lossless, clippy::cast_possible_wrap)]
        let fd = fd as i64;
        // SAFETY: host contract.
        let rc = unsafe { f(self.vt.ud(), fd) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "host attach_device returned {rc}"
            )))
        }
    }

    fn detach(&self) {
        if let Some(f) = self.vt.0.detach_device {
            // SAFETY: host contract.
            unsafe { f(self.vt.ud()) };
        }
    }
}
