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

//! Smoke test for the Windows VM harness (`scripts/windows/vm.sh`): proves that the
//! VM runs as administrator and that `wintun.dll` can create and remove an adapter.
//! Prints `adapter: <luid>` on success. Not a tunnel; no routes are touched.

// A smoke test prints its evidence.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(windows)]
fn main() {
    use tun::AbstractDeviceExt;
    let mut cfg = tun::Configuration::default();
    cfg.tun_name("nettun-smoke")
        .address((10, 85, 99, 2))
        .netmask((255, 255, 255, 0))
        .mtu(1500)
        .up();
    match tun::create(&cfg) {
        Ok(dev) => {
            println!("adapter: {}", dev.tun_luid());
            std::thread::sleep(std::time::Duration::from_secs(2));
            drop(dev);
            println!("removed");
        }
        Err(e) => {
            eprintln!("create failed: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("nettun-winsmoke only does something on Windows");
}
