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
//! The C ABI as a host uses it. Every call goes through the `extern "C"`
//! functions; the device is host-driven (`nettun_start_with_packets`), the
//! transports are in-process fakes, and a small userspace client (`wire`) speaks
//! enough IP, ICMP, UDP and TCP to drive the relay. No TUN device, no privileges,
//! seconds to run: `cargo test -p nettun-ffi --test abi`.
//!
//! `NETTUN_TEST_LOG=debug cargo test ... -- --nocapture` prints nettun's logs when a
//! test fails.

// Tests assert; a failed unwrap is the failure report, and the log sink prints
// to the test's stderr when asked to.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::expect_used,
    clippy::print_stderr
)]

mod fakes;
mod harness;
mod wire;

mod api;
mod dialers;
mod lifecycle;
mod packets;
mod split;
