---
title: Development
sidebar_position: 10
---

Everything runs inside `nix develop` (or direnv with the provided `.envrc`), which
provides the Rust toolchain with every cross target, cbindgen, cargo-ndk, the
Android SDK, the Windows cross linker, Node and the linters. `AGENTS.md` in the
repository is the authoritative guide for contributors and coding agents; this
page is its summary.

## The one rule

**Never start a tunnel on the host.** It captures all traffic of the machine, and
a process that dies without teardown leaves policy rules and an IPv6 blackhole
behind. Every end-to-end or manual test runs inside the NixOS VM test, which has
its own client and server VMs, or in the Windows VM harness, or in the Android
emulator.

## Commands

`Taskfile.yml` at the repository root names each of these (`task --list`, then
`task lint`, `task test`, `task e2e`, `task docs:start`, ...). The underlying
commands:

| What | Command |
|---|---|
| Build | `cargo build --workspace` |
| Unit and ABI tests | `cargo test --workspace` (the ABI suite alone: `cargo test -p nettun-ffi --test abi`) |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings`, also for the Android and Windows targets |
| Format | `cargo fmt --all` |
| Everything static, sandboxed | `nix build .#checks.x86_64-linux.lint -L` |
| The C header | `cbindgen --config cbindgen.toml --crate nettun-ffi --output crates/nettun-ffi/include/nettun.h` |
| End-to-end in QEMU | `nix build .#checks.x86_64-linux.e2e -L` (39 subtests) |
| Windows end-to-end | `scripts/windows/test.sh` (needs a Windows ISO once) |
| Android sample | `examples/android/run-emulator.sh` |
| This site | `cd docs && npm install && npm start`; `nix build .#docs` |

## The lint policy

The workspace denies `unwrap`, `panic`, `todo`, `unimplemented`, `dbg!` and
undocumented `unsafe` blocks, warns on clippy's pedantic group and on missing
documentation, and every allowed lint carries its reason in `Cargo.toml`. Clippy
runs for Linux, Android, Windows, macOS and iOS (type-checking only for the
cross targets). A script checks the licence header of every Rust file, cargo-deny
enforces permissive licences and crates.io-only sources, and the generated header
is diffed against cbindgen's output. All of it is one flake check.

## Tests

- **ABI tests** (`crates/nettun-ffi/tests/abi`): the C ABI in-process with fake
  transports and a userspace client, seconds, no privileges. New ABI behaviour goes
  here first.
- **The VM test** (`nix/vm-test`): a client VM, a server VM with a web server, a
  WireGuard peer, an SSH server, the UDP tunnel server and a Shadowsocks server, a
  SOCKS proxy on a bypass uid. It proves bring-up, traffic, clean stop, crash
  recovery, split tunneling, IPv6, the monitor, reconnection, the kill switch, DNS
  with and without resolved, every transport shape through the C ABI, the Go and JS
  bindings, the Outline SDK example and the desktop backend's protocols.
- **The Windows harness** (`scripts/windows`): an unattended Windows VM driven over
  SSH, six sessions proving routes, DNS filtering, the kill switch surviving a
  crash, the C consumer and the desktop backend.
- **The Android emulator scripts** for the sample app and the Capacitor plugin.
- **The configuration fixture**, checked by Rust, Go, TypeScript and Kotlin.

## Continuous integration

`.github/workflows/ci.yml` runs the flake checks (lint, Android builds, the VM
test with KVM), a Windows cross-link, native build and tests on Linux, macOS and
Windows runners, and this site's build. Actions are pinned by commit; the workflow
itself is linted by actionlint and zizmor in a flake check.

## Conventions

Conventional commits with the crate or module as scope (`feat(linux): ...`,
`fix(socks5): ...`). Every Rust file starts with the Outline Apache-2.0 header.
Dependencies are permissively licensed only. Platform code lives only under
`platform/<os>/`. The C ABI stays stable and minimal. A change to a platform
adapter updates its [system-effects page](system-effects/index.md) in the same
commit.
