# AGENTS.md

Guidance for AI coding agents and new contributors working in this repository.

## What this is

`nettun` is transport-agnostic VPN tunnel plumbing written in Rust with a C ABI. It
owns the TUN device, routes, DNS, socket protection and a userspace TCP/IP relay. It
does **not** implement any VPN protocol: packets leaving the device go to a
`Transport`, which is code supplied by the host in one of three shapes (`Dialers`,
`Packets`, `DeviceHandoff`; see `crates/nettun-core/src/transport/mod.rs`). The
built-in SOCKS5 client is one `Dialers` implementation and exists for testing. The first consumer is the Outline client, where it replaces per-platform
tunnel code; the library itself stays neutral and must never depend on Outline.

Terminology follows the Outline SDK: a *transport* dials streams and listens for
packets (`StreamDialer::dial_stream`, `PacketListener::listen_packet`, `StreamConn`,
`PacketConn`). Do not reintroduce "upstream", "backend" or "outbound". Transports are
never configuration: `TunnelConfig` describes the device only.

## Layout

- `crates/nettun-core`: the library. `tunnel.rs` is the engine (sync API over an
  internal tokio runtime, three start modes), `device.rs` the device as a packet
  stream (TUN or host-driven pipe), `netstack.rs` the relay (ipstack for dialers, a
  raw pump for packets), `transport/` the traits and the SOCKS5 implementation,
  `platform/` one module per OS behind `cfg`, selected in `platform/mod.rs`.
- `crates/nettun-ffi`: the C ABI. `cdylib` + `staticlib`, JSON in, JSON out, one event
  callback, and `nettun_transport`, a function table with one field set per shape
  (`src/transport.rs` adapts it to the core traits, with socket handoff and blocking
  callback mechanisms). `include/nettun.h` is generated, never hand-edited.
- `crates/nettun-cli`: `nettun` binary used by the VM test and for manual runs.
- `flake.nix`: dev shell, the `nettun` package, and the `e2e` NixOS VM test.

## Commands

Everything runs inside `nix develop` (or direnv with the provided `.envrc`).

- Build: `cargo build --workspace`
- Unit tests: `cargo test --workspace`
- Lint, must be clean: `cargo clippy --workspace --all-targets -- -D warnings`
- Format: `cargo fmt --all`
- Cross checks: `cargo check -p nettun-ffi --target aarch64-linux-android` and
  `--target x86_64-pc-windows-gnu`
- Regenerate the header after any change to `nettun-ffi`:
  `cbindgen --config cbindgen.toml --crate nettun-ffi --output crates/nettun-ffi/include/nettun.h`
- End-to-end test in QEMU: `nix build .#checks.x86_64-linux.e2e -L`

## Hard rules

- **Never start a tunnel on the host.** It captures all traffic of the machine, and a
  process that dies without teardown leaves policy rules and an IPv6 blackhole behind.
  This has taken a developer machine offline once. Every end-to-end or manual test
  runs inside the NixOS VM test (`checks.e2e`), which has its own client and server
  VMs and a SOCKS proxy running as a bypass uid. Extend `testScript` in `flake.nix`
  instead of writing shell scripts that touch the host.
- Keep the C ABI stable and minimal: strings and JSON only, no structs across the
  boundary, every fallible call returns `nettun_error_code`, panics are caught.
- Platform code lives only under `platform/<os>/`. The engine, relay and transports
  must compile on every target without `cfg` branches.
- The Linux adapter owns rule priorities `rule_priority` and `rule_priority - 1` and
  routing table `routing_table`; startup purges anything found there.
- Dependencies must be permissively licensed (Apache-2.0, MIT, BSD). No GPL, which
  rules out copying from GPL-licensed VPN clients: read them for reference only.
- Every Rust source file starts with the Outline Apache-2.0 header (copy it from an
  existing file). Commit messages use conventional commits with the crate or module as
  scope: `feat(linux): ...`, `fix(socks5): ...`, `docs(ffi): ...`.

## Platform status

| Platform | Device | Routes / DNS | Socket protection | State |
|---|---|---|---|---|
| Linux | `/dev/net/tun` via `tun` | rtnetlink policy rules, `resolvectl` | `SO_MARK` + uid bypass | working, VM-tested |
| Android, macOS | host fd via `start_with_fd` | host | host callback | compiles, untested |
| iOS | host packets via `start_with_packets` | host | host callback | compiles, untested |
| Windows | – | – | – | stub, `Unsupported` |

Transport shapes: `Dialers` is exercised by the VM test through SOCKS5. `Packets` and
`DeviceHandoff` compile and are wired through the C ABI but have no VM test yet; add
a loopback implementation to `testScript` before relying on them.

Known shortcuts to replace: DNS uses the `resolvectl` binary instead of D-Bus and
has no `/etc/resolv.conf` fallback; no network-change monitoring; ICMP is dropped.

## Roadmap

1. VM tests for the `Packets` and `DeviceHandoff` shapes (loopback transports).
2. Android sample app exercising `start_with_fd`, the protect callback and a
   Kotlin-side dialer.
3. Windows adapter on Wintun with IP Helper routing and DNS.
4. UniFFI bindings for Kotlin and Swift on top of `nettun-core`.
5. Outline integration: the Go SDK as an in-process `Dialers` transport through the
   blocking-callback mechanism, or via `mobileproxy` and the SOCKS5 transport.
