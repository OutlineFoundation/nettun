---
title: Bindings
sidebar_position: 6
---

`bindings/` holds one thin, idiomatic wrapper per language over the C ABI. The
header is the only contract: no binding has a Rust crate of its own and no binding
adds behaviour the header does not have.

## The common surface

| Surface | Shape |
|---|---|
| `Tunnel` | `new(config, transport, onEvent)`, `start()`, `startWithFd(fd, protect)`, `startWithPackets(onPacket, protect)`, `injectPacket()`, `transportInject()`, `stop()`, `status()`, `protectSocket(fd, destination?)`, `close()` |
| Transports | `Dialers` (dial stream, listen packet), `Packets` (send, inject) or a packet fd, `DeviceHandoff` (attach, detach), and the built-in `Socks5` |
| Events | typed `state_changed`, `error`, `network_changed` |
| Errors | one error type carrying the ABI's `kind` string |

`Dialers` has three mechanisms in the ABI. Where the language owns OS sockets (C,
Swift) it hands descriptors across. Where connections are objects, it implements
callbacks: blocking ones, which cost nettun a thread per connection (the C test),
or non-blocking ones that return `NETTUN_WOULD_BLOCK` and call
`nettun_transport_wake` when ready, which cost only the language's own concurrency.

The status carries `system_resolvers`, for a transport whose server is a name
([why](architecture.md#a-server-given-by-name)). The Go binding wraps them as
`Tunnel.Resolver()`.

## Status

| Binding | Shape | Tested |
|---|---|---|
| `go/` | cgo module (path `nettun`, consumed via `replace`); transports as structs of functions, non-blocking dialers | Linux VM, the Outline SDK example, the desktop backend |
| `kotlin/` | Android library with a JNI shim, consumed as a Gradle composite build; dialers as suspend functions bridged to the non-blocking shape | Android emulator |
| `js/` | TypeScript over koffi; dialers over the non-blocking shape (Node sockets, their events wake nettun) | Linux VM |
| `capacitor/` | plugin on the Kotlin binding, control plane only: transports by name, native `VpnService` (which also expands `split.direct_upstream: "system"` from the active network and leaves the local network out of the routes, both before establishing), events over the bridge; `backend` runs the desktop backend's protocols through gomobile; iOS waits for `swift/` | Android emulator, through the Outline protocol |
| `swift/` | planned: a thin wrapper over `nettun.h` through a module map; needs a Mac | |

Each binding ships a conformance program mirroring `tests/c/nettun_abi_test.c`, run
by the VM test where the language runs: the built-in SOCKS5 transport carrying HTTP,
a `Dialers` transport written in the language, a loopback `Packets` transport
answering ICMP echo, and a `DeviceHandoff` consumer. No binding is published
anywhere yet; consumers vendor or path-reference them.

## The configuration fixture

Every binding types the configuration document in its own language.
`crates/nettun-ffi/fixtures/config.json` is the shared reference: one document with
every field set to a non-default value. A Rust test proves it is exact
(round-tripping it through `TunnelConfig` gives it back unchanged), and each
binding proves its type mirrors it:

| Binding | Check | Runs in |
|---|---|---|
| `go/` | `config_test.go`: decode with unknown fields denied, encode, compare | `go test ./...`, the `goConformance` nix build |
| `js/` | `fixture-check.ts`: same keys at every level and assignable, at compile time | `npm run build`, the `jsConformance` nix build |
| `kotlin/` | `TunnelConfigTest`: `toJson()` of the fixture's values equals the fixture | `gradle :nettun:testReleaseUnitTest`, the `kotlinAar` nix build |

Adding a field to `TunnelConfig` therefore goes: Rust struct, fixture (the Rust
test fails until it is there), then each binding (its check fails until it carries
the field). `capacitor/` exposes a subset on purpose (the device settings its
`VpnService` applies) and is not checked.
