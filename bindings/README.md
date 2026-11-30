# Bindings

One thin, idiomatic wrapper per language over the single C ABI in
`crates/nettun-ffi/include/nettun.h`. The header is the only contract: no binding
has a Rust crate of its own and no binding adds behaviour the header does not have.

Every binding provides the same surface:

| Surface | Shape |
|---|---|
| `Tunnel` | `new(config, transport, onEvent)`, `start()`, `startWithFd(fd, protect)`, `startWithPackets(onPacket, protect)`, `injectPacket()`, `transportInject()`, `stop()`, `status()`, `protectSocket(fd, destination?)`, `close()` |
| Transports | `Dialers` (dial stream, listen packet), `Packets` (send, inject) or a packet fd, `DeviceHandoff` (attach, detach), and the built-in `Socks5` |
| Events | typed `state_changed`, `error`, `network_changed` |
| Errors | one error type carrying the ABI's `kind` string |
| `cleanup(config)` | remove what a crashed run left, without a tunnel (Go, TypeScript; the host owns the device on Android, so the Kotlin binding has nothing to clean) |

`Dialers` has three mechanisms in the ABI. Where the language owns OS sockets (C,
Swift) it hands descriptors across. Where connections are objects, it implements
callbacks: blocking ones, which cost nettun a thread per connection (the C test), or
non-blocking ones that return `NETTUN_WOULD_BLOCK` and call `nettun_transport_wake`
when ready, which cost only the language's own concurrency (Go: goroutines).

Each binding ships a conformance program mirroring `tests/c/nettun_abi_test.c`,
run by the VM test where the language runs: the built-in SOCKS5 transport carrying
HTTP, a `Dialers` transport written in the language, a loopback `Packets` transport
answering ICMP echo, and a `DeviceHandoff` consumer.

| Binding | Status |
|---|---|
| `go/` | complete, VM-tested; non-blocking `Dialers`; used by `examples/go-outline` |
| `kotlin/` | complete, emulator-tested (Android library + JNI shim; non-blocking `Dialers` over suspend functions) |
| `js/` | complete, VM-tested (TypeScript over koffi; `Dialers` over the non-blocking shape, Node sockets wake nettun from their events) |
| `swift/` | planned; needs a Mac to test |
| `capacitor/` | Android half complete, emulator-tested (built-in SOCKS5, and the desktop backend's protocols through its gomobile AAR as `transport.type: "backend"`); iOS waits for `swift/` |
| `dart/`, `python/` | planned |

## The configuration fixture

Every binding types the configuration document (`TunnelConfig` in Rust) in its own
language. `crates/nettun-ffi/fixtures/config.json` is the shared reference: one
document with every field set to a non-default value. A Rust test proves it is
exact (round-tripping it through `TunnelConfig` gives it back unchanged), and each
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

No binding is published anywhere yet; consumers vendor or path-reference them.
