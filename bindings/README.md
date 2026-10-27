# Bindings

One thin, idiomatic wrapper per language over the single C ABI in
`crates/nettun-ffi/include/nettun.h`. The header is the only contract: no binding
has a Rust crate of its own and no binding adds behaviour the header does not have.

Every binding provides the same surface:

| Surface | Shape |
|---|---|
| `Tunnel` | `new(config, transport, onEvent)`, `start()`, `startWithFd(fd, protect)`, `startWithPackets(onPacket, protect)`, `injectPacket()`, `transportInject()`, `stop()`, `status()`, `protectSocket(fd)`, `close()` |
| Transports | `Dialers` (dial stream, listen packet), `Packets` (send, inject) or a packet fd, `DeviceHandoff` (attach, detach), and the built-in `Socks5` |
| Events | typed `state_changed`, `error`, `network_changed` |
| Errors | one error type carrying the ABI's `kind` string |

Where the language owns OS sockets (Go, Kotlin, Swift) `Dialers` hands descriptors
across; where it does not (JS, Dart, Python) it uses the blocking callbacks. Both
mechanisms are in the ABI already.

Each binding ships a conformance program mirroring `tests/c/nettun_abi_test.c`,
run by the VM test where the language runs: the built-in SOCKS5 transport carrying
HTTP, a `Dialers` transport written in the language, a loopback `Packets` transport
answering ICMP echo, and a `DeviceHandoff` consumer.

| Binding | Status |
|---|---|
| `go/` | complete, VM-tested; used by `examples/go-outline` |
| `kotlin/` | complete, emulator-tested (Android library + JNI shim; `Dialers` in Kotlin) |
| `js/` | complete, VM-tested (TypeScript over koffi; no `Dialers`, JS has no blocking reads) |
| `swift/` | planned; needs a Mac to test |
| `capacitor/` | Android half complete, emulator-tested; iOS waits for `swift/` |
| `dart/`, `python/` | planned |

No binding is published anywhere yet; consumers vendor or path-reference them.
