# nettun for Go

Hand-written cgo binding over `nettun.h`. Module path `nettun`, consumed with a
`replace` directive until it is published:

```
require nettun v0.0.0
replace nettun => ../../bindings/go
```

The header is found relative to this directory; the library is `-lnettun`, which the
nix dev shell resolves from `target/release` for local builds and the `nettun` package
provides for nix builds.

```go
t, err := nettun.New(&nettun.Config{DNS: []string{"1.1.1.1"}},
    nettun.Dialers{DialStream: ..., ListenPacket: ...},
    func(e nettun.Event) { log.Println(e) })
if err != nil { ... }
if err := t.Start(); err != nil { ... }   // or StartWithFd / StartWithPackets
defer t.Close()
```

Keep the transport's own sockets out of the tunnel with `t.Protect()` as the
`Control` hook of the `net.Dialer` / `net.ListenConfig` it uses. An Outline SDK
`StreamDialer` plugs into `Dialers.DialStream` with a one-line adapter;
`PacketListener.ListenPacket` has the exact signature.

`Dialers` uses the ABI's non-blocking callbacks: goroutines do the blocking reads and
writes on each `net.Conn`, buffer up to 256 KiB per direction, and report readiness
with `nettun_transport_wake`. nettun parks no thread per connection, so hundreds of
flows cost goroutines, not OS threads.

`cmd/conformance` is the program the VM test runs; `examples/go-outline` is a
complete host using the Outline SDK as the transport.

`InitLoggingSink(level, func(line string))` delivers nettun's log lines to the host
instead of stderr, for processes without one (a service, an elevated helper); the
desktop example's backend forwards them over its control socket.
