# nettun

> [!WARNING]
> **Experimental.** nettun is not used in any released product yet and has not had
> a security audit. The C ABI, the configuration and the bindings may still change
> without notice. Do not rely on it to protect real traffic.

Transport-agnostic VPN tunnel plumbing, in Rust, callable from any language.

`nettun` is the layer every VPN client rewrites per platform and welds to one
protocol: the TUN device, routes, DNS, socket protection and a userspace TCP/IP
relay. It implements no VPN protocol. Captured traffic goes to a *transport*, and a
transport is code the host provides, not configuration. Three shapes are supported,
so proxy-style and VPN-style engines both fit:

| Shape | What the host provides | Fits |
|---|---|---|
| `Dialers` | `dial_stream(addr)` and `listen_packet()`, mirroring the Outline SDK | Shadowsocks, Outline, SOCKS, Xray, Hysteria, Tor, ssh -D |
| `Packets` | `send(ip_packet)` / `recv()` | WireGuard-style engines, OpenVPN |
| `DeviceHandoff` | `attach(device_fd)` / `detach()` | wireguard-go, amneziawg-go, anything that drives the TUN itself (not on Windows: Wintun has no descriptor) |

```text
 apps (Swift, Kotlin, C#, Electron, Go, Python ...)
            │  nettun.h  (JSON config, one event callback, a transport function table)
 ┌──────────┴──────────┐
 │      nettun-ffi     │  cdylib / staticlib
 ├─────────────────────┤
 │     nettun-core     │  engine · relay (ipstack) · Transport traits
 ├──────┬──────┬───────┤
 │linux │  fd  │ pipe  │  device: created by nettun, adopted from a host fd, or host-driven packets
 └──────┴──────┴───────┘
```

Three ways to get a device:

- `start()`: nettun creates and configures it. Linux and Windows. Needs root or
  `CAP_NET_ADMIN` on Linux, an elevated process and `wintun.dll` on Windows.
- `start_with_fd(fd)`: the host hands over a device it created. Android (`VpnService`).
- `start_with_packets()`: no descriptor at all; the host moves packets through
  callbacks. iOS (`NEPacketTunnelProvider`).

## Documentation

`docs/` is a Docusaurus site (`cd docs && npm install && npm start`, or
`nix build .#docs`): architecture, configuration, the C ABI, bindings, platforms,
and, per platform, every route, rule, filter, DNS setting and file nettun touches,
how each is reverted on stop and what a crash leaves behind
([docs/docs/system-effects](docs/docs/system-effects/index.md)).

## Status

What works, per platform. "VM-tested" means the QEMU tests in this repository run
it on every change; "emulator-tested" the Android emulator script.

| Platform | Device | Routes and DNS | Socket protection | State |
|---|---|---|---|---|
| Linux | created by nettun (`/dev/net/tun`) | policy rules; systemd-resolved or `/etc/resolv.conf` | `SO_MARK`, uid bypass | VM-tested |
| Windows 10 / 11 | created by nettun (Wintun) | IP Helper routes; DNS on the adapter plus a WFP leak filter | `IP_UNICAST_IF` | VM-tested |
| Android | from the host's `VpnService` | the host's | `VpnService.protect` | emulator-tested |
| macOS | from the host (`start_with_fd`) | the host's | host callback | compiles, untested |
| iOS | host-driven packets (`start_with_packets`) | the host's | host callback | compiles, untested |

Features, where nettun owns the device (Linux and Windows); elsewhere the host's
VPN API provides them:

| Feature | Linux | Windows |
|---|---|---|
| Include and exclude routes, IPv4 and IPv6 | yes | yes |
| DNS for the session, restored on stop | yes | yes, with a WFP filter against multi-homed leaks |
| Kill switch (fail closed across reconnects and crashes, opt-in) | blackhole routes | persistent WFP block with an allow-list |
| Reconnect with backoff, network-change monitor, self-healing routes | yes | yes |
| Crash recovery at the next start | yes | yes |
| ICMP echo to the gateway, multicast and broadcast dropped | yes | yes |

Transports: the three shapes above, all exercised by the tests, through the built-in
SOCKS5 client, the C consumer, and the bindings. `examples/desktop` shows them with
real protocols: the Outline SDK, WireGuard, SSH, a custom UDP tunnel and the SDK's
lwIP stack, behind one Electron app for Linux and Windows. See `AGENTS.md` for the
roadmap and the rules of the repository.

## Try it

```sh
nix develop                                   # toolchain, cbindgen, cargo-ndk, task
task build                                    # cargo build --workspace
task test                                     # cargo test --workspace
task e2e                                      # full tunnel test in a VM
task --list                                   # every other operation
```

Do not run the tunnel on your own machine: it captures all of its traffic. The VM
test runs a client VM, a web server VM and a SOCKS5 proxy, and checks that traffic
flows, that stop cleans up, and that a crashed run is purged on the next start.

## Language bindings

`bindings/` holds one hand-written wrapper per language over the C ABI, each with a
conformance program a test runs:

| Binding | Shape | Tested |
|---|---|---|
| `go` | cgo module; `Tunnel`, transports as structs of functions, non-blocking dialers | Linux VM, Outline SDK example, desktop backend |
| `kotlin` | Android library with a JNI shim; dialers as suspend functions | Android emulator |
| `js` | TypeScript over koffi; dialers over the non-blocking shape | Linux VM |
| `capacitor` | plugin on the Kotlin binding, control plane only; the desktop backend's protocols through gomobile | Android emulator |

Swift is next and needs a Mac; see `bindings/README.md`.

## On Android

`examples/android` is a minimal app: a `VpnService` builds the device, hands the
descriptor to nettun through a small JNI shim with `nettun_start_with_fd`, and
`VpnService.protect` is wired to the protect callback so the transport's sockets
bypass the tunnel. `examples/android/run-emulator.sh` builds it and runs it in a
headless emulator against a SOCKS5 proxy on the host.

## Using the C ABI

```c
#include "nettun.h"

static void on_event(void *ud, const char *json) { puts(json); }

char *err = NULL;
nettun_transport transport;
nettun_transport_socks5("127.0.0.1:1080", NULL, NULL, &transport, &err);
nettun_tunnel *t = nettun_new("{\"dns\":[\"1.1.1.1\"],\"linux\":{\"bypass_uids\":[990]}}",
                              &transport, on_event, NULL, &err);
if (!t) { fprintf(stderr, "%s\n", err); nettun_string_free(err); return 1; }
if (nettun_start(t, &err) != NETTUN_ERROR_CODE_OK) { /* ... */ }
/* ... */
nettun_stop(t, NULL);
nettun_free(t);   /* also releases the transport */
```

To plug in your own engine, zero a `nettun_transport`, set `kind`, and fill the
fields for that shape. Dialers come in two mechanisms: return OS sockets
(`dial_stream`, `listen_packet`), or implement blocking `read`/`write` callbacks
for connections that are not OS sockets, such as a Shadowsocks stream in Go. The
transport must keep its own sockets out of the tunnel with `nettun_protect_socket`.

The config schema is `TunnelConfig` in `crates/nettun-core/src/config.rs`; every
field has a default, so `"{}"` or `NULL` works. Events are JSON like
`{"type":"state_changed","state":"connected"}`, `{"type":"error",...}` and
`{"type":"network_changed"}`. States are `disconnected`, `connecting`, `connected`,
`reconnecting` and `disconnecting`; a failed session is re-established per the
`reconnect` config (five attempts with backoff by default).

## License

Apache-2.0. See `LICENSE`.
