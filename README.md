# nettun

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
| `DeviceHandoff` | `attach(device_fd)` / `detach()` | wireguard-go, amneziawg-go, anything that drives the TUN itself |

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

## Status

Early. Linux works end to end and is covered by a QEMU test with the built-in SOCKS5
transport, including an opt-in kill switch. Windows works through Wintun (routes,
socket protection, DNS on the adapter with a WFP leak filter, the same kill switch
as a WFP block) and is covered by a Windows 10 and 11 VM test in `scripts/windows`. Android, iOS and
macOS compile through the fd and packet paths but are untested on devices. See
`AGENTS.md` for the roadmap and the rules of the repository.

## Try it

```sh
nix develop                                   # toolchain, cbindgen, cargo-ndk
cargo build --workspace
cargo test --workspace
nix build .#checks.x86_64-linux.e2e -L        # full tunnel test in a VM
```

Do not run the tunnel on your own machine: it captures all of its traffic. The VM
test runs a client VM, a web server VM and a SOCKS5 proxy, and checks that traffic
flows, that stop cleans up, and that a crashed run is purged on the next start.

## Language bindings

`bindings/` holds one hand-written wrapper per language over the C ABI, each with a
conformance program the VM test runs. `bindings/go` is complete: a cgo module with a
`Tunnel` type, transports as small structs of functions, typed events and errors.
`examples/go-outline` uses it to drive the tunnel with the Outline SDK's Shadowsocks
dialers, protecting their sockets through `Tunnel.Protect()`; the VM test runs it
against a Shadowsocks server. Kotlin, JS, Swift, Dart and Python follow the same
shape; see `bindings/README.md`.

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
