---
title: Introduction
sidebar_position: 1
slug: /
---

**nettun** is transport-agnostic VPN tunnel plumbing, in Rust, callable from any
language. It is the layer every VPN client rewrites per platform and welds to one
protocol: the TUN device, routes, DNS, socket protection and a userspace TCP/IP
relay. It implements no VPN protocol. Captured traffic goes to a *transport*, and a
transport is code the host provides, not configuration.

## Three transport shapes

| Shape | What the host provides | Fits |
|---|---|---|
| `Dialers` | `dial_stream(addr)` and `listen_packet()`, mirroring the Outline SDK | Shadowsocks, Outline, SOCKS, Xray, Hysteria, Tor, `ssh -D` |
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

## Three ways to get a device

- `start()`: nettun creates and configures the device. Linux and Windows. Needs root
  or `CAP_NET_ADMIN` on Linux, an elevated process and `wintun.dll` on Windows.
- `start_with_fd(fd)`: the host hands over a device it created. Android
  (`VpnService`), macOS.
- `start_with_packets()`: no descriptor at all; the host moves packets through
  callbacks. iOS (`NEPacketTunnelProvider`).

## Where to go

- [Architecture](architecture.md): the crates, the engine's lifecycle, the relay and
  the transport mechanisms.
- [Configuration](configuration.md): every field of the JSON document, with its
  default.
- [Split tunneling at the relay](split-tunneling.md): rules by address, decided per
  flow, and by domain, applied where the name is known.
- [The C ABI](c-abi.md): the one contract every binding is built on.
- [Bindings](bindings.md): Go, Kotlin, TypeScript, Capacitor.
- [Platforms](platforms.md): what works where.
- [What nettun does to your system](system-effects/index.md): every route, rule,
  filter and file, how it is reverted, what a crash leaves. Written for auditors.
- [Examples](examples.md) and [Development](development.md).

nettun is Apache-2.0. Its first consumer is the Outline client, where it replaces
per-platform tunnel code; the library itself stays neutral and never depends on
Outline.
