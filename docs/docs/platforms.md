---
title: Platforms
sidebar_position: 7
---

"VM-tested" means the QEMU tests in the repository run it on every change;
"emulator-tested" the Android emulator script.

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
| Kill switch (fail closed across reconnects and crashes, opt-in) | unreachable routes | WFP block with an allow-list, surviving the process |
| Reconnect with backoff, network-change monitor, self-healing routes | yes | yes |
| Crash recovery at the next start | yes | yes |
| ICMP echo to the gateway, multicast and broadcast dropped | yes | yes |

What each platform changes on the machine, and how it is reverted, is in
[What nettun does to your system](system-effects/index.md). Clippy type-checks the
macOS and iOS targets on every change, but they have not run.

## Roadmap

1. `bindings/swift`: a thin wrapper over `nettun.h` like the Go and TypeScript ones
   (Swift imports the C header through a module map, no shim), then the iOS half of
   the Capacitor plugin on it. Needs a Mac.
2. Outline integration: `examples/desktop/backend` is the shape (the SDK's dialers
   and its lwIP stack as nettun transports, in Go). What remains is on Outline's
   side: embedding the backend's `tunnel` package in their Go layer and moving the
   device plumbing of each platform to nettun.
3. Capacitor phase of the desktop example: the same `tunnel` package through
   gomobile for Android (`VpnService` + `start_with_fd`) and iOS (Network Extension +
   `start_with_packets`).
