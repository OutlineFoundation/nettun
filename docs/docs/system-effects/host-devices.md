---
title: "Android, iOS and macOS: host-created devices"
sidebar_position: 4
---

On these platforms the operating system's VPN API owns the device, its addresses,
its routes and its DNS settings: `VpnService.Builder` on Android,
`NEPacketTunnelProvider` on iOS and on macOS inside a Network Extension. nettun
changes nothing on the system here. The adapter is
`crates/nettun-core/src/platform/fd.rs`.

## What nettun receives

- `start_with_fd(fd, protect)`: a descriptor of a device the host configured.
  nettun wraps it as a packet stream without configuring anything (address, MTU and
  link state are the host's), takes ownership, and closes it on stop. Hosts that
  need to keep the descriptor `dup` it first.
- `start_with_packets(on_packet, protect)`: no descriptor at all, as in an iOS
  Network Extension; packets cross as calls both ways.
- `start()` (nettun creating the device) is refused with `unsupported`: a library
  cannot create TUN devices on these platforms.

## What nettun does with it

Only the relay runs (see the common page): the userspace TCP/IP stack and the
transport, or the raw packet pump. No route, rule, filter, DNS setting or file is
touched.

## Socket protection

Sockets nettun opens for the transport are passed to the host's `protect` callback
(`VpnService.protect` on Android). Without a callback nettun uses a no-op
protector and, on Android, logs a warning: transport sockets would then be routed
into the tunnel by the host's own VPN routes.

## Kill switch

`kill_switch` is refused with `unsupported` ("the host's VPN API owns the device
and its leak protection on this platform"). Android's always-on VPN and iOS's
`includeAllNetworks` are the platform equivalents, set by the host.

## Stop, reconnect and crash

Stop closes the descriptor nettun was given and ends the relay; there is nothing
else to revert. A failed session over a host descriptor is not reconnected (the
descriptor cannot be reopened by nettun): the tunnel reports the error and ends
`disconnected`, and the host decides whether to build a new device. Over a packet
pipe the engine reconnects as described on the common page, re-using the same
callbacks. A crash of the host process leaves nothing of nettun's behind; the
platform tears the VPN down with the process.
