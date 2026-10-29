---
title: Examples
sidebar_position: 9
---

The examples show that nettun carries real protocols without knowing them, and
how a host wires the device, the transport and the options on each platform.

## Desktop: one client, many protocols (`examples/desktop`)

`backend/` is a Go program on the Go binding whose `tunnel` package is a protocol
registry: the Outline SDK (Shadowsocks), WireGuard through wireguard-go, SSH, a
custom ChaCha20 IP-over-UDP tunnel with its own server, the SDK's lwIP stack, and
SOCKS5. Each is a nettun transport in one of the three shapes. It runs headless
(`-run`) in the VM test and behind a JSON-lines control socket (`-listen`,
`-token`) for the app, forwarding nettun's logs over the same socket.

`backend/build-android.sh` binds the same registry for Android with gomobile
(`backend/mobile`): one session over the VPN service's device, the host's
`protect` and events as JSON. The Capacitor plugin's `backend` transport type runs
it.

`app/` is an Electron application (TypeScript: main process, preload bridge, one
page) that lists the protocols, exposes the options (routes, exclusions, DNS, kill
switch, split by name for the dialers-shaped protocols, with the device gateway
added to DNS automatically) and connects through the backend, started unprivileged for the protocol
list and elevated (pkexec, UAC) on Connect. `dist/cli.js` is the same client
without Electron, used by the VM test. `package-windows.sh` assembles a Windows
build from Linux. The Outline protocol was verified end to end on a real Windows
machine.

## Android (`examples/android`)

A minimal app on the Kotlin binding: a `VpnService` builds the device, hands its
descriptor to nettun with `startWithFd`, and `VpnService.protect` is the protector,
with either the built-in SOCKS5 transport or a Kotlin SOCKS5 `Dialers` transport.
`run-emulator.sh` builds it, boots a headless emulator, runs both and prints the
evidence; nettun's logs reach logcat under the tag `nettun`.

## Capacitor (`examples/capacitor`)

The test app of the Capacitor plugin: a page that lists the backend's protocols,
starts the tunnel on load, probes through it and stops. `run-emulator.sh` generates
the Capacitor project, patches it (Kotlin plugin, composite build, minSdk 26, the
backend's gomobile AAR), builds and runs it headless: by default through the
backend's Outline protocol against a Shadowsocks server on the host, the same
`tunnel` package as the desktop app bound with gomobile (`backend/build-android.sh`);
`BACKEND=` runs the built-in SOCKS5 client instead.

## Go with the Outline SDK (`examples/go-outline`)

A Go host using the Outline SDK's Shadowsocks dialers as the transport through the
Go binding, built with `buildGoModule` and run in the VM test against a Shadowsocks
server VM.
