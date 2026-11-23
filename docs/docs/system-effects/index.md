---
title: "What nettun does to your system"
sidebar_position: 1
slug: /system-effects
---

nettun owns the device, the routes, the DNS settings and the socket protection of
a VPN session, and it undoes them. These pages list, per platform, every change it
makes to the machine, how each is reverted on a clean stop, and what is left after
a crash and who cleans it. They are written for whoever audits a client built on
nettun; every statement points at the code that does it.

| Page | Platforms |
|---|---|
| [linux.md](linux.md) | Linux (nettun creates and routes the device) |
| [windows.md](windows.md) | Windows 10 and 11 (nettun creates and routes the device) |
| [host-devices.md](host-devices.md) | Android, iOS, macOS (the host creates the device; nettun touches nothing else) |

The rest of this page is what every platform shares: the engine in
`crates/nettun-core/src/tunnel.rs` and the relay in `netstack.rs`.

## Lifecycle

A tunnel is `disconnected` until a start call, `connecting` while the platform
session is established, `connected` while traffic flows, `disconnecting` during a
stop and `reconnecting` while a failed session is re-established. Every state change
is an event. `stop` reverts everything the platform page lists, in the order given
there, and is idempotent; freeing the handle stops first. A stop while
reconnecting removes what the reconnect kept (see kill switch below).

## Reconnection

When a running session fails (the device disappears, a packets transport returns
an error), the engine first reports an `error` event with the failure's kind and
message. Then, if `reconnect.max_attempts` is above zero (default 5) and the device
is one nettun can recreate (its own device, or a host-driven packet pipe; a
descriptor the host handed over cannot be reopened), it moves to `reconnecting`,
tears the session down in *reconnect* mode and retries: the first attempt after
`reconnect.initial_backoff_ms` (default 500 ms, floor 1 ms), each following wait
doubling, capped at 10 seconds. Success returns to `connected`. After the last
failed attempt the engine emits an `error` event ("gave up reconnecting after N
attempts"), removes any state the reconnect mode had kept, and ends
`disconnected`. With `max_attempts` at zero, or with a host descriptor, a failure
tears the session down at once.

The *reconnect* teardown differs from a stop only when `kill_switch` is set: the
platform keeps what makes traffic fail closed between sessions (Linux and Windows
pages say exactly what). Everything else is removed and re-created by the next
attempt.

## Cleaning up after a crash

Every platform page ends with what a crash leaves behind. The next start of the
same configuration removes it before installing its own state, and so does an
explicit request: `nettun_cleanup(config)` in the C ABI (`Cleanup` in Go,
`cleanup` in TypeScript), `nettun --cleanup` with the same options in the CLI. It
needs the same privileges as a start and must not run while a tunnel with that
configuration is up, since it cannot tell a running session's state from a dead
one's. On Android, iOS and macOS there is nothing to clean and the call succeeds
without doing anything.

A reboot without a stop is a crash too. Most of what nettun installs does not
survive one, but a file does on Linux without systemd-resolved: see "After a reboot
without a stop" on the Linux page, which is why a host should run the cleanup at
boot there.

## nettun as resolver

With [split tunneling by name](../split-tunneling.md) configured, nettun answers
DNS on the device's gateway address, UDP and TCP, for the session. Names under the
rules get a synthetic address from `198.18.0.0/15`; every other query is forwarded
unchanged, over TCP, to the configured upstream resolver of the default path.
Nothing is installed on the system for this beyond the `dns` setting the platform
page describes; the resolver lives in the relay and ends with the session.

## The relay

With a `Dialers` transport nettun runs a userspace TCP/IP stack on the device and
dials one transport connection per flow. It applies these policies to packets
leaving the device:

- Destinations that are multicast, the limited broadcast `255.255.255.255`, or the
  device subnet's directed broadcast are dropped, never dialed.
- ICMP and ICMPv6 echo requests to the device's gateway address (the first address of
  the device subnet, `10.85.0.1` by default) are answered locally; every other ICMP
  packet is dropped.
- A TCP flow idle for 300 s, a UDP flow idle for 60 s, or a UDP flow that received no
  answer within 15 s of its first datagram, is closed; the next packet opens a new
  flow.
- When a dial fails, or the transport side closes, the device side is closed
  gracefully (FIN), with a two-second bound.

With a `Packets` transport nettun only pumps raw IP packets both ways. Host-driven
packet pipes (`start_with_packets`, `nettun_transport_inject`) queue 512 packets;
beyond that packets are dropped and the inject call still returns success.

Through the C ABI, a `Dialers` transport implemented with *blocking* callbacks is
capped at 192 open streams and 128 open packet sockets at once (packet flows beyond
that are refused, stream dials wait up to 10 s), because each idle blocking read
holds one of tokio's 512 blocking threads.

## Sockets

nettun protects (keeps out of the tunnel) every socket it opens itself for the
built-in SOCKS5 transport, and every socket a host transport asks it to protect
through `nettun_protect_socket` or the `DialContext`. It never touches other
sockets of the process or the system. The mechanism is per platform.

## Files, logs and privileges

The engine writes nothing to disk. The platform pages list the only files nettun
touches: `/etc/resolv.conf` and its backup on Linux; on Windows none, a registry value
records the exclude routes. Logs go nowhere until the host calls `nettun_init_logging` (stderr) or
`nettun_init_logging_with_sink` (a callback); nothing is written to the system
log, except on Android where the FFI forwards to logcat with tag `nettun`.

| Platform | Needed to create and route the device |
|---|---|
| Linux | root or `CAP_NET_ADMIN` (plus the right to open `/dev/net/tun`) |
| Windows | an elevated (administrator) process |
| Android, iOS, macOS | nothing beyond what the host's VPN API already granted |
