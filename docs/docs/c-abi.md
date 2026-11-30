---
title: The C ABI
sidebar_position: 5
---

`crates/nettun-ffi/include/nettun.h` is the one contract: strings and JSON across
the boundary, no structs except the transport function table, every fallible call
returning a `nettun_error_code` with an optional JSON error document, panics
caught. Every binding is a thin wrapper over it. The header is generated with
cbindgen and carries the documentation of each function; this page is the map.

## A session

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

## Functions

| Function | Purpose |
|---|---|
| `nettun_version` | Library version, a static string. |
| `nettun_init_logging(level)` | Route the library's logs to stderr at `error`, `warn`, `info`, `debug`, `trace` or an `EnvFilter` directive. Once per process. |
| `nettun_init_logging_with_sink(level, cb, ud)` | The same, to a callback: for hosts without a useful stderr (services, elevated helpers). |
| `nettun_transport_socks5(address, user, pass, out, err)` | Fill a transport with the built-in SOCKS5 client. |
| `nettun_new(config_json, transport, event_cb, ud, err)` | Create a tunnel from a JSON configuration and a transport. nettun owns the transport from here: its `release` runs when the tunnel is freed, or at once if this call fails. |
| `nettun_start(t, err)` | Create the device and routes, then run. Linux and Windows; needs privileges. |
| `nettun_start_with_fd(t, fd, protect_cb, ud, err)` | Run over a device the host created; nettun takes ownership of the descriptor. |
| `nettun_start_with_packets(t, on_packet, ud, protect_cb, ud2, err)` | Run over a host-driven device with no descriptor; packets cross as calls. |
| `nettun_device_inject(t, packet, len, err)` | Feed a packet the host read from its device (`start_with_packets`). |
| `nettun_transport_inject(t, packet, len, err)` | Deliver a packet from a `send_packet`-style packets transport. |
| `nettun_transport_wake(t, handle, ready, err)` | Tell a non-blocking dialers transport that a handle is readable or writable. |
| `nettun_stop(t, err)` | Stop relaying and undo routes and DNS. Idempotent. |
| `nettun_protect_socket(t, fd, destination, err)` | Keep a socket out of the tunnel; valid while connected, before the socket connects or binds. `destination` is where it is about to connect, `"ip"` or `"ip:port"`, or NULL for a socket with no single peer: Windows binds the socket to the interface that routes there (the default route's with NULL), Linux ignores it. See [Socket protection](architecture.md#socket-protection). |
| `nettun_status_json(t)` | `{"state": ..., "stats": {tx_bytes, rx_bytes, tcp_sessions, udp_sessions, active_sessions}, "system_resolvers": [...]}`. `system_resolvers` are the physical network's resolvers as read at session start, empty without a session and with a host-provided device; see [A server given by name](architecture.md#a-server-given-by-name). |
| `nettun_cleanup(config_json, err)` | Remove what a crashed run left on the system for this configuration, without starting a tunnel. Needs the privileges of `nettun_start`; not while a tunnel with that configuration runs. |
| `nettun_string_free(s)` | Free a string the library returned. |
| `nettun_free(t)` | Stop if running, release the transport, free the handle. Returns after the last event was delivered, so `user_data` can be freed afterwards. |

## Error codes

| Code | Meaning |
|---|---|
| `OK` (0) | Success. |
| `INVALID_CONFIG` (1) | The configuration was rejected; nothing was started. |
| `UNSUPPORTED` (2) | This platform cannot do what was asked; try another start function. |
| `PERMISSION` (3) | The process lacks the privileges the platform needs. |
| `INVALID_STATE` (4) | The call does not apply to the tunnel's current state. |
| `TUN` (5), `ROUTING` (6), `DNS` (7) | Creating the device, installing routes or configuring DNS failed. |
| `TRANSPORT` (8) | The transport reported a failure that ends the session. |
| `IO` (9) | An I/O error outside the categories above. |
| `INVALID_ARGUMENT` (10) | A NULL pointer or a non-UTF-8 string was passed. |
| `INTERNAL` (100) | A bug in nettun, or a panic caught at the boundary. |

When a call fails and `error_out` is not NULL it receives
`{"kind": "<snake_case kind>", "message": "..."}`, to free with
`nettun_string_free`.

## Events

The event callback runs on a thread owned by the tunnel, with a JSON document
valid for the duration of the call:

```json
{"type":"state_changed","state":"connected"}
{"type":"error","kind":"transport","message":"..."}
{"type":"network_changed"}
```

States are `disconnected`, `connecting`, `connected`, `reconnecting`,
`disconnecting`.

## Threads

Every function may be called from any thread, the event callback included.
`nettun_start*`, `nettun_stop` and `nettun_free` block until done, so they must not
be called from inside a transport callback: those run on the threads that would
have to do the work. Hand the call to another thread instead. The packet callback
of `nettun_start_with_packets` runs on the relay, one packet at a time; it must
return quickly and never block, or every flow waits.

## The transport table

Zero a `nettun_transport`, set `kind`, fill the fields of that shape; unused fields
stay NULL. nettun copies the struct and calls `release(user_data)` exactly once.
Callbacks may run concurrently from several of nettun's threads.

| Kind | Fields |
|---|---|
| `DIALERS` | either `dial_stream` and `listen_packet` (socket handoff), or all eight of `open_stream`, `read_stream`, `write_stream`, `close_stream`, `open_packet`, `send_packet_to`, `recv_packet_from`, `close_packet`; with `nonblocking` for the non-blocking mechanism |
| `PACKETS` | `packet_fd` (a descriptor speaking raw IP), or `send_packet` plus `nettun_transport_inject` |
| `DEVICE_HANDOFF` | `attach_device` and `detach_device`; refused on Windows, where Wintun has no descriptor to hand over |
| `SOCKS5` | filled by `nettun_transport_socks5` |

Addresses are strings like `93.184.216.34:443` or `[2606:4700::1111]:53`. In the
non-blocking mechanism the callbacks return `NETTUN_WOULD_BLOCK` (-11) when nothing
can be done and the host calls `nettun_transport_wake` with `NETTUN_READY_READ` (1),
`NETTUN_READY_WRITE` (2) or both; handles must be unique across streams and packet
sockets. In the blocking mechanism nettun opens at most 192 streams and 128 packet
sockets at once. See [Architecture](architecture.md#dialers-mechanisms-in-the-c-abi).

## Tests of the ABI

`crates/nettun-ffi/tests/abi` exercises every function in-process in about two
seconds, with a host-driven device and fake transports in every shape, without a
TUN device or privileges: `cargo test -p nettun-ffi --test abi`.
