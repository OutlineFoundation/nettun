---
title: Configuration
sidebar_position: 3
---

The configuration is one JSON document, `TunnelConfig` in
`crates/nettun-core/src/config.rs`. Every field has a default, so `{}` (or a NULL
string through the C ABI) gives a working full-tunnel setup on a private
`10.85.0.0/24`. Unknown fields are rejected. The transport is not part of it.

## Fields

| Field | Default | Meaning |
|---|---|---|
| `interface_name` | `"nettun0"` | Name of the device when nettun creates it (1 to 15 bytes, no `/`, space or NUL). Ignored for host devices. |
| `ipv4` | `"10.85.0.2/24"` | IPv4 address and prefix of the device, /30 or wider. The first host of the subnet (`10.85.0.1`) is the gateway nettun answers pings for. |
| `ipv6` | absent | Optional IPv6 address and prefix. When absent and `routes.include` covers `::/0`, IPv6 traffic fails closed instead of leaking around the tunnel. |
| `mtu` | `1500` | Device MTU, at least 1280. |
| `dns` | `[]` | DNS servers to install for the session. Empty leaves system DNS untouched. |
| `routes.include` | `["0.0.0.0/0", "::/0"]` | Prefixes routed into the device; must not be empty. |
| `routes.exclude` | `[]` | Prefixes kept on the physical network. `exclude` always wins over `include`. Put the transport's server here when it is reached by a process nettun cannot protect. |
| `routes.local_network` | `"direct"` | The local network: destinations in a private range (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10`, `fc00::/7`) that the machine reaches on-link. `"direct"` keeps them on the physical network, so printers, file servers and the router stay reachable; `"tunnel"` captures them. Multicast and limited broadcast, which is how devices on the local network are discovered, follow the same setting. In both modes an on-link route for addresses outside those ranges, which a hostile network can hand out, takes nothing out of the tunnel. A private address that is not on a local network is captured either way. Applied by nettun on Linux and Windows; where the host owns the routes (Android, iOS, macOS) it is the host's to apply, which the Capacitor plugin does on Android with the Kotlin binding's `LocalNetwork` (see [host-created devices](system-effects/host-devices.md#the-local-network)). |
| `reconnect.max_attempts` | `5` | Retries after a running session fails; `0` disables reconnection. |
| `reconnect.initial_backoff_ms` | `500` | Base of the delay before the first retry; doubles each attempt. |
| `reconnect.max_backoff_ms` | `10000` | Ceiling of the delay. Each wait is jittered: half of the capped delay plus a random share of the other half, so clients cut off together do not retry in lockstep. |
| `split` | off | [Split tunneling at the relay](split-tunneling.md): `mode`, `domains`, `prefixes`, `upstream`, `direct_upstream`, `firefox_canary`. `Dialers` transports only. |
| `kill_switch` | `false` | Fail closed: keep capturing while the session reconnects and reuse that state at the next start. Linux and Windows, with nettun's own device; host devices refuse it. |

### `linux` (ignored elsewhere)

| Field | Default | Meaning |
|---|---|---|
| `routing_table` | `7113` | Routing table holding the device routes; not 0, 253, 254 or 255. |
| `rule_priority` | `7113` | Priority of the capture rules; `rule_priority - 1` holds the bypass rules. At least 2. |
| `fwmark` | `28276` (`0x6e74`) | Mark set on protected sockets; non-zero. |
| `bypass_uids` | `[]` | Users whose traffic never enters the tunnel; run an external proxy as one of them when nettun cannot mark its sockets. |
| `loosen_rp_filter` | `true` | Where reverse-path filtering is strict (`rp_filter=1`), set `net.ipv4.conf.all.rp_filter` to 2 for the session and restore it afterwards. Strict filtering drops every reply to a socket that bypasses the tunnel, so with `false` the tunnel carries nothing on such a host until the setting is changed by other means. |

### `windows` (ignored elsewhere)

| Field | Default | Meaning |
|---|---|---|
| `wintun_path` | absent | Path to `wintun.dll`; otherwise looked up the way `LoadLibrary` does. |
| `dns_filter` | `true` | With `dns` set, a Windows Filtering Platform sublayer permits DNS only through the device and loopback, since Windows also queries the resolvers of other interfaces. |
| `flush_dns_cache` | `true` | With `dns` set, flush the resolver cache when the session starts and ends. |
| `kill_switch_allow` | `[]` | With `kill_switch`: ports that stay reachable off the device, as `{"protocol": "tcp" \| "udp", "port": N}`: outbound to that remote port, inbound to that local port. Loopback, DHCP, ICMPv6 and the executable embedding nettun (every process started from that file, see the Windows system-effects page) are always allowed. |

## Validation

A start rejects, with `invalid_config`: an empty or invalid interface name, an MTU
under 1280, an IPv4 prefix narrower than /30, an empty include list, a zero
`fwmark`, a `rule_priority` under 2, a reserved `routing_table`. `kill_switch` with
a host device, and `start()` on a platform where nettun cannot create devices, are
rejected with `unsupported`.

## The reference document

`crates/nettun-ffi/fixtures/config.json` sets every field to a non-default value.
A Rust test keeps it exact and each binding proves its configuration type mirrors
it (see [Bindings](bindings.md)). A copy, for reading:

```json
{
  "interface_name": "nettun-fixture",
  "ipv4": "10.99.0.2/24",
  "ipv6": "fd00:99::2/64",
  "mtu": 1400,
  "dns": ["10.99.0.1", "fd00:99::1"],
  "routes": {
    "include": ["0.0.0.0/0", "::/0"],
    "exclude": ["192.168.0.0/16", "fd00:1::/64"],
    "local_network": "direct"
  },
  "linux": {
    "routing_table": 4242,
    "rule_priority": 4242,
    "fwmark": 4242,
    "bypass_uids": [1000, 1001],
    "loosen_rp_filter": true
  },
  "windows": {
    "wintun_path": "C:\\nettun\\wintun.dll",
    "dns_filter": false,
    "flush_dns_cache": false,
    "kill_switch_allow": [
      { "protocol": "tcp", "port": 22 },
      { "protocol": "udp", "port": 53 }
    ]
  },
  "reconnect": {
    "max_attempts": 7,
    "initial_backoff_ms": 250,
    "max_backoff_ms": 4000
  },
  "split": {
    "mode": "exclude",
    "domains": ["bank.example", "*.corp.example"],
    "prefixes": ["203.0.113.0/24", "2001:db8::/32"],
    "upstream": ["9.9.9.9", "1.1.1.1:5353"],
    "direct_upstream": ["192.168.1.1"],
    "firefox_canary": false
  },
  "kill_switch": true
}
```
