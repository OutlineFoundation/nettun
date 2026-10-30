---
title: Split tunneling by name
sidebar_position: 4
---

Routing decides by address, and a name maps to addresses that change and that
many names share behind CDNs. nettun applies rules by name where the name is
known instead: at resolution and at connection time. The feature is for `Dialers`
transports, where nettun dials every flow itself, and is off unless configured.

## How it works

1. `dns` points at the device's gateway address (`10.85.0.1` by default), so every
   lookup of the machine reaches nettun's resolver through the device.
2. A name under one of the configured `domains` is on the *other* path than the
   mode's default. nettun answers its `A` query with a synthetic address from
   `198.18.0.0/15` (a range reserved for benchmarking, never on the internet),
   remembers the mapping, and answers every other record type for that name with
   nothing, so no record can carry the real address around the rule.
3. Every other name is forwarded, unchanged, to the `upstream` resolvers of the
   default path, over TCP through the transport (`exclude` mode) or directly
   (`include` mode). TCP works through every transport, SOCKS proxies without UDP
   included.
4. When a connection to a synthetic address arrives, the relay knows the exact name
   and dials it on its path. **Direct**: the name is resolved through the
   `direct_upstream` resolvers over a protected socket and the connection is made
   from another, outside the tunnel. **Tunnel**: the transport is given the name
   itself (`www.example.com:443` in the C ABI's address string), so a proxy-shaped
   transport resolves it where the traffic exits. UDP flows to a synthetic address
   are resolved first on their path, since datagrams need an address.
5. A connection to a synthetic address nothing was mapped to is refused.

A name whose resolution fails on its path fails: it is never sent down the other
path.

## Configuration

```json
{
  "dns": ["10.85.0.1"],
  "split": {
    "mode": "exclude",
    "domains": ["bank.example", "*.corp.example"],
    "upstream": ["9.9.9.9"],
    "direct_upstream": ["192.168.1.1"],
    "firefox_canary": true
  }
}
```

| Field | Meaning |
|---|---|
| `mode` | `off`, `exclude` (the domains go directly, everything else through the tunnel) or `include` (the reverse). |
| `domains` | Each covers itself and its subdomains; a leading `*.` is accepted. |
| `upstream` | Resolvers for the tunnel path, reached through it, as `ip` or `ip:port`. |
| `direct_upstream` | Resolvers for the direct path, reached directly; defaults to `upstream`. `system` stands for the resolvers the network handed out, read when the session starts. |
| `firefox_canary` | Default `true`: answer `use-application-dns.net` with NXDOMAIN so that a Firefox in its default DNS-over-HTTPS mode uses the system resolver (see below). |

A start rejects the configuration when `dns` does not include the gateway, when
`routes.include` does not cover `198.18.0.0/15`, or when a domain is malformed.

`direct_upstream: ["system"]` makes the direct path resolve the way the machine
does without a VPN, with the resolvers the network handed out: on Linux the
`nameserver` entries of `/etc/resolv.conf`, or of the files systemd-resolved and
NetworkManager keep with the real upstreams when that one names a local stub;
on Windows the DNS servers of the interfaces carrying the default routes. They
are read once, when the session starts, before nettun touches any of them, and
a device gateway left by a crashed run is ignored. Plain DNS over TCP to a
foreign resolver is a signal on a watched network and is poisoned or blocked on
some; the network's own resolver for names that stay out of the tunnel is what
an ordinary machine does. A host-provided device (`start_with_fd`,
`start_with_packets`) never knows the network's resolvers, so nettun refuses the
keyword there and the host replaces it before starting. On Android the Kotlin
binding's `SystemResolvers` reads them from the active network's link
properties, which must happen before the VpnService is established since the
VPN becomes the active network afterwards, and the Capacitor plugin's
VpnService does this on its own; both refuse when private DNS is active, since
plain queries to the network's servers would undo the encrypted resolution the
user chose. The CLI takes it as `--split-direct-upstream system`.

The CLI has the same as flags: `--split-exclude DOMAIN` or `--split-include DOMAIN`
(repeatable), `--split-upstream IP[:PORT]`, `--split-direct-upstream IP[:PORT]` and
`--split-keep-firefox-doh` to leave the canary unanswered; it adds the device
gateway to `--dns` itself.

## What it cannot see

- Applications with their own encrypted resolver (a browser doing DNS over HTTPS,
  an application with a pinned resolver) never ask nettun. Their names are not
  split: their traffic follows the default path by address, like any other.
  In practice this is narrower than it sounds. Chromium browsers upgrade to DNS
  over HTTPS only when the system resolver is a known provider, which the
  device gateway is not, so they keep asking nettun. Firefox in its default
  mode asks the system resolver for the canary domain `use-application-dns.net`
  at startup and on every network change, and an NXDOMAIN answer is Mozilla's
  documented way for a network to ask it to use the system resolver; nettun
  answers it that way unless `firefox_canary` is off, and bringing the tunnel
  up is a network change, so the rules apply from the start. Firefox's explicit
  modes, Android's strict private DNS and applications with a pinned encrypted
  resolver stay outside. Note that in `include` mode the Firefox queries this
  brings back go to the direct upstream in clear, where DNS over HTTPS was
  encrypted.
- Connections to address literals have no name to match.
- The `Packets` and `DeviceHandoff` shapes never show nettun individual flows, so
  the feature does not apply there.

These are documented as limits of the feature rather than hidden; the default
path is always the safe one of the mode chosen, and a host should state them to
its users.

## Resources

Synthetic addresses are allocated sequentially from the range, one per name for
the session; when the range (about 131,000 addresses) is exhausted the oldest
mapping is reused. Direct resolutions are cached for 60 seconds. Each upstream
exchange is one TCP connection, bounded to 5 seconds.

Deferred on purpose: forwarded answers are not cached and upstream connections are
not reused, so through a proxy every uncached name costs a proxy handshake and a
TCP handshake before the query. The stub resolver's own cache hides much of it;
whether the rest matters is to be measured on a phone through a real server. The
remedies, in order, are an answer cache bounded by the records' TTL, then pooled
upstream connections with pipelined queries. Both live in the resolver alone.
