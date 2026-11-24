---
title: Split tunneling at the relay
sidebar_position: 4
---

With a `Dialers` transport nettun dials every flow itself, so it can decide per
flow which way it goes: through the transport, or directly over a protected
socket. That is split tunneling without touching a route, by address and by
name. The feature is off unless `split.mode` is set.

## By address

A flow whose destination is inside one of the configured `prefixes` takes the
*other* path than the mode's default: in `exclude` mode it is dialed directly, in
`include` mode everything else is. The decision is made when the flow arrives,
whatever resolved the address, so it reaches applications with their own encrypted
resolver and connections to address literals, which the rules by name below never
see.

Compared with `routes.exclude`, the traffic still enters the device and the
routing table is untouched: there is no limit to how many prefixes make sense (a
country's list is thousands; the lookup is one hash probe per distinct prefix
length), nothing to re-assert when the network changes, and the kill switch still
holds, since the direct connections come from the process it permits. The price
is that the packets pass through the relay, which `routes.exclude` spares them.
Prefixes alone need no resolver: `dns` and `upstream` are only required with
`domains`.

## By name

Routing decides by address, and a name maps to addresses that change and that
many names share behind CDNs. nettun applies rules by name where the name is
known instead: at resolution and at connection time.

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
5. A connection to a synthetic address nothing was mapped to is refused. A name
   keeps its synthetic address until the tunnel is freed, across reconnects, so an
   address an application cached still names the same host.

A name whose resolution fails on its path fails: it is never sent down the other
path.

## Configuration

```json
{
  "dns": ["10.85.0.1"],
  "split": {
    "mode": "exclude",
    "domains": ["bank.example", "*.corp.example"],
    "prefixes": ["203.0.113.0/24"],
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
| `prefixes` | `addr/len` or a bare address; flows into them take the other path, decided per flow at the relay. |
| `upstream` | Resolvers for the tunnel path, reached through it, as `ip` or `ip:port`. |
| `direct_upstream` | Resolvers for the direct path, reached directly; defaults to `upstream`. `system` stands for the resolvers the network handed out, read when the session starts. |
| `firefox_canary` | Default `true`: answer `use-application-dns.net` with NXDOMAIN so that a Firefox in its default DNS-over-HTTPS mode uses the system resolver (see below). |

A start rejects the configuration when neither `domains` nor `prefixes` is set,
when a domain or prefix is malformed, and, with `domains`, when `dns` does not
include the gateway or `routes.include` does not cover `198.18.0.0/15`.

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
(repeatable), `--split-prefix PREFIX` (repeatable) and `--split-prefix-file FILE`
(one per line, `#` comments) with `--split-mode exclude|include` when no domain
flag implies the mode, `--split-upstream IP[:PORT]`, `--split-direct-upstream
IP[:PORT]` and `--split-keep-firefox-doh` to leave the canary unanswered; with
domains it adds the device gateway to `--dns` itself.

## What the name rules cannot see

- Applications with their own encrypted resolver (a browser doing DNS over HTTPS,
  an application with a pinned resolver) never ask nettun. Their names are not
  split: their traffic follows the default path by address, like any other,
  unless an address rule covers it.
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
the life of the tunnel. When the range (about 131,000 addresses) is exhausted, the
address unused for the longest goes to the new name, and only one that nothing can
still hold: no flow is open to it, and it was neither answered nor connected to in
the last ten minutes. When there is none, the query is answered SERVFAIL rather
than letting a connection to an address an application was given reach another
name. Direct resolutions are cached for 60 seconds. Each upstream
exchange is one TCP connection, bounded to 5 seconds.

Over UDP, the queries of one flow are answered as each is ready, up to 32 at once,
so the A and AAAA queries a stub resolver sends from one socket do not wait for
each other. A forwarded answer larger than the client takes over UDP (512 bytes,
or the size its query advertises, capped at 1232) is replaced by an empty answer
with the TC bit; the client then asks again over TCP and gets all of it.

Deferred on purpose: forwarded answers are not cached and upstream connections are
not reused, so through a proxy every uncached name costs a proxy handshake and a
TCP handshake before the query. The stub resolver's own cache hides much of it;
whether the rest matters is to be measured on a phone through a real server. The
remedies, in order, are an answer cache bounded by the records' TTL, then pooled
upstream connections with pipelined queries. Both live in the resolver alone.
