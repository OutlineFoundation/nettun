---
title: "Linux: what nettun does to the system"
sidebar_position: 2
---

Code: `crates/nettun-core/src/platform/linux/` (`mod.rs`, `routing/`, `dns.rs`,
`resolvconf.rs`, `monitor.rs`). Defaults from `crates/nettun-core/src/config.rs`.
Everything below is for `start()`, where nettun creates the device. With
`start_with_fd` nettun adopts the descriptor and does nothing in this list except
socket protection (and refuses `kill_switch`); see [host-devices.md](host-devices.md).

Values in the tables use the defaults: interface `nettun0`, address
`10.85.0.2/24`, MTU 1500, routing table 7113, rule priority 7113, fwmark `0x6e74`,
routes `include: ["0.0.0.0/0", "::/0"]`, no `exclude`, no `bypass_uids`, no `dns`,
no `ipv6`. `linux.routing_table` may not be 0, 253, 254 or 255 and
`linux.rule_priority` must be at least 2.

## Order of operations at start

1. If a DNS backup from a crashed run exists, `/etc/resolv.conf` is restored from
   it (see DNS), whatever the DNS mode of this run. If a crashed run left
   reverse-path filtering loosened, it is restored (see Reverse-path filtering).
2. The TUN device is created. Reverse-path filtering is loosened if it is strict.
3. Unless `kill_switch` is set, stale routing state is purged: every policy rule at
   priorities `rule_priority` and `rule_priority - 1` (7113 and 7112), of either
   family, **whatever its selector or owner**, and every route in table
   `routing_table`. Each removal is logged at warning level with the rule's
   selector or the route's destination, so a foreign rule at those priorities can
   be told from a stale one of nettun's.
4. The IPv6 address is added if `ipv6` is configured.
5. Routes are installed, then rules (tables below).
6. DNS is configured if `dns` is non-empty.
7. The network monitor starts; if it cannot, a warning is logged and the tunnel runs
   without it.

A failure in steps 4 to 6 removes what was installed so far and closes the device.

On a kernel booted without IPv6 (`ipv6.disable=1`, recognised by the absence of
`/proc/sys/net/ipv6`) there are no IPv6 tables or rules: every IPv6 rule and route
below is skipped, a configured `ipv6` address is not assigned (a warning), and the
tunnel carries IPv4. IPv6 disabled per interface by sysctl is not that case: the
tables exist and the state is installed as usual.

## The device

A non-persistent TUN interface through the `tun` crate: `/dev/net/tun` opened with
`O_CLOEXEC`, `TUNSETIFF` with `IFF_TUN | IFF_NO_PI`, then `SIOCSIFADDR`,
`SIOCSIFNETMASK`, `SIOCSIFMTU` and `IFF_UP | IFF_RUNNING` over a control socket.
nettun never sets `TUNSETPERSIST`: the interface exists only while nettun holds the
descriptor and the kernel removes it, with its address and its device routes, when
that descriptor closes, including on a crash. The interface name must be 1 to 15
bytes, the MTU at least 1280, the IPv4 prefix /30 or wider.

## Routes (table 7113)

| Route | When |
|---|---|
| `<prefix> dev nettun0 scope link` for each IPv4 prefix in `include` | always |
| `<prefix> dev nettun0 scope link` for each IPv6 prefix in `include` | `ipv6` configured |
| `unreachable <prefix>` for each IPv6 prefix in `include` | `ipv6` not configured (the default): IPv6 fails closed instead of leaking around the tunnel |
| `unreachable <prefix> metric 4096` for each IPv4 prefix in `include`, and for each IPv6 prefix when `ipv6` is configured | `kill_switch` |

No route outside table 7113 is added or modified. `exclude` adds no routes.

## Policy rules

In order of priority, so of evaluation:

| Priority | Rule | Purpose |
|---|---|---|
| 7112 | `fwmark 0x6e74 lookup main`, IPv4 and IPv6 | protected sockets (the transport's) bypass the tunnel |
| 7112 | `to <prefix> lookup main` for each `exclude` prefix | excluded destinations bypass the tunnel |
| 7112 | `to <range> lookup main suppress_prefixlength 0` for each of `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fe80::/10`, `fc00::/7`, unless `routes.local_network` is `tunnel` | the local network stays on the physical network: a destination in a private range follows the main table when that table has a route for it other than the default one (an on-link subnet, a static route), and falls through to the capture rule otherwise |
| 7112 | `to 224.0.0.0/4 lookup main` and `to 255.255.255.255 lookup main`, unless `routes.local_network` is `tunnel` | local discovery (mDNS, SSDP, limited broadcast) from a socket that names no interface is sent, and its groups joined, on the physical network; without the rules it would go into the device, where the relay drops it. Sockets bound to an interface never consult the rules, and IPv6 multicast is routed by the kernel's `local` table, ahead of them |
| 7112 | `uidrange U-U lookup main`, IPv4 and IPv6, for each `bypass_uids` entry | whole users bypass the tunnel |
| 7113 | `from all lookup 7113`, IPv4 and IPv6 | everything else is captured |

Rules carry no fwmark mask, and `suppress_prefixlength` only where shown. `exclude` wins over
`include` because 7112 is evaluated before 7113. The rule priorities and the table
are nettun's: the purge at start removes anything found there.

## Socket protection

`setsockopt(SO_MARK, 0x6e74)` on each socket nettun opens for the built-in SOCKS5
transport (the TCP connection to the proxy, the UDP relay socket), before it
connects or binds, and on each socket a host transport passes to
`nettun_protect_socket` while the tunnel is connected. Marked sockets match the
7112 rule and use the main table. `SO_MARK` needs `CAP_NET_ADMIN`; a refusal is
reported as a `permission` error. Users listed in `bypass_uids` need no marking.

## DNS

Nothing is touched when `dns` is empty (the default). Otherwise nettun tries
systemd-resolved first and falls back to editing `/etc/resolv.conf` only when
resolved is absent: the D-Bus error says the service is unknown, has no owner, is
masked, or the system bus cannot be reached. Any other resolved error, such as a
polkit denial, fails the start.

With resolved running, `/etc/resolv.conf` is replaced as well unless it names
resolved's stub (`127.0.0.53`, `127.0.0.54`) and nothing else. Applications read
that file, so one that names other servers (a static file, one written by a
network manager, a link to resolved's list of upstream servers, the stub with a
fallback next to it) sends their queries to those servers whatever resolved was
told, and to the physical network when the server is the router and the local
network is left direct. Both mechanisms then apply for the session, and a failure
to replace the file fails the start. A file naming no server is left alone.

**systemd-resolved** (`org.freedesktop.resolve1.Manager` on the system bus), on the
device's link index, in order: `SetLinkDNS` with the configured servers,
`SetLinkDomains` with `~.` (route all names here), `SetLinkDefaultRoute(true)`.
Nothing else: no DNS-over-TLS, DNSSEC or LLMNR setting. On stop: `RevertLink`;
"no such link" is ignored because the link is normally already gone. resolved
forgets per-link settings when the link disappears, so a crash leaves nothing.

**/etc/resolv.conf**: the original is moved to `/etc/resolv.conf.nettun-backup`
(a `rename`, so a symlink stays a symlink), and a new file is written atomically
(`/etc/resolv.nettun-tmp`, then `rename`) containing a marker line
(`# Generated by nettun; the original is restored when the tunnel stops.`), one
`nameserver` line per configured server, and the original's `search` and `domain`
lines. Every 2 seconds the file is checked: if it no longer starts with the marker
(a network manager rewrote it, replaced it by a symlink, or deleted it) it is
written again with nettun's servers and the current file's `search` and `domain`
lines, so newer search domains are kept; the backup is not touched. On stop the
backup is moved back, or the file removed if there was none. After a crash the
backup stays; the next start restores it before anything else.

## Reverse-path filtering

With `net.ipv4.conf.*.rp_filter=1` (strict; the default on RHEL-family systems) the
kernel drops a packet unless the route back to its source leaves through the
interface it arrived on. That lookup carries neither the mark nor the owner of the
receiving socket, so it follows the capture rule into the device, and every reply
to a socket that bypasses the tunnel is dropped: the tunnel would carry nothing.

At start, unless `linux.loosen_rp_filter` is `false`: if `conf/all/rp_filter` is 1,
or it is 0 and some interface other than `lo` (or `default`, which new interfaces
copy) is at 1, nettun writes the original value of `conf/all/rp_filter` to
`/run/nettun/rp_filter` and then sets `net.ipv4.conf.all.rp_filter=2` (loose). The
effective value of an interface is the higher of `all` and its own, so this
loosens every interface and nothing else is written. Loose filtering still drops
packets whose source has no route at all. If the record or the setting cannot be
written, nothing is changed and a warning says so. With the option off, a warning
reports strict filtering and nothing is changed.

At stop, and at every teardown before a reconnect, the recorded value is written
back if the setting is still 2 (a value something else set meanwhile is kept) and
the record is removed.

## Network monitor

An rtnetlink subscription to link, address, route and rule changes of both
families. Events are debounced for 300 ms. The deletion of nettun's own interface
ends the session (the engine reconnects or tears down, see the common page). Any
other change emits a `network_changed` event and re-adds every route and rule of
the session, ignoring "already exists". Changes in the 500 ms after a re-assert,
which include nettun's own, emit no event; the routes and rules are re-asserted
once more when that window closes. The DNS settings and the IPv6 address are not re-asserted (the
file DNS has its own 2-second check).

## Kill switch

`kill_switch` adds the metric-4096 `unreachable` routes above, behind the device
routes in table 7113. When the device disappears its routes go with it and the
captured prefixes hit the unreachable routes instead of falling through to the main
table. A *reconnect* teardown keeps every rule and route and the next attempt
adopts them ("already exists" counts as installed); a stop removes the session's
own rules and routes; giving up reconnecting, or stopping while reconnecting with no
session up, purges everything at priorities 7112 and 7113 and in table 7113. A
start without the flag purges the same, so a kill switch left by a crashed run ends
at the next start. A start with the flag purges too, but only after its own rules
and routes are up, so capture never lapses: whatever an earlier run installed at
those priorities or in that table under a different configuration (a bypass for a
user or a prefix no longer listed) is removed then, each removal logged with its
selector.

## Stop: order of removal

1. The relay is cancelled (2 s for it to finish, 3 s for its connections), then the
   device descriptor is closed: the kernel removes the interface, its address and
   its device routes.
2. The monitor stops; the DNS re-assert task stops.
3. DNS is reverted (`RevertLink`, or the backup moved back).
4. Rules are deleted in reverse order of installation, then routes in reverse
   order; "no such process" is ignored.
5. Reverse-path filtering is restored if it was loosened.

Steps 3 and 4 wait for systemd-resolved and for the kernel; each is given 5 s. One
that does not finish is logged at warning level and what it would have removed is
left as after a crash, for the next start or a cleanup. At start, configuring DNS
through systemd-resolved is given 10 s and then fails the start with a `dns` error.

## After a crash

Left behind: the rules at 7112 and 7113 and the `unreachable` routes in table 7113
(with the default configuration, `unreachable ::/0`, so IPv6 stays unreachable for
unmarked, non-bypassed traffic until cleanup; with `kill_switch`, IPv4 too), the
nettun-written `/etc/resolv.conf` with its backup, possibly
`/etc/resolv.nettun-tmp` if the crash fell between its write and the rename, and,
if it was strict, `net.ipv4.conf.all.rp_filter` at 2 with its record in
`/run/nettun/rp_filter`. The
device, its address and its device routes are gone with the process. The next
start restores `/etc/resolv.conf` and reverse-path filtering and purges the rules
and routes (with `kill_switch`, after installing its own); `nettun --cleanup` or
`nettun_cleanup` does the same without starting. Rules, routes, the sysctl and its
record do not survive a reboot; the resolv.conf files
do, until the next start or until something else rewrites the file.

## After a reboot without a stop

A machine shut down or power-cycled while the tunnel is up counts as a crash, with
one difference: the reboot itself removes the device, the rules, the routes and the
sysctl. Routing is therefore back to normal at boot, which is not what a client
that leaves a device and its routes configured persistently gets.

What does survive is on disk, and only where nettun replaced the file (no
systemd-resolved, or a file that did not point at it): the
`/etc/resolv.conf` nettun wrote, next to the backup of the original. Until
something restores it, the machine resolves through the servers of a tunnel that
no longer exists. Those are harmless when they are public resolvers and break
every lookup when they are the device's gateway address, which split tunneling by
name requires. What was set through systemd-resolved never survives: the settings
were on the link.

A host that uses the `/etc/resolv.conf` mode should therefore run the cleanup at
boot, before the network is used, and not wait for the user to start the tunnel
again. It is idempotent and does nothing when there is nothing to clean:

```ini
# /etc/systemd/system/nettun-cleanup.service
[Unit]
Description=Remove what a nettun session interrupted by a reboot left behind
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/bin/nettun --cleanup

[Install]
WantedBy=multi-user.target
```

A host that embeds the library calls `nettun_cleanup` with its configuration from
whatever it runs at boot (its privileged helper, typically). The options or the
configuration must name the same `routing_table` and `rule_priority` as the
sessions do when those are not the defaults; the resolv.conf restore does not
depend on them.

## Privileges

Creating the device, the `SIOCSIF*` ioctls, every rtnetlink change and `SO_MARK`
need `CAP_NET_ADMIN`; resolved's `SetLink*` calls are polkit-authorised (root is
allowed); the file DNS needs write access to `/etc`. Without them the start fails
at device creation, the first privileged step, with a `permission` error.

## Files

`/etc/resolv.conf`, `/etc/resolv.conf.nettun-backup` and `/etc/resolv.nettun-tmp`
are the only files nettun writes on Linux, and only when `dns` is configured and
resolved is absent or `/etc/resolv.conf` does not point at it. No log file is written.
