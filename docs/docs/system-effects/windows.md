---
title: "Windows: what nettun does to the system"
sidebar_position: 3
---

Code: `crates/nettun-core/src/platform/windows/` (`mod.rs`, `routing.rs`, `dns.rs`,
`killswitch.rs`, `wfp.rs`, `protect.rs`, `monitor.rs`, `sys.rs`); the adapter comes
from the `tun` crate over `wintun-bindings`. Defaults from
`crates/nettun-core/src/config.rs`: interface `nettun0`, address `10.85.0.2/24`,
MTU 1500, routes `include: ["0.0.0.0/0", "::/0"]`, no `exclude`, no `dns`, no
`ipv6`, `windows.dns_filter: true`, `windows.flush_dns_cache: true`,
`kill_switch: false`. `start_with_fd` and the `DeviceHandoff` transport shape are
unsupported on Windows (Wintun has no descriptor to hand over or adopt);
`start_with_packets` runs the relay only, with a host protector, and refuses
`kill_switch`.

Windows has no policy routing, so capture works by metrics: the device gets
interface metric 0 and metric-0 routes, excluded prefixes get metric-0 routes
through the physical gateway, and protected sockets are bound to the physical
interface. Nothing on any other interface is modified.

## Order of operations at start

1. The Wintun adapter is created (or an existing adapter of that name reopened).
2. `kill_switch` set: the kill switch is installed (replacing any leftover of a
   previous run). Not set: filters left by a previous kill-switch run are removed,
   with a warning if any were.
3. Routes: first the purge of leftovers (routes on the device marked as nettun's,
   and the exclude routes in the route record), then the device's interface
   metric, the IPv6 address, the routes, then the route record is written.
4. DNS: if `dns` is non-empty, the servers were set on the adapter at creation; the
   leak filter is installed and the resolver cache flushed.
5. The network monitor starts; failure is a warning.

## The device

A Wintun adapter named `interface_name`, with the same string as its tunnel type;
its GUID is generated at creation, not fixed. `wintun.dll` is loaded from
`windows.wintun_path` or, when absent, the way `LoadLibrary` looks files up (the
executable's directory, system directories, `PATH`); its signature is not verified
by nettun. The `tun` crate first tries to open an existing adapter of that name,
then creates one, waits up to 5 s for its IPv4 interface, sets the address
(`CreateUnicastIpAddressEntry`, preferred, infinite lifetime), the DNS servers when
configured, and the MTU; the ring is Wintun's maximum, 64 MiB.

nettun then sets the adapter's IPv4 interface metric to 0 (`SetIpInterfaceEntry`,
automatic metric off) and, when any IPv6 prefix is included or `ipv6` is
configured, its IPv6 interface metric to 0, waiting up to 3 s for the IPv6
interface and only warning if the host has IPv6 disabled. With `ipv6` configured
the address is added with a preferred, infinite lifetime and removed at stop.

Closing the adapter at stop calls `WintunCloseAdapter`, and `wintun-bindings` also
deletes the adapter's entries under
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles` and
`...\NetworkList\Signatures\Unmanaged`. Wintun removes an adapter it created when
the creating process ends, crash included; nettun also handles an adapter left
behind, by reopening it and purging its routes. The Wintun driver itself stays
installed; nettun never removes it.

## Routes

Every route nettun adds has metric 0, protocol `NETMGMT` (how nettun recognises its
own routes later), and is created with `CreateIpForwardEntry2`; one that already
exists is adopted and removed at stop like the others.

| Route | Interface | Next hop |
|---|---|---|
| one per `include` prefix | the device | on-link |
| one per `exclude` prefix | the physical default-route interface | the physical default gateway |
| one *shadow* per on-link prefix of another interface that is captured, not excluded and not local network left direct | the device | on-link |

Windows always prefers the more specific route, and every interface has an on-link
route for its subnet. That keeps the local network reachable, and it would also let
a network take traffic out of the tunnel by announcing a subnet that covers public
addresses. A shadow is the same prefix on the device at metric 0, which wins on
metric. With `routes.local_network: direct` (the default) on-link prefixes inside
the private ranges get none and stay direct; with `tunnel` they are shadowed too,
which includes the subnets of virtual adapters (Hyper-V, WSL). Default routes, host
routes, multicast, loopback and link-local prefixes are never shadowed. Shadows are
added at start and by the monitor when the network brings new on-link prefixes;
one that cannot be added is a warning. They go with the adapter.

**Discovery routes.** Windows gives every interface, the device included, a route
for `224.0.0.0/4`, `255.255.255.255/32` and `ff00::/8` at route metric 256. With
interface metric 0 the device's would win, and multicast or broadcast from a
socket that names no interface (mDNS, SSDP and the like from an application)
would go into the device, where the relay drops it. With `routes.local_network:
direct` nettun changes the metric of those three routes *on the device* to 9000
(`SetIpForwardEntry2`), at start and again when the monitor runs, so the physical
interface's are preferred. The routes are the system's and go with the adapter;
nothing is changed on any other interface. A failure is a warning. With `tunnel`
they are left alone.

An exclude prefix has no route while the host has no physical default route of its
family (a start, or a reconnect, while offline); until then the prefix follows the
include routes into the device. The monitor adds its route when a default route
appears.

An IPv6 include without a device IPv6 address is still installed: those
destinations become unreachable rather than leaking around the tunnel. The
physical default route is the connected interface with the lowest route metric
plus interface metric among the `/0` routes not on the device; without one, exclude
routes wait for one, as described above, with a warning.

**Route record**: the registry value `<interface_name>` (`REG_SZ`) under
`HKLM\SOFTWARE\nettun\routes`, one line per exclude route,
`<luid> <prefix> <next hop>`. Exclude routes sit on the physical interface and
would outlive a crashed process, so the value records them; the next start deletes
the routes it lists and removes it. It is written after setup, rewritten when the
monitor moves or adds an exclude route, removed when there are no exclude routes
and at stop. A write failure is a warning. The record is acted on by an elevated
process, so it is kept where standard users cannot write (they can under
`%ProgramData%`, where it used to be a file); the key is volatile and goes at
reboot, as the routes do.

## Socket protection

Each socket nettun protects is bound to a physical interface with `IP_UNICAST_IF`
(IPv4, index in network byte order) or `IPV6_UNICAST_IF` (IPv6, plus a best-effort
binding of the other family on dual-stack sockets), before it connects or binds.
Nothing is written to the system: the binding is an option of the socket.

Which interface depends on the socket's destination, which nettun knows for the
sockets it opens and which a host passes to `nettun_protect_socket`. nettun reads
the routing table (`GetIpForwardTable2`), leaves out its own device, loopback
routes and disconnected interfaces, and takes the longest prefix that contains the
destination, the lowest metric (route plus interface) among equals. A server on a
second adapter or behind another VPN is therefore reached through that interface,
not through the default route's. The table is read at each protection; a socket
already bound keeps its interface. With no route to the destination the protection
fails with "no physical route to ... to bind the socket to".

A socket protected without a destination is bound to the interface of the best
physical default route, found as for exclude routes; without one the protection
fails with "no physical default route to bind the socket to". A socket whose
destination is a loopback address is left unbound: loopback never enters the device.

## DNS

Only when `dns` is non-empty. The servers go on the adapter through
`SetInterfaceDnsSettings`, with `wintun-bindings` falling back to the `NameServer`
registry value under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}`
(and `Tcpip6`), then to `netsh`. They belong to the adapter and go away with it.

**Leak filter** (`windows.dns_filter`, default on): Windows queries the resolvers of
every interface in parallel, so a Windows Filtering Platform sublayer limits port
53. Provider `6e657474-756e-4f75-746c-696e65310001` ("nettun"), sublayer
`...0002` ("nettun DNS", weight 65535), in a **dynamic** session: the filters vanish
when the session closes, at stop or when the process dies. At
`ALE_AUTH_CONNECT_V4` and `_V6`, for UDP and TCP: permit remote port 53 on the
device's interface (weight 15), permit remote port 53 to loopback (weight 15),
permit remote port 53 from the executable embedding nettun (weight 15, by app id,
so a transport can resolve its own server's name after the session is up, with
queries it sends itself to the network's resolver: a lookup through the system
resolver comes from the DNS Client service and follows the rules above; like the
kill switch's permit below, it covers every process started from that file), block
remote port 53 otherwise (weight 0). While connected, no other process on the host
reaches a resolver other than the device's or a local one.

**Resolver cache** (`windows.flush_dns_cache`, default on): `DnsFlushResolverCache`
from `dnsapi.dll` after the filter is installed and again after it is removed.

## Network monitor

`NotifyRouteChange2` and `NotifyIpInterfaceChange` for both families, debounced 300
ms. Deletion of the device's interface ends the
session (the engine reconnects or tears down). Any other route change, or an
interface appearing or disappearing, emits `network_changed` and re-asserts the
routes: exclude routes whose gateway or interface changed are moved to the new
default route, those that were waiting for a default route are added (the route
record is rewritten in both cases), every route missing is re-added. Notifications
in the 500 ms after a re-assert, which include nettun's own changes, emit no event;
the routes are re-asserted once more when that window closes.
Interface metric, IPv6 address, DNS and filters are not re-asserted.

## Kill switch

`kill_switch` installs a second WFP sublayer, in a **non-dynamic** session so that
it outlives the process: provider `6e657474-756e-4f75-746c-696e65310003` and
sublayer `...0004` ("nettun kill switch", weight 65534), at `ALE_AUTH_CONNECT_V4`,
`_V6` (outbound) and `ALE_AUTH_RECV_ACCEPT_V4`, `_V6` (inbound). Per layer, permits at
weight 15 and a block at weight 0:

| Permit | Layers | Condition |
|---|---|---|
| the tunnel device | all | local interface is the device |
| loopback | all | loopback flag |
| the host's executable | all | app id of the executable embedding nettun |
| ICMPv6 | v6 | protocol 58 |
| DHCPv6 | v6 | UDP, local port 546 inbound, remote port 547 outbound |
| DHCP | v4 | UDP, local port 68 inbound, remote port 67 outbound |
| each `windows.kill_switch_allow` entry | all | TCP or UDP, local port inbound, remote port outbound |
| block everything else | all | none |

The executable permit exists because WFP cannot see `IP_UNICAST_IF`: it is what
lets the transport's sockets out. An app id is the path of an executable, not a
process: the permit covers every socket of the host process and of **every other
process started from the same file**. A host with its own executable must not send
unrelated traffic from it; a host that is a shared runtime (`node.exe`,
`electron.exe`, `java.exe`, `python.exe`) lets every program run by that runtime
through the kill switch, and should ship nettun in an executable of its own. The
DNS filter's permit above has the same reach. There is no ICMPv4 permit. The kill switch is installed before the
routes and removed after them.

A *reconnect* teardown closes the session handle and leaves the filters in place;
the next attempt replaces them in one transaction (the new adapter may have a new
interface identifier). A stop deletes the provider's filters in all four layers,
then the sublayer and provider. Giving up reconnecting, or stopping between
attempts, removes them the same way; so does the next start without the flag. None
of the objects is flagged persistent in the filtering engine's store: they survive
the process but not a restart of the Base Filtering Engine service or a reboot.

## Stop: order of removal

1. The relay is cancelled (2 s), its connections closed (3 s).
2. The adapter is closed: Wintun removes it, with its address, device routes and
   DNS servers; the NetworkList registry entries are deleted.
3. The monitor stops.
4. The DNS filter's session closes (filters removed by the engine), the resolver
   cache is flushed.
5. Routes are deleted in reverse order, then the IPv6 address, then the route record.
6. The kill switch is removed (stop) or kept (reconnect), last so that capture
   never lapses while routes come down.

## After a crash

Left behind: the kill-switch filters if the flag was set (the host stays blocked
except for the permits until the next start or a filtering-engine restart), the
exclude routes on the physical interface, and the route record listing them. Gone
with the process: the adapter and everything on it, and the DNS filter. The next
start removes the recorded exclude routes and any nettun route still on an adapter
of that name, and replaces or removes the kill switch; `nettun --cleanup` or
`nettun_cleanup` removes the recorded routes, their record and the kill switch
without starting. Neither the routes nor their record survive a reboot.

## Privileges

An elevated process. nettun does not check elevation itself; without it, adapter
creation fails, IP Helper and filtering-engine calls return access denied, reported
as `permission` errors, and the route record cannot be written (a warning).

## Files and registry

Written by nettun: no file; the registry key `HKLM\SOFTWARE\nettun\routes`
(volatile) and its per-interface values.
Written by `wintun-bindings` on nettun's behalf: the `NameServer` registry values
above, only when `SetInterfaceDnsSettings` fails; deleted by it: the NetworkList
profile entries of the adapter. Loaded: `wintun.dll`, `dnsapi.dll`, `iphlpapi.dll`.
Wintun installs its driver into the driver store on first use and manages the
adapter's own device and network-configuration registry entries. In the filtering
engine: two providers, two sublayers, and the filters listed above.
