# AGENTS.md

Guidance for AI coding agents and new contributors working in this repository.

## What this is

`nettun` is transport-agnostic VPN tunnel plumbing written in Rust with a C ABI. It
owns the TUN device, routes, DNS, socket protection and a userspace TCP/IP relay. It
does **not** implement any VPN protocol: packets leaving the device go to a
`Transport`, which is code supplied by the host in one of three shapes (`Dialers`,
`Packets`, `DeviceHandoff`; see `crates/nettun-core/src/transport/mod.rs`). The
built-in SOCKS5 client is one `Dialers` implementation and exists for testing. The first consumer is the Outline client, where it replaces per-platform
tunnel code; the library itself stays neutral and must never depend on Outline.

Terminology follows the Outline SDK: a *transport* dials streams and listens for
packets (`StreamDialer::dial_stream`, `PacketListener::listen_packet`, `StreamConn`,
`PacketConn`). Do not reintroduce "upstream", "backend" or "outbound". Transports are
never configuration: `TunnelConfig` describes the device only.

## Layout

- `crates/nettun-core`: the library. `tunnel.rs` is the engine (sync API over an
  internal tokio runtime, three start modes), `device.rs` the device as a packet
  stream (TUN or host-driven pipe), `netstack/` the relay (`mod.rs` is the per-flow
  dispatch, `tcp`, `udp`, `icmp`, `packets`, `counters` one concern each), `transport/` the traits and the SOCKS5 implementation,
  `platform/` one module per OS behind `cfg`, selected in `platform/mod.rs`.
- `crates/nettun-ffi`: the C ABI. `cdylib` + `staticlib`, JSON in, JSON out, one event
  callback, an optional log callback (`nettun_init_logging_with_sink`, for hosts
  without a useful stderr), and `nettun_transport`, a function table with one field set per shape
  (`src/transport/` adapts it to the core traits: `mod.rs` holds the C-visible types
  and `build`, which validates a vtable and picks the adapter; `dialers.rs` dispatches
  the `Dialers` shape to `handoff.rs` (sockets), `blocking.rs` (blocking callbacks on
  the blocking pool) or `nonblocking.rs` (callbacks with `nettun_transport_wake`,
  which is what the Go binding uses); `packets.rs` and `device.rs` are the other two
  shapes). `include/nettun.h` is
  generated, never hand-edited.
- `crates/nettun-socks5`: the SOCKS5 client, the reference `Dialers` transport.
- `crates/nettun-cli`: `nettun` binary used by the VM test and for manual runs.
- `crates/nettun-winsmoke`: Windows-only smoke test for the VM harness (creates and
  removes a Wintun adapter; no routes).
- `crates/nettun-ffi/tests/abi`: the C ABI exercised in-process, in seconds, with no
  device and no privileges: a host-driven device (`nettun_start_with_packets`), fake
  transports in every shape (`fakes.rs`), and a userspace client that speaks enough
  IP, ICMP, UDP and TCP to drive the relay (`wire.rs`). Argument validation, states
  and events, counters, reconnection, the log sink, half-closes and dial failures
  are covered here; put new ABI behaviour here first, the VM tests prove the
  platform plumbing.
- `tests/c`: C consumer of the ABI, built and run inside the Linux VM test and, for
  the `socks5` and `callbacks` modes, the Windows one.
- `bindings/`: one hand-written wrapper per language over the C ABI, each with a
  conformance program run by the VM test; see `bindings/README.md`. Each binding's
  configuration type is checked against `crates/nettun-ffi/fixtures/config.json`
  (every field, non-default values): a Rust test keeps the fixture exact, Go, JS
  and Kotlin each prove their type mirrors it. A new config field goes into the
  Rust struct, the fixture, then every binding, each step failing until the next. `bindings/go` is
  a cgo module (path `nettun`, consumed via `replace`); `bindings/kotlin` an Android
  library with a JNI shim (consumed as a Gradle composite build; `Dialers` are suspend
  functions bridged to the non-blocking callback shape); `bindings/js` a TypeScript
  package over koffi (`Dialers` over the non-blocking shape, Node sockets) (`npm install && npm run build` in it for local use;
  `nix/packages.nix` pins `npmDepsHash`, which changes with `package-lock.json`).
- `examples/go-outline`: Go host application using the Outline SDK (Shadowsocks) as the
  transport through the Go binding; built with `buildGoModule` and run in the VM test
  against a Shadowsocks server VM. Update `vendorHash` in `nix/packages.nix` for it when a
  `go.mod` changes **or anything under `bindings/go` does** (its vendored modules
  include the binding, through the `replace`), and for the binding's conformance
  program when its `go.mod` changes: build once with a fake hash and copy the
  reported one. A build that passes locally proves nothing here, since Nix reuses
  the modules it already fetched under the old hash; `nix build
  .#goOutlineExample.goModules --rebuild` checks for real.
- `examples/desktop`: the multi-protocol desktop client. `backend/` is a Go program
  on the Go binding whose `tunnel` package is a protocol registry (Outline SDK,
  WireGuard via wireguard-go, SSH, a custom ChaCha20 IP-over-UDP tunnel with its
  server, the SDK's lwIP stack, SOCKS5), run headless by the VM test and over a
  JSON-lines control socket by the Electron app in `app/` (TypeScript; main
  process, preload bridge, one page; `dist/cli.js` is the same client without
  Electron, packaged as `desktopCli` for the VM test). The backend is built with
  `buildGoModule` (`proxyVendor`, since vendoring drops lwIP's C sources); update
  `vendorHash` as for the other Go programs, `npmDepsHash` for the app.
- `examples/android`: sample app on the Kotlin binding (composite build). A `VpnService`
  hands its descriptor to nettun with `startWithFd` and `VpnService.protect` as the
  protector, with either the built-in SOCKS5 transport or a Kotlin SOCKS5 `Dialers`
  transport. `run-emulator.sh` builds it, boots a headless emulator, runs both and
  prints the evidence. nettun logs reach logcat (tag `nettun`).
- `bindings/capacitor`: Capacitor plugin (TypeScript API + Android module on the Kotlin
  binding). Control plane only: transports by name, native `VpnService`, events over
  the bridge. `transport.type: "backend"` runs one of the desktop backend's protocols
  through its gomobile AAR (`examples/desktop/backend/build-android.sh` writes
  `android/libs/nettun-tunnel.aar`; the plugin compiles against it from
  `src/backend`, or against the `src/nobackend` stand-in without it, since a library
  cannot bundle a local AAR, and the app adds the AAR itself). Its `VpnService`
  replaces `split.direct_upstream: "system"` with the active network's resolvers
  before establishing the device (`SystemResolvers` in the Kotlin binding; refused
  while private DNS is active), since nettun cannot see the network there, and applies `routes` (include, exclude,
  `local_network`) through `LocalNetwork`. iOS waits for
  `bindings/swift`. `examples/capacitor` is its sample app: the desktop
  app's page on a phone (protocols, the options Android lets a host set, excluded
  apps, split by name, leak check), which also runs its own check when the emulator
  script asks (`AUTO`: connect on load, probe, stop); `run-emulator.sh` generates
  the Capacitor project, patches it (Kotlin plugin, composite build, minSdk 26, the
  AAR), builds and runs that check headless against a Shadowsocks server on the
  host through the backend's Outline protocol (`BACKEND=` for the built-in SOCKS5
  client against microsocks, `SHOW=1` for a window); `run-emulator.sh app` runs the
  interactive app in a visible emulator until Ctrl-C; `run-emulator.sh phone` installs
  it on a phone over USB with the servers reached at this machine's LAN address. Capacitor 8 needs SDK 36 and
  Java 21.
- `docs/`: the documentation site (Docusaurus; pages under `docs/docs/`, built by
  `nix build .#docs` and in CI; after changing `docs/package-lock.json` update
  `npmDepsHash` in `nix/packages.nix`). `docs/docs/system-effects/` lists, per
  platform, every change nettun makes to the machine, how it is reverted and what a
  crash leaves. Update the page of a platform in the same commit as any change to its
  adapter; these pages are what auditors read.
- `scripts/windows`: answer file, first-boot script and QEMU driver for the Windows VM,
  plus `test.sh` and its SOCKS5 and DNS stubs for the Windows end-to-end test.
- `flake.nix` wires together `nix/`: `toolchain.nix` (Rust), `android.nix` (SDK),
  `packages.nix` (library, C ABI test, Go programs), `lint.nix` (the static checks),
  `workflows.nix` (CI workflow lint), `shell.nix` (dev shell), `windows-cross.nix`
  (the Windows cross-link settings, also the small `nix develop .#windows` shell CI
  builds with, which leaves the Android SDK out) and
  `vm-test.nix` (the NixOS VM test; its script is `nix/vm-test/test.py`, a real Python
  file with `PROXY_UID`, `SS_PASSWORD` and `SS_CIPHER` prepended by Nix).

## Commands

Everything runs inside `nix develop` (or direnv with the provided `.envrc`).
`Taskfile.yml` names the common operations (`task --list`; `task lint`, `task test`,
`task e2e`, `task docs:start`, ...); the commands below are what those tasks run.

- Build: `cargo build --workspace`
- Unit tests: `cargo test --workspace` (includes the ABI tests; alone:
  `cargo test -p nettun-ffi --test abi`, with `NETTUN_TEST_LOG=debug` and
  `-- --nocapture` to see nettun's logs when one fails)
- Lint, must be clean: `cargo clippy --workspace --all-targets -- -D warnings`. The
  lint policy is the `[workspace.lints]` tables in `Cargo.toml` (clippy pedantic,
  `unwrap`/`panic`/`todo` denied, every `unsafe` block carries a `// SAFETY:`
  comment, every public item a doc comment) plus `clippy.toml`; each allowed lint
  there has a reason next to it. Allow a lint at a single site only with a comment
  saying why. Clippy also runs for the Android and Windows targets, which need no
  linker: `cargo clippy -p nettun-ffi --target aarch64-linux-android -- -D warnings`
  and `cargo clippy -p nettun-ffi -p nettun-cli -p nettun-winsmoke --target
  x86_64-pc-windows-gnu -- -D warnings`.
- Format: `cargo fmt --all`
- Licence headers: `scripts/check-headers.sh`. Dependency policy (permissive licences,
  crates.io only): `cargo deny check` against `deny.toml`.
- All of the above as one sandboxed check: `nix build .#checks.x86_64-linux.lint -L`
  (`nix/lint.nix`; also part of `nix flake check`), which also type-checks the macOS
  and iOS targets, runs rustdoc with warnings as errors for every target (private
  items included: `RUSTDOCFLAGS="-D warnings" cargo doc -p nettun-core -p nettun-socks5
  -p nettun-ffi --no-deps --document-private-items [--target ...]`) and diffs the
  generated C header. A module with its own `//!` comment gets no `///` on its `mod`
  line: rustdoc joins the two and resolves every link from the parent. It builds with `--profile lint`,
  see the comment on that profile in `Cargo.toml`.
- CI is `.github/workflows/ci.yml`: the flake checks (lint, Android builds, the VM
  test with KVM), a Windows cross-link, and native `cargo build`/`cargo test` on
  Linux, macOS and Windows runners. Actions are pinned by commit SHA; the workflow
  itself is checked by actionlint and zizmor (`nix build .#checks.x86_64-linux.workflows`,
  or run both tools from the dev shell on `.github/workflows`).
- Cross checks: `cargo check -p nettun-ffi --target aarch64-linux-android` and
  `--target x86_64-pc-windows-gnu`
- Android libraries (NDK in the dev shell; the flake accepts the SDK license):
  `cargo ndk -t arm64-v8a -t x86_64 -o target/android build -p nettun-ffi --release`
- Android builds without the emulator, as flake checks (`nix flake check` or
  `nix build .#androidLib .#kotlinAar .#androidSample .#capacitorPlugin`): the library
  cross-built with cargo-ndk, the Kotlin AAR, the sample APK and the Capacitor module
  (`nix/android-packages.nix`). Gradle dependencies come from a `deps.json` lockfile
  next to each Gradle project; after changing Gradle files or plugin versions refresh
  it with `$(nix build .#kotlinAar.mitmCache.updateScript --print-out-paths --no-link)`
  (same for `androidSample` and `capacitorPlugin`). The sample locks its debug
  build only: a release build runs lint, which downloads a Google index that
  changes in place and breaks the lockfile.
- Desktop example: `cd examples/desktop/backend && go build -o nettun-backend ./cmd/nettun-backend`,
  then `cd ../app && npm install && npm run build && npm start` (Electron from
  nixpkgs; `NETTUN_NO_ELEVATE=1` in a root shell or VM, `NETTUN_SCREENSHOT=f.png`
  for a headless capture). Never connect on the host: that starts a tunnel.
- Android sample app end to end (emulator, needs KVM): `examples/android/run-emulator.sh`
  (`PROBE`, `LOG` and `WAIT` environment variables; the default probe needs working
  DNS through the proxy, `PROBE=http://1.1.1.1/` does not).
- Capacitor sample end to end (same emulator): `examples/capacitor/run-emulator.sh`.
  Gradle needs `-Pandroid.aapt2FromMavenOverride=$ANDROID_HOME/build-tools/35.0.0/aapt2`
  on NixOS and the NDK, CMake and build-tools versions pinned in `app/build.gradle.kts`
  to those in the read-only nix SDK; the AVD is written by hand because `avdmanager`
  cannot read device profiles from the nix system image.
- Regenerate the header after any change to `nettun-ffi`:
  `cbindgen --config cbindgen.toml --crate nettun-ffi --output crates/nettun-ffi/include/nettun.h`
- End-to-end test in QEMU: `nix build .#checks.x86_64-linux.e2e -L`. Forty-two subtests:
  the CLI tunnel (bring-up, traffic, clean stop, crash recovery, split tunneling, IPv6,
  network-monitor self-heal, reconnect after device loss, kill switch, cleanup on
  request after a crash, split tunneling by name and its "system" resolvers, split
  by address at the relay, the local network left direct, strict reverse-path
  filtering loosened and restored), the desktop
  backend's five protocols against fixtures on the server node (and its split by
  name over socks5) and the desktop app's
  control client driving it, the C ABI in all three
  transport shapes, the Go and JS bindings, the Go host with the Outline SDK over
  Shadowsocks (by address, and by a name resolved while the tunnel is up), DNS through `/etc/resolv.conf` on a client without resolved (and on one with
  resolved whose file does not point at it), and a
  client booted with `ipv6.disable=1` (node `v4only`; nodes are numbered in name
  order and the script knows the server as 192.168.1.3, so name new ones after
  `server`).
- Windows VM harness (`scripts/windows/vm.sh`, needs a Windows 11 ISO at `$WIN_ISO`):
  `vm.sh build` once, then `vm.sh start`, `vm.sh ssh <powershell>`, `vm.sh scp`,
  `vm.sh screenshot`, `vm.sh stop`, `vm.sh reset`. Windows binaries cross-link from the
  dev shell: `cargo build -p nettun-cli --release --target x86_64-pc-windows-gnu`
  (and the same for `nettun-ffi` to get `nettun.dll`). `wintun.dll` is not in the repo;
  download it from wintun.net next to the binary.
- Windows end-to-end test: `scripts/windows/test.sh` (needs the base image and
  `wintun.dll` at `$WINTUN_DLL`; for a second Windows release build another image
  with `VM_DIR`, `SSH_PORT`, `WIN_ISO`, `WIN_IMAGE_NAME` and `WIN_UI_LANGUAGE` as
  documented in `vm.sh`, then run the test with the same `VM_DIR` and `SSH_PORT`). Boots the VM isolated from the host network with a
  SOCKS5 stub (`socks-stub.py`) and a DNS-over-TCP stub (`dns-stub.py`) behind QEMU
  guest forwards, and runs the CLI in several sessions: full tunnel with DNS (routes,
  metric 0, HTTP probe through the tunnel,
  ICMP echo to the gateway, DNS to the physical resolver refused while DNS to the
  device is allowed, clean stop), a session with the probe excluded that is then
  killed without teardown with the kill switch on (its filters must outlive the
  process and block a direct connection), a fresh session after the crash that
  removes them, a crashed kill-switch run cleaned up on request with `--cleanup`,
  a session started without a physical default route (its exclude route is added
  when the default route returns), the local network (an on-link route for public
  addresses is shadowed on the device, the local subnet stays direct, and is
  shadowed too when captured),
  then the C consumer
  (`tests/c`, cross-linked against `nettun.dll`) with the built-in SOCKS5 transport
  and with the blocking-callback dialers, the desktop backend over `nettun.dll`
  (its proxy by address, then by name through the SDK's SOCKS5 dialer with the
  name resolved by the physical adapter's resolver, then, like the CLI before it,
  through a proxy that only a second adapter without default route reaches), and
  split by name with `--split-direct-upstream system` (the physical adapter's
  resolver, pointed at the DNS stub, is discovered and resolves the excluded name,
  which is reached directly). The stub's own /32 is routed into the
  device in every session, so a passing probe proves socket protection
  (`IP_UNICAST_IF`) overrides the device route.

## Hard rules

- **Never start a tunnel on the host.** It captures all traffic of the machine, and a
  process that dies without teardown leaves policy rules and an IPv6 blackhole behind.
  This has taken a developer machine offline once. Every end-to-end or manual test
  runs inside the NixOS VM test (`checks.e2e`), which has its own client and server
  VMs and a SOCKS proxy running as a bypass uid. Extend `nix/vm-test/test.py`
  instead of writing shell scripts that touch the host.
- Keep the C ABI stable and minimal: strings and JSON only, no structs across the
  boundary, every fallible call returns `nettun_error_code`, panics are caught.
- Platform code lives only under `platform/<os>/`. The engine, relay and transports
  must compile on every target without `cfg` branches.
- The Linux adapter owns rule priorities `rule_priority` and `rule_priority - 1` and
  routing table `routing_table`; startup purges anything found there.
- Dependencies must be permissively licensed (Apache-2.0, MIT, BSD). No GPL, which
  rules out copying from GPL-licensed VPN clients: read them for reference only.
- Every Rust source file starts with the Outline Apache-2.0 header (copy it from an
  existing file). Commit messages use conventional commits with the crate or module as
  scope: `feat(linux): ...`, `fix(socks5): ...`, `docs(ffi): ...`.

## Platform status

| Platform | Device | Routes / DNS | Socket protection | State |
|---|---|---|---|---|
| Linux | `/dev/net/tun` via `tun` | rtnetlink policy rules (+ `kill_switch` blackholes), resolved over D-Bus or `/etc/resolv.conf` | `SO_MARK` + uid bypass | working, VM-tested |
| Android | host fd via `start_with_fd` | host (`VpnService.Builder`) | `VpnService.protect` via callback | working, emulator-tested |
| macOS | host fd via `start_with_fd` | host | host callback | compiles, untested |
| iOS | host packets via `start_with_packets` | host | host callback | compiles, untested |
| Windows | Wintun via `tun` | IP Helper routes at metric 0, DNS via `tun` + WFP leak filter (+ `kill_switch` WFP block) | `IP_UNICAST_IF` to the physical interface | working, VM-tested on 10 and 11 |

Transport shapes: `DeviceHandoff` needs a descriptor-backed device and is refused
on Windows at `nettun_new` (Wintun has none to hand over). All three are exercised
in the Linux VM test through the C ABI:
`Dialers` via SOCKS5 and via blocking callbacks on plain protected sockets, `Packets`
via a socketpair reflector answering ICMP echo, and `DeviceHandoff` via a consumer
reading the tun fd. The non-blocking callback shape is covered by the Go and JS bindings'
subtests and the Outline SDK example.

`kill_switch` (Linux): every captured prefix also gets an `unreachable` route in the
nettun table at metric 4096, behind the device route, so when the device disappears
lookups hit the blackhole instead of falling through to the main table. A reconnect
teardown keeps the rules and blackhole routes (the device routes die with the
device) and the next session reuses them instead of purging, so capture never lapses
between sessions; a stop, or giving up reconnecting, removes them. A start without
the flag purges whatever a kill-switch run left; a start with it purges what does
not belong to its configuration once its own state is up. Every purge logs each
rule and route it removes, with its selector. Host-provided devices (`start_with_fd`,
`start_with_packets`) and Windows refuse the flag.

Strict reverse-path filtering (`rp_filter=1`, the RHEL-family default) drops every
reply to a socket that bypasses the tunnel, because the kernel's reverse lookup
carries neither mark nor uid and follows the capture rule into the device. The
Linux session therefore sets `net.ipv4.conf.all.rp_filter=2` for its duration when
any interface is strict (`linux.loosen_rp_filter`, default on; `rpfilter.rs`), with
the original value recorded in `/run/nettun/rp_filter` and restored at stop, at the
next start or on cleanup.

The local network (`routes.local_network`, default `direct`): on-link destinations
in the private ranges stay on the physical network, and nothing outside those
ranges does, whatever on-link route the network hands out. Linux: one rule per
range at `rule_priority - 1`, `lookup main suppress_prefixlength 0`, plus `224.0.0.0/4`
and `255.255.255.255` to `main` so that discovery from a socket naming no
interface leaves on the physical network (`nix/vm-test/discovery.py` is the probe). Windows, where
the more specific route always wins: a *shadow* route on the device for every
on-link prefix of another interface that is captured and not left direct, and
under `direct` the device's own multicast and broadcast routes get metric 9000 so
that discovery prefers the physical interface. Android, where
the host owns the routes: `LocalNetwork` in the Kotlin binding reads the on-link
private prefixes of the active network and cuts them out of the routes given to
`VpnService.Builder` (prefix arithmetic, no `excludeRoute`, so any API level); the
Capacitor plugin's `VpnService` does it, and its emulator run checks that
`10.0.2.0/24` stayed out. The VM
tests' fixtures sit on the clients' own subnet, so every test configuration sets
`tunnel`; the subtests "local network" (Linux) and run 3d (Windows) run the default.

Linux DNS goes through systemd-resolved (D-Bus) when it runs and replaces
`/etc/resolv.conf` for the session otherwise, and also when resolved runs but the
file names anything other than its stub, since applications read the file (original moved to
`/etc/resolv.conf.nettun-backup`, restored on stop and at the next start after a
crash); a network manager rewriting the file mid-session is undone within two
seconds by a poll (rewrites are not netlink events), keeping its newer search
domains.

Windows has no policy routing: the device gets interface metric 0 and a metric-0
route per included prefix, excluded prefixes get a route through the physical default
gateway (moved by the monitor when the gateway changes), and protected sockets bind to
the physical interface that routes to their destination (the default route's when
none is known). The relay must run elevated; `start_with_fd` is
unavailable because Wintun has no descriptor to hand over. DNS servers go on the
adapter, and because Windows queries the servers of every interface in parallel, a
Windows Filtering Platform sublayer permits port 53 only on the device, on loopback
and from the embedding executable, and blocks it elsewhere (`windows.dns_filter`,
dynamic session so a crash removes it);
the resolver cache is flushed at start and stop (`windows.flush_dns_cache`).
`kill_switch` on Windows is a second, persistent WFP sublayer (`killswitch.rs`) that
blocks every connection in and out except on the device, loopback, DHCP, ICMPv6,
the ports in `windows.kill_switch_allow`, and anything the executable embedding nettun
does itself (WFP cannot see `IP_UNICAST_IF`, so the host's app id is the permit for
the transport's sockets; an app id is a path, so it covers every process started
from that file, and a host must not be a shared runtime such as `node.exe` nor let
unrelated traffic out of its executable). The filters survive a crash and the gap between reconnects;
a clean stop, giving up reconnecting, and the next start without the flag remove
them. They do not survive a reboot. The VM test keeps its SSH through
`--kill-switch-allow tcp:22`.

Split tunneling at the relay (`split` in the config; `Dialers` only;
`crates/nettun-core/src/split/`), by address and by name. By address: flows to the
listed `prefixes` take the non-default path, decided per flow, dialed directly
over protected sockets or through the transport; no route changes, so a country
list fits (the lookup is one hash probe per distinct prefix length,
`split/prefixes.rs`), and applications with their own resolver or address
literals are covered. By name: nettun answers DNS on the gateway address, names
under the rules get a synthetic address from `198.18.0.0/15` and are dialed by name
on their path when the connection arrives (directly over protected sockets, or
through the transport, which receives `host:port`); every other query is forwarded
over TCP to the upstream of the default path. `Destination` on `StreamDialer` is
how a name reaches a transport; the SOCKS5 client sends it as a domain. The VM
subtest "split by name" proves both paths against a resolver on the server node;
the ABI tests cover the resolver, both paths and the refusal of unmapped addresses.
The resolver answers Firefox's DNS-over-HTTPS canary domain with NXDOMAIN
(`split.firefox_canary`, default on) so a Firefox in its default mode uses the
system resolver. `direct_upstream` accepts `system`: the resolvers the network
handed out, read at start by the platform session (Linux: resolv.conf and the
resolved/NetworkManager upstream files; Windows: the default-route interfaces'
servers), refused with host-provided devices. Limits (documented in the site): applications with their own
encrypted resolver and address literals follow the default path.

The relay copies each TCP direction on its own and passes half-closes on: the
host's EOF becomes a FIN to the device, the device's FIN a shutdown of the host
stream. ipstack only sends that FIN from a `shutdown` poll made while the
connection is established with nothing in flight, and never wakes a pending one,
so the relay re-polls the close every 50 ms for up to two seconds
(`close_device_side`); without that a server closing right after its reply, or a
dial failing before the handshake's last ACK, left the device-side connection
half-open. The relay drops packets to multicast and broadcast destinations instead of dialing
them (Windows emits mDNS, LLMNR and SSDP into the device by the hundreds), and closes
a UDP flow that gets no answer within 15 s. With the blocking-callback shape every
idle `read_stream` or `recv_packet_from` holds one of tokio's 512 blocking threads
until its connection closes, so the C ABI caps that shape at 192 streams and 128
packet sockets at once (packet flows beyond that are refused, stream dials wait up
to 10 s); hosts with more concurrent flows should use the non-blocking shape.

A transport's server given by name: once the tunnel is up the system resolver
points at the tunnel, so a transport resolving its server there (the Outline SDK
does at every dial) waits on itself. The status JSON therefore carries
`system_resolvers` (what the platform session read at start, the same list as
`direct_upstream: "system"`; empty with host-provided devices), and the Go binding
turns it into `Tunnel.Resolver()`, a `net.Resolver` asking those resolvers over
protected sockets. The desktop backend's `Session.Dialer()` uses it and falls back
to the system resolver where the list is empty (Android). On Windows the DNS
filter's permit for the embedding executable is what lets those queries out; a
lookup through the DNS Client service is another process and stays blocked.

Protected sockets and their destination: `SocketProtector::protect` and
`nettun_protect_socket` take the address a socket is about to connect to, when
there is one. Linux ignores it (the mark gives per-packet routing through the main
table). Windows binds a socket to one interface, so it looks the destination up in
the forward table with the device left out (`interface_towards` in
`platform/windows/sys.rs`: longest prefix, lowest metric) and binds to that
interface; a server on a second adapter or behind another VPN is reached. Without a
destination the default route's interface is used, and a loopback destination is
left unbound. The Go binding's `Protect()` hook passes the address Go dials.
Windows run 6c proves it with a proxy stub on a second QEMU network (`VM_NET2`).

A crashed run's leftovers are removed by the next start of the same configuration
or on request: `nettun --cleanup` (same options as the run), `nettun_cleanup` in the
C ABI, `Cleanup`/`cleanup` in the Go and TypeScript bindings. Both VM tests prove
it (Linux subtest "cleaned up on request", Windows run 3b).

Known shortcuts to replace: the network monitor restores routing state and emits
`network_changed`; a failed session is re-established with jittered backoff (`reconnect` config)
but host-provided descriptors cannot be recreated; in dialer mode only ICMP echo to the
gateway address (`10.85.0.1` by default) is answered, all other ICMP is dropped.
The split-by-name resolver opens one TCP connection per forwarded query, which
through a proxy costs a proxy and a TCP handshake per name; deliberately left so
until measured on a phone through a real server (the Capacitor phase). If page
loads show it, first cache forwarded answers for their TTL, then pool the upstream
connections (RFC 7766 pipelining with query-id remapping); both fit in
`crates/nettun-core/src/split/dns.rs` without touching anything else.

## Roadmap

1. `bindings/swift`: a thin wrapper over `nettun.h` like the Go and TypeScript ones
   (Swift imports the C header through a module map, no shim), then the iOS half of
   the Capacitor plugin on it. Needs a Mac. UniFFI was considered and dropped: the C
   ABI is the one stability contract, Swift needs no generated layer, and UniFFI's
   marshalling would sit on the per-chunk read and write path of `Dialers`.
2. Outline integration: `examples/desktop/backend` is the shape (the SDK's dialers
   and its lwIP stack as nettun transports, in Go). What remains is on Outline's
   side: embedding the backend's `tunnel` package in their Go layer and moving
   the device plumbing of each platform to nettun.
3. The iOS half of the Capacitor phase: the same gomobile registry driven by a
   Network Extension through `start_with_packets`; needs a Mac. The Android half
   is done (`transport.type: "backend"`).
