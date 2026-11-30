#!/usr/bin/env bash
# Copyright 2026 The Outline Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# End-to-end test of the Windows adapter in the VM harness (vm.sh). Builds the CLI
# for Windows, boots the VM isolated from the host network (`restrict=on`: only the
# SSH forward and the proxy stub below are reachable), and runs three sessions:
#
#   1. full tunnel with DNS: routes and metric on the adapter, HTTP probe through
#      the tunnel to a target only the proxy stub answers, ICMP echo to the gateway,
#      clean stop after --exit-after, adapter and reachability gone afterwards;
#   2. the probe prefix excluded, and the kill switch on (SSH allowed through it):
#      the probe must fail; then the process is killed without teardown, and the
#      kill switch must still block a direct connection to the stub;
#   3. a fresh session after the crash, without the flag, removes the kill switch
#      and works again;
#   3c. a session started without a physical default route: its excluded prefix
#      has no route until the default route returns, then gets one;
#   3d. the local network: an on-link route for public addresses gets a shadow on
#      the device and does not leave the tunnel, the local subnet stays direct;
#      then captured (`--local-network tunnel`), where the subnet is shadowed too;
#   4. the C ABI (nettun.dll and tests/c) with the built-in SOCKS5 transport;
#   5. the C ABI with the blocking-callback dialers on protected sockets;
#   6. the desktop example's Go backend (cgo over nettun.dll), socks5 protocol;
#   6b. the backend's proxy given by name, resolved while the tunnel is up;
#   6c. a proxy that only a second adapter reaches: protected sockets are bound to
#      the interface that routes to their destination (CLI, then the Go backend);
#   7. split by name with `--split-direct-upstream system`: the physical adapter's
#      resolver (a DNS stub behind a second guest forward) is discovered and used
#      to resolve the excluded name, which is then reached directly.
#
# The proxy stub (socks-stub.py) sits on the VM's subnet (QEMU only forwards guest
# connections to addresses inside it), so every session also routes the stub's own
# /32 into the device: the relay's connection to the proxy then only succeeds when
# socket protection confines it to the physical interface, where the stub is
# on-link, against a more specific route pointing into the device. Needs wintun.dll
# ($WINTUN_DLL) and the base image from `vm.sh build`. Run inside `nix develop`.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
VM_DIR="${VM_DIR:-$HOME/vms/win11}"
WINTUN_DLL="${WINTUN_DLL:-$VM_DIR/wintun/wintun/bin/amd64/wintun.dll}"
PROXY_IP=10.0.2.100
PROXY_PORT=1080
DNS_IP=10.0.2.53
PROBE=192.0.2.1
GATEWAY=10.85.0.1
LOG="$VM_DIR/socks-stub.log"
DNS_LOG="$VM_DIR/dns-stub.log"
# A second network on a second adapter, which carries no default route: only that
# adapter reaches the proxy stub on it (run 6c).
SIDE_NET=10.0.3.0/24
SIDE_PROXY_IP=10.0.3.100
SIDE_LOG="$VM_DIR/socks-stub-side.log"
vm="$HERE/vm.sh"

step() { echo; echo "== $*"; }
fail() { echo "FAIL: $*" >&2; echo "(VM left running for inspection: $vm ssh)" >&2; exit 1; }
ps1() { "$vm" ssh "$@"; }
probe() { ps1 "curl.exe -s -m ${1:-10} http://$PROBE/" 2>/dev/null || true; }

# What every session captures unless a run says otherwise: everything, and the
# stub's own address by a route more specific than its subnet's.
DEFAULT_INCLUDES="--include 0.0.0.0/0 --include ::/0 --include $PROXY_IP/32"

# Processes started with Start-Process die with the SSH session; WMI-created ones
# live on (and keep the session's elevated token).
start_tunnel() { # <stderr log name> <extra args...>
  local log="$1"; shift
  local args="--socks5 ${TUNNEL_PROXY:-$PROXY_IP}:$PROXY_PORT ${TUNNEL_INCLUDES:-$DEFAULT_INCLUDES} --log debug $*"
  ps1 "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c \"C:\\nettun\\nettun.exe $args 2> C:\\nettun\\$log\"'} | Out-Null"
}
wait_route() {
  for _ in $(seq 1 30); do
    if ps1 'Get-NetRoute -InterfaceAlias nettun0 -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Out-String' 2>/dev/null | grep -q "0.0.0.0/0"; then
      return 0
    fi
    sleep 1
  done
  return 1
}
running() { ps1 'Get-Process nettun -ErrorAction SilentlyContinue | Out-String' 2>/dev/null | grep -q nettun; }
wait_exit() {
  for _ in $(seq 1 60); do running || return 0; sleep 2; done
  return 1
}
# DNS filter probes against $1:53. A WFP block at the ALE connect layer refuses TCP
# connects with WSAEACCES ("forbidden") but lets UDP sends succeed and drops the
# datagram, so UDP is checked through WFP's own drop events (netevents; the event
# type is CLASSIFY_DROP on Windows 10 and PUBLIC_CLASSIFY_DROP on Windows 11).
udp53() { ps1 "\$u = New-Object System.Net.Sockets.UdpClient; try { \$u.Connect('$1', 53); [void]\$u.Send([byte[]](1,2,3), 3); 'sent' } catch { \$_.Exception.Message }" | tr -d '\r'; }
tcp53() { ps1 "\$c = New-Object System.Net.Sockets.TcpClient; \$r = \$c.BeginConnect('$1', 53, \$null, \$null); if (\$r.AsyncWaitHandle.WaitOne(3000)) { try { \$c.EndConnect(\$r); 'connected' } catch { \$_.Exception.Message } } else { 'timeout' }" | tr -d '\r'; }
drops53() { ps1 "netsh wfp show netevents file=C:\\nettun\\events.xml | Out-Null; [xml]\$x = Get-Content C:\\nettun\\events.xml; @(\$x.DocumentElement.item | Where-Object { \$_.type -like '*CLASSIFY_DROP' -and \$_.header.ipProtocol -eq '17' -and \$_.header.remoteAddrV4 -eq '$1' -and \$_.header.remotePort -eq '53' }).Count" | tr -d '\r'; }
# The stub answers a plain HTTP request on its own port: reachable directly over
# the physical interface, which the kill switch must prevent.
direct_probe() { ps1 "curl.exe -s -m ${1:-5} http://$PROXY_IP:$PROXY_PORT/" 2>/dev/null || true; }
ks_filters() { ps1 "netsh wfp show filters file=C:\\nettun\\ks.xml | Out-Null; @(Select-String -Path C:\\nettun\\ks.xml -Pattern 'nettun: kill switch').Count" | tr -d '\r'; }
# Whether the exclude routes of a session on nettun0 are on record (True/False).
route_record() { ps1 '$null -ne (Get-ItemProperty -Path HKLM:\SOFTWARE\nettun\routes -Name nettun0 -ErrorAction SilentlyContinue)' | tr -d '\r'; }
adapter_present() { ps1 'Get-NetAdapter -Name nettun0 -ErrorAction SilentlyContinue | Out-String' 2>/dev/null | grep -q nettun0; }
show_log() { echo "--- $1"; ps1 "Get-Content C:\\nettun\\$1 -ErrorAction SilentlyContinue" | tail -n "${2:-40}"; echo "---"; }

step "building nettun.exe, nettun.dll and the C consumer"
(cd "$ROOT" && cargo build -q -p nettun-cli -p nettun-ffi --release --target x86_64-pc-windows-gnu)
OUT="$ROOT/target/x86_64-pc-windows-gnu/release"
EXE="$OUT/nettun.exe"
# shellcheck disable=SC2086
"$CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER" -O2 -Wall -Wextra -I "$ROOT/crates/nettun-ffi/include" \
  -o "$OUT/nettun-abi-test.exe" "$ROOT/tests/c/nettun_abi_test.c" "$OUT/libnettun.dll.a" -lws2_32 $NETTUN_MINGW_LDFLAGS
(cd "$ROOT/examples/desktop/backend" && GOOS=windows GOARCH=amd64 CGO_ENABLED=1 \
  CC="$CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER" CGO_LDFLAGS="$NETTUN_MINGW_LDFLAGS" \
  go build -o "$OUT/nettun-backend.exe" ./cmd/nettun-backend)
[ -f "$WINTUN_DLL" ] || fail "wintun.dll not found at $WINTUN_DLL (download it from wintun.net)"

step "starting the VM isolated from the host, proxy stub at $PROXY_IP:$PROXY_PORT, DNS stub at $DNS_IP"
"$vm" stop >/dev/null 2>&1 || true
: > "$LOG"
: > "$DNS_LOG"
: > "$SIDE_LOG"
VM_NET2="net=$SIDE_NET,restrict=on,guestfwd=tcp:$SIDE_PROXY_IP:$PROXY_PORT-cmd:$(command -v python3) $HERE/socks-stub.py $SIDE_LOG" \
VM_NET_EXTRA=",restrict=on,guestfwd=tcp:$PROXY_IP:$PROXY_PORT-cmd:$(command -v python3) $HERE/socks-stub.py $LOG,guestfwd=tcp:$DNS_IP:53-cmd:$(command -v python3) $HERE/dns-stub.py $DNS_LOG $PROXY_IP" "$vm" start

step "installing binaries"
ps1 'New-Item -ItemType Directory -Force -Path C:\nettun | Out-Null; Remove-Item C:\nettun\run*.log -ErrorAction SilentlyContinue'
# QEMU's DHCP hands out no router in restricted mode; give the VM the default
# route a real machine has (until reboot), so there is a physical gateway to bind
# protected sockets to and to send excluded prefixes through.
ps1 'New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias Ethernet -NextHop 10.0.2.2 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null'
ps1 'Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Format-Table ifIndex,InterfaceAlias,NextHop,RouteMetric,InterfaceMetric -AutoSize | Out-String -Width 200'
"$vm" scp "$EXE" 'C:\nettun\nettun.exe'
"$vm" scp "$OUT/nettun.dll" 'C:\nettun\nettun.dll'
"$vm" scp "$OUT/nettun-abi-test.exe" 'C:\nettun\nettun-abi-test.exe'
"$vm" scp "$OUT/nettun-backend.exe" 'C:\nettun\nettun-backend.exe'
printf '{"protocol":"socks5","config":"%s:%s","tunnel":{"dns":["%s"],"routes":{"include":["0.0.0.0/0","::/0","%s/32"]}}}\n' "$PROXY_IP" "$PROXY_PORT" "$GATEWAY" "$PROXY_IP" > "$VM_DIR/backend.json"
"$vm" scp "$VM_DIR/backend.json" 'C:\nettun\backend.json'
# The same proxy stub named instead of addressed, through the Outline SDK's SOCKS5
# dialer (run 6b). The DNS stub speaks TCP only, hence resolver_tcp.
printf '{"protocol":"outline","config":"socks5://proxy.test:%s","resolver_tcp":true,"tunnel":{"dns":["%s"],"routes":{"include":["0.0.0.0/0","::/0","%s/32"]}}}\n' "$PROXY_PORT" "$GATEWAY" "$PROXY_IP" > "$VM_DIR/backend-name.json"
"$vm" scp "$VM_DIR/backend-name.json" 'C:\nettun\backend-name.json'
# The proxy on the second network, through the SDK's dialer (run 6c).
printf '{"protocol":"outline","config":"socks5://%s:%s","tunnel":{"dns":["%s"],"routes":{"include":["0.0.0.0/0","::/0","%s/32"]}}}\n' "$SIDE_PROXY_IP" "$PROXY_PORT" "$GATEWAY" "$SIDE_PROXY_IP" > "$VM_DIR/backend-side.json"
"$vm" scp "$VM_DIR/backend-side.json" 'C:\nettun\backend-side.json'
"$vm" scp "$WINTUN_DLL" 'C:\nettun\wintun.dll'
# Written locally and copied: quoting JSON on a remote PowerShell command line is
# not portable across OpenSSH versions.
printf '{"dns":["%s"],"routes":{"include":["0.0.0.0/0","::/0","%s/32"]}}\n' "$GATEWAY" "$PROXY_IP" > "$VM_DIR/abi.json"
"$vm" scp "$VM_DIR/abi.json" 'C:\nettun\abi.json'

step "baseline: probe target unreachable without the tunnel, DNS to the physical resolver allowed"
out="$(probe 5)"
[ -z "$out" ] || fail "probe reachable without the tunnel: $out"
out="$(direct_probe)"
echo "$out" | grep -q "nettun-ok direct" || fail "the stub is not reachable directly: $out"
[ "$(ks_filters)" = "0" ] || fail "kill switch filters present before any run"
ps1 'netsh wfp set options netevents=on | Out-Null'
out="$(tcp53 10.0.2.3)"
echo "$out" | grep -q forbidden && fail "tcp/53 to the physical resolver refused before the tunnel: $out"
drops_before="$(drops53 10.0.2.3)"
echo "tcp/53 to the physical resolver: $out; udp/53 drops so far: $drops_before"

step "run 1: full tunnel with DNS, clean stop after 45 s"
start_tunnel run1.log "--dns $GATEWAY --exit-after 45"
wait_route || { show_log run1.log; fail "device route never appeared"; }
ps1 'Get-NetRoute -InterfaceAlias nettun0 | Format-Table -AutoSize | Out-String -Width 200'
ps1 'Get-NetIPInterface -InterfaceAlias nettun0 | Format-Table -AutoSize | Out-String -Width 200; netsh interface ipv4 show interfaces'
ps1 'Get-DnsClientServerAddress -InterfaceAlias nettun0 -AddressFamily IPv4 | Format-Table -AutoSize | Out-String -Width 200'
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log run1.log; fail "probe did not go through the tunnel"; }
grep -q "connect $PROBE:80" "$LOG" || fail "proxy stub saw no CONNECT"
ps1 "ping -n 2 -w 2000 $GATEWAY" | grep -q "TTL=" || { show_log run1.log; fail "no ICMP echo from the gateway"; }
echo "gateway answers ping"
out="$(tcp53 10.0.2.3)"
echo "tcp/53 to the physical resolver: $out"
echo "$out" | grep -q "forbidden" || fail "TCP DNS to the physical resolver not blocked"
udp53 10.0.2.3 >/dev/null; sleep 1
drops_after="$(drops53 10.0.2.3)"
echo "udp/53 drops to the physical resolver: $drops_before before, $drops_after after a send"
[ "$drops_after" -gt "$drops_before" ] 2>/dev/null || fail "UDP DNS to the physical resolver not dropped"
gw_before="$(drops53 $GATEWAY)"
out="$(udp53 $GATEWAY)"
[ "$out" = "sent" ] || fail "udp/53 to the device's DNS server refused: $out"
sleep 1
[ "$(drops53 $GATEWAY)" = "$gw_before" ] || fail "UDP DNS to the device's DNS server was dropped"
echo "udp/53 to the device's DNS server allowed"
wait_exit || { show_log run1.log; fail "tunnel did not exit on its own"; }
show_log run1.log 15
adapter_present && fail "adapter survived teardown"
out="$(probe 5)"
[ -z "$out" ] || fail "probe still reachable after stop: $out"
out="$(tcp53 10.0.2.3)"
echo "$out" | grep -q forbidden && fail "tcp/53 to the physical resolver still blocked after stop: $out"
echo "clean stop: adapter gone, probe unreachable, DNS filter removed"

step "run 2: probe prefix excluded and kill switch on, then the process is killed without teardown"
start_tunnel run2.log "--exclude $PROBE/32 --kill-switch --kill-switch-allow tcp:22"
wait_route || { show_log run2.log; fail "device route never appeared"; }
ps1 "Get-NetRoute -DestinationPrefix $PROBE/32 -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Width 200"
n="$(ks_filters)"; echo "kill switch filters: $n"
[ "$n" -gt 0 ] 2>/dev/null || { show_log run2.log; fail "kill switch filters missing"; }
out="$(probe 5)"
[ -z "$out" ] || { show_log run2.log; fail "excluded prefix went through the tunnel: $out"; }
echo "excluded prefix bypasses the tunnel"
ps1 'Stop-Process -Name nettun -Force'
sleep 3
show_log run2.log 10
adapter_present && fail "adapter survived the crash"
n="$(ks_filters)"; echo "kill switch filters after the crash: $n"
[ "$n" -gt 0 ] 2>/dev/null || fail "kill switch filters did not survive the crash"
out="$(direct_probe)"
[ -z "$out" ] || fail "kill switch leaked a direct connection after the crash: $out"
echo "kill switch holds after the crash: direct connection blocked, ssh still allowed"

step "run 3: a fresh session after the crash, without the flag, removes the kill switch"
start_tunnel run3.log "--exit-after 20"
wait_route || { show_log run3.log; fail "device route never appeared after a crash"; }
[ "$(ks_filters)" = "0" ] || { show_log run3.log; fail "kill switch filters survived a start without the flag"; }
ps1 'Get-Content C:\nettun\run3.log -ErrorAction SilentlyContinue' | grep -q "removed kill switch filters left by a previous run" || { show_log run3.log; fail "no removal logged"; }
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log run3.log; fail "probe failed after a crash"; }
wait_exit || { show_log run3.log; fail "tunnel did not exit on its own"; }
show_log run3.log 15
adapter_present && fail "adapter survived teardown"
ps1 "Get-NetRoute -DestinationPrefix $PROBE/32 -ErrorAction SilentlyContinue | Out-String" | grep -q "$PROBE" && fail "stale exclude route survived"
out="$(direct_probe)"
echo "$out" | grep -q "nettun-ok direct" || fail "direct connection still blocked after the kill switch was removed: $out"

step "run 3b: a crashed kill-switch run is cleaned up on request, without a start"
start_tunnel run3b.log "--exclude $PROBE/32 --kill-switch --kill-switch-allow tcp:22"
wait_route || { show_log run3b.log; fail "device route never appeared"; }
ps1 'Stop-Process -Name nettun -Force'
sleep 3
[ "$(ks_filters)" -gt 0 ] 2>/dev/null || fail "kill switch filters did not survive the crash"
[[ "$(route_record)" == True ]] || fail "the crashed run left no record of its exclude route"
# PowerShell reports a native command that writes to stderr as failed; the
# assertions below are the check.
ps1 "C:\\nettun\\nettun.exe --exclude $PROBE/32 --kill-switch --kill-switch-allow tcp:22 --cleanup 2>&1 | Out-String" | tr -d '\r' || true
[ "$(ks_filters)" = "0" ] || fail "kill switch filters survived --cleanup"
ps1 "Get-NetRoute -DestinationPrefix $PROBE/32 -ErrorAction SilentlyContinue | Out-String" | grep -q "$PROBE" && fail "recorded exclude route survived --cleanup"
[[ "$(route_record)" == False ]] || fail "route record survived --cleanup"
out="$(direct_probe)"
echo "$out" | grep -q "nettun-ok direct" || fail "direct connection still blocked after --cleanup: $out"
echo "cleanup on request removed the kill switch and the recorded route"

step "run 3c: started without a default route, the exclude route is added when one appears"
ps1 'Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias Ethernet -Confirm:$false'
start_tunnel run3c.log "--exclude $PROBE/32 --exit-after 40"
wait_route || { show_log run3c.log; fail "device route never appeared"; }
exclude_route() { ps1 "Get-NetRoute -DestinationPrefix $PROBE/32 -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Width 200"; }
exclude_route | grep -q "$PROBE" && { show_log run3c.log; fail "an exclude route exists without a gateway to send it through"; }
ps1 'Get-Content C:\nettun\run3c.log' | grep -q "no physical default route yet" || { show_log run3c.log; fail "the waiting exclude route was not reported"; }
[[ "$(route_record)" == False ]] || fail "a route is on record before any exclude route exists"
ps1 'New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias Ethernet -NextHop 10.0.2.2 -PolicyStore ActiveStore | Out-Null'
added=
for _ in $(seq 1 15); do
  if exclude_route | grep "$PROBE" | grep -q "10.0.2.2"; then added=1; break; fi
  sleep 1
done
[[ -n "$added" ]] || { show_log run3c.log; fail "the exclude route did not follow the default route's return"; }
exclude_route
[[ "$(route_record)" == True ]] || fail "the exclude route added late is not on record"
out="$(probe 5)"
[ -z "$out" ] || { show_log run3c.log; fail "excluded prefix went through the tunnel: $out"; }
wait_exit || { show_log run3c.log; fail "tunnel did not exit on its own"; }
show_log run3c.log 15
exclude_route | grep -q "$PROBE" && fail "the exclude route added late survived the stop"
[[ "$(route_record)" == False ]] || fail "route record survived the stop"
echo "the exclude route waited for a gateway, was added when it appeared and removed at stop"

step "run 3d: the local network stays direct, an on-link route for public addresses does not leave the tunnel"
# What a hostile network does: an on-link route covering a public destination,
# here the probe's. Windows prefers it to the device's default route.
PROBE_NET="${PROBE%.*}.0/24"
LAN_NET="${PROXY_IP%.*}.0/24"
on_device() { ps1 "Get-NetRoute -InterfaceAlias nettun0 -DestinationPrefix $1 -ErrorAction SilentlyContinue | Out-String" 2>/dev/null | grep -q "${1%/*}"; }
ps1 "New-NetRoute -DestinationPrefix $PROBE_NET -InterfaceAlias Ethernet -NextHop 0.0.0.0 -PolicyStore ActiveStore | Out-Null"
# Without the stub's /32 on the device: the stub is then plain local network.
TUNNEL_INCLUDES="--include 0.0.0.0/0 --include ::/0" start_tunnel run3d.log "--exit-after 40"
wait_route || { show_log run3d.log; fail "device route never appeared"; }
on_device "$PROBE_NET" || { show_log run3d.log; fail "the on-link route for public addresses was not shadowed on the device"; }
on_device "$LAN_NET" && { show_log run3d.log; fail "the local subnet was shadowed although the local network stays direct"; }
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log run3d.log; fail "the on-link route took the probe out of the tunnel"; }
out="$(direct_probe)"
echo "$out" | grep -q "nettun-ok direct" || { show_log run3d.log; fail "the local network is not reached directly: $out"; }
# Discovery from a socket that names no interface: the device's own multicast and
# broadcast routes are put behind the physical interface's.
discovery_metrics() { ps1 "(Get-NetRoute -InterfaceAlias nettun0 -DestinationPrefix 224.0.0.0/4,255.255.255.255/32,ff00::/8 | Sort-Object DestinationPrefix | ForEach-Object { \$_.DestinationPrefix + '=' + \$_.RouteMetric }) -join ' '" | tr -d '\r'; }
broadcast_if() { ps1 "(Find-NetRoute -RemoteIPAddress 255.255.255.255 | Select-Object -First 1).InterfaceAlias" | tr -d '\r'; }
out="$(discovery_metrics)"
echo "device discovery routes: $out"
[ "$out" = "224.0.0.0/4=9000 255.255.255.255/32=9000 ff00::/8=9000" ] || { show_log run3d.log; fail "the device's multicast and broadcast routes were not demoted: $out"; }
out="$(broadcast_if)"
[ "$out" = "Ethernet" ] || { show_log run3d.log; fail "limited broadcast leaves on $out, not on the physical interface"; }
wait_exit || { show_log run3d.log; fail "tunnel did not exit on its own"; }
echo "on-link public prefix captured, local subnet direct, discovery on the physical interface"

# Captured local network: the subnet is shadowed too. The SSH this test runs over
# comes from the gateway, which is excluded so that it survives.
TUNNEL_INCLUDES="--include 0.0.0.0/0 --include ::/0" start_tunnel run3e.log "--local-network tunnel --exclude ${PROXY_IP%.*}.2/32 --exit-after 30"
wait_route || { show_log run3e.log; fail "device route never appeared"; }
on_device "$LAN_NET" || { show_log run3e.log; fail "the local subnet was not shadowed with the local network captured"; }
out="$(direct_probe)"
echo "$out" | grep -q "nettun-ok direct" && { show_log run3e.log; fail "the local network was reached directly although captured"; }
out="$(discovery_metrics)"
[ "$out" = "224.0.0.0/4=256 255.255.255.255/32=256 ff00::/8=256" ] || { show_log run3e.log; fail "discovery routes touched with the local network captured: $out"; }
for _ in $(seq 1 10); do out="$(broadcast_if)"; [ "$out" = "nettun0" ] && break; sleep 1; done
[ "$out" = "nettun0" ] || { show_log run3e.log; fail "limited broadcast leaves on $out although the local network is captured"; }
wait_exit || { show_log run3e.log; fail "tunnel did not exit on its own"; }
ps1 "Remove-NetRoute -DestinationPrefix $PROBE_NET -InterfaceAlias Ethernet -Confirm:\$false"
echo "captured local network: the subnet goes into the device"

# The C consumer: stopped through NETTUN_ABI_EXIT_AFTER, config from abi.json.
start_abi() { # <log name> <seconds> <mode args...>
  local log="$1" secs="$2"; shift 2
  ps1 "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c \"set NETTUN_ABI_EXIT_AFTER=$secs&& C:\\nettun\\nettun-abi-test.exe $* @C:\\nettun\\abi.json > C:\\nettun\\$log 2>&1\"'} | Out-Null"
}
wait_abi_stopped() {
  for _ in $(seq 1 40); do
    ps1 "Get-Content C:\\nettun\\$1 -ErrorAction SilentlyContinue | Select-String -Pattern '^stopped' | Out-String" | grep -q stopped && return 0
    sleep 2
  done
  return 1
}

step "run 4: C ABI, built-in SOCKS5 transport"
start_abi abi-socks5.log 30 "socks5 $PROXY_IP:$PROXY_PORT"
wait_route || { show_log abi-socks5.log; fail "device route never appeared through the C ABI"; }
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log abi-socks5.log; fail "probe did not go through the C ABI tunnel"; }
wait_abi_stopped abi-socks5.log || { show_log abi-socks5.log; fail "C consumer did not stop"; }
show_log abi-socks5.log 8
ps1 'Get-Content C:\nettun\abi-socks5.log' | grep -q '^status: {"state":"connected","stats":{' || fail "status JSON missing"
adapter_present && fail "adapter survived the C ABI teardown"

step "run 5: C ABI, blocking-callback dialers on protected sockets"
start_abi abi-callbacks.log 30 callbacks
wait_route || { show_log abi-callbacks.log; fail "device route never appeared through the C ABI"; }
# The transport dials the destination itself, so the probe targets the stub's
# own address, which is routed into the device: only a protected socket reaches it.
out="$(ps1 "curl.exe -s -m 10 http://$PROXY_IP:$PROXY_PORT/" 2>/dev/null || true)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok direct" || { show_log abi-callbacks.log; fail "probe did not go through the callback transport"; }
wait_abi_stopped abi-callbacks.log || { show_log abi-callbacks.log; fail "C consumer did not stop"; }
show_log abi-callbacks.log 8
ps1 'Get-Content C:\nettun\abi-callbacks.log' | grep -q '"tcp_sessions":[1-9]' || fail "no tcp session counted by the callback transport"
adapter_present && fail "adapter survived the C ABI teardown"

step "run 6: the desktop backend over nettun.dll, socks5 protocol"
ps1 "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c \"C:\\nettun\\nettun-backend.exe -run C:\\nettun\\backend.json -exit-after 30 -log debug > C:\\nettun\\backend.log 2>&1\"'} | Out-Null"
wait_route || { show_log backend.log; fail "device route never appeared through the backend"; }
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log backend.log; fail "probe did not go through the backend"; }
wait_abi_stopped backend.log || { show_log backend.log; fail "backend did not stop"; }
show_log backend.log 6
ps1 'Get-Content C:\nettun\backend.log' | grep -q '^status: {"state":"connected"' || fail "backend status missing"
adapter_present && fail "adapter survived the backend teardown"

step "run 6b: the backend's server given by name, resolved while the tunnel is up"
# The SDK resolves the proxy's name at every dial. By then Windows resolves through
# the device, which needs the proxy: the backend asks the physical adapter's
# resolver instead, over a protected socket that the DNS filter lets through
# because it comes from the executable embedding nettun.
ps1 "Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses $DNS_IP; Clear-DnsClientCache"
ps1 "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c \"C:\\nettun\\nettun-backend.exe -run C:\\nettun\\backend-name.json -exit-after 30 -log debug > C:\\nettun\\backend-name.log 2>&1\"'} | Out-Null"
wait_route || { show_log backend-name.log; fail "device route never appeared through the backend"; }
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log backend-name.log; echo "dns stub log:"; cat "$DNS_LOG"; fail "probe did not go through the proxy named proxy.test"; }
grep -q "query proxy.test" "$DNS_LOG" || fail "the network's resolver saw no query for the proxy's name"
echo "the system resolver, asked for the same name meanwhile: $(ps1 "(Resolve-DnsName proxy.test -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress" | tr -d '\r')"
wait_abi_stopped backend-name.log || { show_log backend-name.log; fail "backend did not stop"; }
show_log backend-name.log 6
adapter_present && fail "adapter survived the backend teardown"
ps1 'Set-DnsClientServerAddress -InterfaceAlias Ethernet -ResetServerAddresses'

step "run 6c: a proxy only a second adapter reaches"
# The default route is on Ethernet; the proxy is on the network of the second
# adapter, which has none. A socket bound to the default route's interface cannot
# reach it: nettun binds each protected socket to the interface that routes to its
# destination. The proxy's /32 is on the device too, so only that binding gets there.
side_if="$(ps1 "(Find-NetRoute -RemoteIPAddress $SIDE_PROXY_IP | Select-Object -First 1).InterfaceAlias" | tr -d '\r')"
echo "$SIDE_PROXY_IP is reached through: $side_if"
[ -n "$side_if" ] && [ "$side_if" != "Ethernet" ] || fail "the second network is not on a second adapter"
TUNNEL_PROXY="$SIDE_PROXY_IP" TUNNEL_INCLUDES="--include 0.0.0.0/0 --include ::/0 --include $SIDE_PROXY_IP/32" start_tunnel run6c.log "--exit-after 30"
wait_route || { show_log run6c.log; fail "device route never appeared"; }
out="$(probe)"
echo "probe: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log run6c.log; fail "the proxy on the second network was not reached"; }
grep -q "connect $PROBE:80" "$SIDE_LOG" || fail "the probe did not go through the proxy on the second network"
wait_exit || { show_log run6c.log; fail "tunnel did not exit on its own"; }
adapter_present && fail "adapter survived teardown"
# The same through a Go host: the binding's protect hook passes on the address Go
# is dialing.
: > "$SIDE_LOG"
ps1 "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd.exe /c \"C:\\nettun\\nettun-backend.exe -run C:\\nettun\\backend-side.json -exit-after 30 -log debug > C:\\nettun\\backend-side.log 2>&1\"'} | Out-Null"
wait_route || { show_log backend-side.log; fail "device route never appeared through the backend"; }
out="$(probe)"
echo "probe through the backend: $out"
echo "$out" | grep -q "nettun-ok $PROBE:80" || { show_log backend-side.log; fail "the backend did not reach the proxy on the second network"; }
grep -q "connect $PROBE:80" "$SIDE_LOG" || fail "the backend's probe did not go through the proxy on the second network"
wait_abi_stopped backend-side.log || { show_log backend-side.log; fail "backend did not stop"; }
adapter_present && fail "adapter survived the backend teardown"
echo "protected sockets follow the route to their destination"

step "run 7: split by name, direct resolvers taken from the system"
# A network hands a machine its resolver by DHCP; here it is set on the physical
# adapter by hand, pointing at the DNS stub, which answers every name with the
# proxy stub's own address. nettun must read it from the adapter, resolve the
# excluded name through it over a protected socket, and connect directly: the
# proxy stub then sees a plain HTTP request, not a SOCKS CONNECT.
ps1 "Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses $DNS_IP; Clear-DnsClientCache"
start_tunnel run7.log "--split-exclude direct.test --split-upstream $DNS_IP --split-direct-upstream system --exit-after 40"
wait_route || { show_log run7.log; fail "device route never appeared"; }
ps1 'Get-Content C:\nettun\run7.log -ErrorAction SilentlyContinue' | grep "direct-path resolvers taken from the system" | grep -q "$DNS_IP" \
  || { show_log run7.log; fail "the physical adapter's resolver was not discovered"; }
echo "system resolvers discovered: $DNS_IP"
out="$(ps1 "curl.exe -s -m 15 http://direct.test:$PROXY_PORT/" 2>/dev/null || true)"
echo "direct.test: $out"
echo "$out" | grep -q "nettun-ok direct" || { show_log run7.log; echo "dns stub log:"; cat "$DNS_LOG"; fail "excluded name was not reached directly"; }
grep -q "query direct.test" "$DNS_LOG" || fail "the system resolver saw no query for the excluded name"
grep -q "connect direct.test" "$LOG" && fail "excluded name went through the proxy"
wait_exit || { show_log run7.log; fail "tunnel did not exit on its own"; }
show_log run7.log 15
adapter_present && fail "adapter survived teardown"
ps1 'Set-DnsClientServerAddress -InterfaceAlias Ethernet -ResetServerAddresses'
echo "excluded name resolved by the network's resolver and reached directly"

echo
echo "proxy stub log:"; cat "$LOG"
echo "dns stub log:"; cat "$DNS_LOG"
echo
echo "ALL WINDOWS SUBTESTS PASSED"
"$vm" stop
