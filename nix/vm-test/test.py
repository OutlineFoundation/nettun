# Test script of the nettun end-to-end NixOS test (nix/vm-test.nix prepends the
# PROXY_UID, SS_PASSWORD and SS_CIPHER constants). Runs against three VMs: `client`
# with nettun, a SOCKS5 proxy and the test programs, `nores` (the same without
# systemd-resolved, for the /etc/resolv.conf path), and `server` with nginx and a
# Shadowsocks server. Every subtest leaves the client with no device and no rules.

# The server is on the clients' own subnet, which nettun leaves on the physical
# network by default (`routes.local_network: direct`). Every configuration here
# captures the local network instead, so that reaching the server proves the
# tunnel; the subtest "local network" runs the default.
NETTUN_DEFAULT = f"nettun --socks5 127.0.0.1:1080 --bypass-uid {PROXY_UID} --dns 192.168.1.1 --log debug"
NETTUN = NETTUN_DEFAULT + " --local-network tunnel"

start_all()
server.wait_for_unit("nginx.service")
client.wait_for_unit("microsocks.service")
client.wait_for_unit("systemd-resolved.service")

with subtest("baseline connectivity without tunnel"):
    client.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")
    client.fail("ip rule show | grep -q 'lookup 7113'")

with subtest("tunnel comes up and installs routing, rules and dns"):
    client.succeed(f"{NETTUN} >/var/log/nettun1.log 2>&1 &")
    client.wait_until_succeeds("ip -br addr show nettun0", timeout=30)
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun1.log", timeout=30)
    client.succeed("ip rule show | grep -q '^7113:.*lookup 7113'")
    client.succeed("ip rule show | grep -q 'fwmark 0x6e74 lookup main'")
    client.succeed(f"ip rule show | grep -q 'uidrange {PROXY_UID}-{PROXY_UID} lookup main'")
    client.succeed("ip route show table 7113 | grep -q 'default dev nettun0'")
    client.succeed("ip -6 route show table 7113 | grep -q '^unreachable default'")
    client.succeed("resolvectl status nettun0 | grep -q '192.168.1.1'")
    client.succeed("resolvectl status nettun0 | grep -q 'Default Route: yes'")

with subtest("tcp traffic flows through the tunnel and the proxy"):
    out = client.succeed("curl -sf --max-time 20 http://server/")
    assert "hello from server" in out, f"unexpected body: {out!r}"
    client.succeed("journalctl -u microsocks | grep -q 'connected to 192.168.1'")

with subtest("the gateway answers ping, the world does not pretend to"):
    # 10.85.0.1 is nettun itself; nothing answers 192.0.2.1 and nettun does not fake it.
    client.succeed("ping -c 2 -W 2 10.85.0.1")
    client.fail("ping -c 1 -W 2 192.0.2.1")

with subtest("clean stop removes everything"):
    print(client.succeed("cat /var/log/nettun1.log"))
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.wait_until_succeeds("grep -q 'tunnel disconnected' /var/log/nettun1.log", timeout=30)
    print(client.succeed("cat /var/log/nettun1.log"))
    client.fail("ip rule show | grep -q 'lookup 7113'")
    client.fail("ip rule show | grep -q 'fwmark 0x6e74'")
    client.fail("ip -6 route show table 7113 2>/dev/null | grep -q unreachable")
    client.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")

with subtest("a killed run leaves stale state that the next start purges"):
    client.succeed(f"{NETTUN} >/var/log/nettun2.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun2.log", timeout=30)
    client.succeed("pkill -KILL -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    # Device is gone, rules and the v6 blackhole survived the crash.
    client.succeed("ip rule show | grep -q 'lookup 7113'")
    client.succeed("ip -6 route show table 7113 | grep -q unreachable")

    client.succeed(f"{NETTUN} >/var/log/nettun3.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun3.log", timeout=30)
    client.succeed("grep -q 'removed routing state left by a previous run' /var/log/nettun3.log")
    print(client.succeed("cat /var/log/nettun3.log; ip rule show; ip -6 rule show"))
    # Exactly one capture rule per family, no duplicates from the dead run.
    client.succeed("[ \"$(ip rule show | grep -c 'lookup 7113')\" -eq 1 ]")
    client.succeed("[ \"$(ip -6 rule show | grep -c 'lookup 7113')\" -eq 1 ]")
    client.succeed("[ \"$(ip rule show | grep -c 'fwmark 0x6e74')\" -eq 1 ]")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    client.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")

# ---- The C ABI, as a host application would use it ----
ABI_CFG = "'{\"routes\":{\"local_network\":\"tunnel\"},\"linux\":{\"bypass_uids\":[" + str(PROXY_UID) + "]}}'"

def abi_start(mode, log):
    client.succeed(f"nettun-abi-test {mode} {ABI_CFG} >{log} 2>&1 &")
    client.wait_until_succeeds(f"grep -q '\"state\":\"connected\"' {log}", timeout=30)
    client.succeed("ip -br addr show nettun0")

def abi_stop(log):
    client.succeed("pkill -INT -x nettun-abi-test")
    client.wait_until_succeeds(f"grep -q '^stopped' {log}", timeout=30)
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed(f"cat {log}"))

with subtest("C ABI: built-in socks5 transport carries tcp"):
    abi_start("socks5 127.0.0.1:1080", "/var/log/abi-socks5.log")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    abi_stop("/var/log/abi-socks5.log")
    # Status JSON printed before stop must show the connected state and counters.
    client.succeed("grep -q '^status: {\"state\":\"connected\",\"stats\":{' /var/log/abi-socks5.log")

with subtest("C ABI: blocking-callback dialers on protected sockets"):
    # A "direct" transport: every flow is a plain socket kept out of the tunnel with
    # nettun_protect_socket, so the request reaches the server without the proxy.
    cb_before = int(client.succeed(
        "journalctl -u microsocks --no-pager | grep -c 'connected to' || true"
    ).strip() or 0)
    abi_start("callbacks", "/var/log/abi-callbacks.log")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    cb_after = int(client.succeed(
        "journalctl -u microsocks --no-pager | grep -c 'connected to' || true"
    ).strip() or 0)
    assert cb_after == cb_before, "the callback transport went through the proxy"
    abi_stop("/var/log/abi-callbacks.log")
    client.succeed("grep -q '\"tcp_sessions\":[1-9]' /var/log/abi-callbacks.log")

with subtest("C ABI: packets transport sees raw ip, icmp echo works"):
    # Nothing answers 192.0.2.1 for real; the reflector in the test program does.
    client.fail("ping -c 1 -W 2 192.0.2.1")
    abi_start("packets", "/var/log/abi-packets.log")
    client.succeed("ping -c 3 -W 2 192.0.2.1")
    abi_stop("/var/log/abi-packets.log")
    client.fail("ping -c 1 -W 2 192.0.2.1")

with subtest("C ABI: device handoff gives the engine the tun fd"):
    abi_start("handoff", "/var/log/abi-handoff.log")
    client.succeed("grep -q '^attach: fd=' /var/log/abi-handoff.log")
    client.succeed("ping -c 3 -W 2 192.0.2.1")
    abi_stop("/var/log/abi-handoff.log")
    client.succeed("grep -q '^detach' /var/log/abi-handoff.log")
    client.fail("ping -c 1 -W 2 192.0.2.1")

with subtest("Go host with the Outline SDK as transport over shadowsocks"):
    server.wait_for_unit("shadowsocks-libev.service")
    server_ip = client.succeed("getent hosts server | cut -d' ' -f1").strip()
    # The Go dialer protects its sockets with the fwmark; the exclude route is a
    # second line of defence and documents the expected app configuration.
    golog = "/var/log/go-outline.log"
    client.succeed(
        f"nettun-go-outline -server {server_ip}:8388 -password {SS_PASSWORD} "
        f"-cipher {SS_CIPHER} -config '{{\"routes\":{{\"exclude\":[\"{server_ip}/32\"],\"local_network\":\"tunnel\"}}}}' "
        f">{golog} 2>&1 &"
    )
    try:
        client.wait_until_succeeds(f"grep -q '\"state\":\"connected\"' {golog}", timeout=30)
    finally:
        print(client.succeed(f"cat {golog}"))
    out = client.succeed("curl -sf --max-time 20 http://server/")
    assert "hello from server" in out, f"unexpected body: {out!r}"
    # The request must have gone through shadowsocks, not straight to nginx.
    server.succeed("journalctl -u shadowsocks-libev | grep -qiE 'connect|relay|192.168.1'")
    client.succeed("pkill -INT -f '^nettun-go-outline '")  # comm is truncated to 15 chars
    client.wait_until_succeeds(f"grep -q '^stopped' {golog}", timeout=30)
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed(f"cat {golog}"))

with subtest("split tunneling: an excluded prefix bypasses the tunnel"):
    # A second address on the server lets one destination be excluded while
    # the other still goes through the proxy.
    server.succeed("ip addr add 192.168.1.250/24 dev eth1")
    client.succeed("curl -sf --max-time 10 http://192.168.1.250/ | grep -q hello")

    def proxied():
        return int(client.succeed(
            "journalctl -u microsocks --no-pager | grep -c 'connected to' || true"
        ).strip() or 0)

    before = proxied()
    client.succeed(f"{NETTUN} --exclude 192.168.1.250/32 >/var/log/nettun-split.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-split.log", timeout=30)
    client.succeed("ip rule show | grep -q 'to 192.168.1.250 lookup main'")
    client.succeed("curl -sf --max-time 10 http://192.168.1.250/ | grep -q hello")
    assert proxied() == before, "excluded destination went through the proxy"
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    assert proxied() == before + 1, "included destination did not go through the proxy"
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'to 192.168.1.250'")

with subtest("network monitor restores a deleted capture rule"):
    client.succeed(f"{NETTUN} >/var/log/nettun-mon.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-mon.log", timeout=30)
    # Simulate a network manager flushing our policy rule.
    client.succeed("ip rule del priority 7113 table 7113")
    client.wait_until_succeeds("ip rule show | grep -q '^7113:.*lookup 7113'", timeout=15)
    client.wait_until_succeeds("grep -q 'NetworkChanged' /var/log/nettun-mon.log", timeout=15)
    client.succeed("grep -q 'routing state was missing and has been restored' /var/log/nettun-mon.log")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed("cat /var/log/nettun-mon.log"))

with subtest("ipv6 end to end through the tunnel"):
    # Give the test network v6 addresses; nginx already listens on [::]:80.
    server.succeed("ip -6 addr add fd00:1::2/64 dev eth1")
    client.succeed("ip -6 addr add fd00:1::1/64 dev eth1")
    client.wait_until_succeeds("curl -6 -sf --max-time 10 'http://[fd00:1::2]/' | grep -q hello", timeout=20)
    v6before = proxied()
    client.succeed(f"{NETTUN} --ipv6 fd00:85::2/64 >/var/log/nettun-v6.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-v6.log", timeout=30)
    client.succeed("ip -6 addr show nettun0 | grep -q 'fd00:85::2/64'")
    client.succeed("ip -6 route show table 7113 | grep -q 'default dev nettun0'")
    client.succeed("curl -6 -sf --max-time 20 'http://[fd00:1::2]/' | grep -q hello")
    client.succeed("ping -6 -c 2 -W 2 fd00:85::1")
    assert proxied() == v6before + 1, "ipv6 request did not go through the proxy"
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip -6 rule show | grep -q 'lookup 7113'")
    print(client.succeed("cat /var/log/nettun-v6.log"))

# ---- The Go binding, through its conformance program ----
def gocf_start(mode, log):
    client.succeed(f"nettun-go-conformance {mode} >{log} 2>&1 &")
    try:
        client.wait_until_succeeds(f"grep -q '\"state\":\"connected\"' {log}", timeout=30)
    finally:
        print(client.succeed(f"cat {log}"))
    client.succeed("ip -br addr show nettun0")

def gocf_stop(log):
    client.succeed("pkill -INT -f '^nettun-go-conformance '")
    client.wait_until_succeeds(f"grep -q '^stopped' {log}", timeout=30)
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed(f"cat {log}"))

with subtest("Go binding: built-in socks5 transport, probe from inside the process"):
    gocf_start("socks5 127.0.0.1:1080 http://server/", "/var/log/gocf-socks5.log")
    client.wait_until_succeeds("grep -q 'HTTP 200' /var/log/gocf-socks5.log", timeout=30)
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    gocf_stop("/var/log/gocf-socks5.log")
    client.succeed("grep -q '^status: {\"state\":\"connected\"' /var/log/gocf-socks5.log")

with subtest("Go binding: Dialers transport implemented in Go with the protect hook"):
    gocf_start("dialers 127.0.0.1:1080", "/var/log/gocf-dialers.log")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    gocf_stop("/var/log/gocf-dialers.log")

with subtest("Go binding: packets transport over a socketpair"):
    gocf_start("packets", "/var/log/gocf-packets.log")
    client.succeed("ping -c 3 -W 2 192.0.2.1")
    gocf_stop("/var/log/gocf-packets.log")

with subtest("Go binding: device handoff"):
    gocf_start("handoff", "/var/log/gocf-handoff.log")
    client.succeed("grep -q '^attach: fd=' /var/log/gocf-handoff.log")
    client.succeed("ping -c 3 -W 2 192.0.2.1")
    gocf_stop("/var/log/gocf-handoff.log")
    client.succeed("grep -q '^detach' /var/log/gocf-handoff.log")

with subtest("a deleted device triggers a reconnect"):
    client.succeed(f"{NETTUN} >/var/log/nettun-rc.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-rc.log", timeout=30)
    # Something external removes the device: the relay fails, nettun rebuilds.
    client.succeed("ip link del nettun0")
    try:
        client.wait_until_succeeds("grep -q 'state: Reconnecting' /var/log/nettun-rc.log", timeout=15)
        client.wait_until_succeeds("grep -q 'tunnel reconnected' /var/log/nettun-rc.log", timeout=30)
    finally:
        print(client.succeed("cat /var/log/nettun-rc.log"))
    client.succeed("ip -br addr show nettun0")
    client.succeed("ip rule show | grep -q '^7113:.*lookup 7113'")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed("cat /var/log/nettun-rc.log"))

with subtest("kill switch: captured traffic is dropped, not leaked, while the device is gone"):
    client.succeed(
        "cat > /tmp/ks.json <<'EOF'\n"
        '{"kill_switch": true, "routes": {"local_network": "tunnel"}, "dns": ["192.168.1.1"], "linux": {"bypass_uids": [' + str(PROXY_UID) + ']},'
        ' "reconnect": {"max_attempts": 3, "initial_backoff_ms": 6000}}\n'
        "EOF"
    )
    client.succeed("nettun --config /tmp/ks.json --socks5 127.0.0.1:1080 --log debug >/var/log/nettun-ks.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-ks.log", timeout=30)
    client.succeed("ip route show table 7113 | grep -q '^unreachable default.*metric 4096'")
    client.succeed("ip -6 route show table 7113 | grep -q '^unreachable default'")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    client.succeed("ip link del nettun0")
    try:
        client.wait_until_succeeds("grep -q 'state: Reconnecting' /var/log/nettun-ks.log", timeout=15)
        # The first retry is six seconds away and the device is gone: the capture rule
        # must still send traffic into the table, where the blackhole answers.
        client.fail("curl -sf --max-time 3 http://server/")
        client.succeed("[ \"$(ip rule show | grep -c 'lookup 7113')\" -eq 1 ]")
        client.succeed("ip route show table 7113 | grep -q '^unreachable default'")
        client.wait_until_succeeds("grep -q 'tunnel reconnected' /var/log/nettun-ks.log", timeout=40)
    finally:
        print(client.succeed("cat /var/log/nettun-ks.log; ip rule show; ip route show table 7113"))
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    # The reused rules and routes were not duplicated.
    client.succeed("[ \"$(ip rule show | grep -c 'lookup 7113')\" -eq 1 ]")
    client.succeed("[ \"$(ip route show table 7113 | grep -c '^unreachable default')\" -eq 1 ]")
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    client.fail("ip route show table 7113 | grep -q unreachable")
    client.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")

with subtest("split by name: excluded names go direct, the rest through the tunnel"):
    # The flags; the gateway is added to --dns by the CLI.
    client.succeed(f"nettun --socks5 127.0.0.1:1080 --bypass-uid {PROXY_UID} --local-network tunnel --split-exclude direct.test"
                   " --split-upstream 192.168.1.3 --log debug >/var/log/nettun-split-name.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-split-name.log", timeout=30)
    try:
        # Resolution goes to nettun on the gateway: a real address for a name on
        # the default path (forwarded over TCP through the proxy), a synthetic one
        # for an excluded name.
        tunnel_ip = client.succeed("resolvectl query -4 --legend=no tunnel.test | awk '{print $2}'").strip()
        direct_ip = client.succeed("resolvectl query -4 --legend=no direct.test | awk '{print $2}'").strip()
        print(f"tunnel.test -> {tunnel_ip}, direct.test -> {direct_ip}")
        assert tunnel_ip == "192.168.1.3", tunnel_ip
        assert direct_ip.startswith("198.18.") or direct_ip.startswith("198.19."), direct_ip
        before = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
        client.succeed("curl -sf --max-time 20 http://tunnel.test/ | grep -q hello")
        via_proxy = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
        assert via_proxy == before + 1, f"tunnel.test did not go through the proxy ({before} -> {via_proxy})"
        client.succeed("curl -sf --max-time 20 http://direct.test/ | grep -q hello")
        after = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
        assert after == via_proxy, f"direct.test went through the proxy ({via_proxy} -> {after})"
        # The direct connection came from a protected socket: it exists while the
        # tunnel captures everything else, and the device route is still in place.
        client.succeed("ip route show table 7113 | grep -q 'dev nettun0'")
    finally:
        print(client.succeed("cat /var/log/nettun-split-name.log | tail -40"))
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)

with subtest("split by name: \"system\" takes the direct resolvers from the network"):
    # Give the client an upstream resolver the way a network would, as resolved's
    # per-link DNS on the physical interface; nettun must find it there (the
    # stub in /etc/resolv.conf is 127.0.0.53) and use it for the excluded name.
    client.succeed("resolvectl dns eth1 192.168.1.3")
    client.succeed(f"nettun --socks5 127.0.0.1:1080 --bypass-uid {PROXY_UID} --local-network tunnel --split-exclude direct.test"
                   " --split-upstream 192.168.1.3 --split-direct-upstream system --log debug"
                   " >/var/log/nettun-split-system.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-split-system.log", timeout=30)
    try:
        client.succeed("grep 'direct-path resolvers taken from the system' /var/log/nettun-split-system.log | grep -q '192.168.1.3'")
        before = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
        client.succeed("curl -sf --max-time 20 http://direct.test/ | grep -q hello")
        after = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
        assert after == before, f"direct.test went through the proxy ({before} -> {after})"
    finally:
        print(client.succeed("tail -40 /var/log/nettun-split-system.log"))
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.succeed("resolvectl revert eth1")

with subtest("split by address at the relay: a listed prefix goes direct without a route"):
    # Like the routed exclusion earlier, but decided per flow by the relay: no
    # bypass rule appears, the destination stays captured by the device, and the
    # relay dials it directly over a protected socket.
    before = proxied()
    client.succeed(f"{NETTUN} --split-mode exclude --split-prefix 192.168.1.250/32 >/var/log/nettun-split-prefix.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-split-prefix.log", timeout=30)
    try:
        client.fail("ip rule show | grep -q 'to 192.168.1.250'")
        client.succeed("curl -sf --max-time 10 http://192.168.1.250/ | grep -q hello")
        assert proxied() == before, "the listed prefix went through the proxy"
        client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
        assert proxied() == before + 1, "an unlisted destination did not go through the proxy"
    finally:
        print(client.succeed("tail -30 /var/log/nettun-split-prefix.log"))
    client.succeed("pkill -INT -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)

with subtest("local network: on-link private destinations stay direct, nothing else does"):
    # The default configuration. The server shares the client's subnet, so it is
    # the "printer on the LAN" here.
    before = proxied()
    # The network's multicast and broadcast go out of the interface the server
    # is on (the VM's default route points at its management interface).
    client.succeed("ip route add 224.0.0.0/4 dev eth1 && ip route add 255.255.255.255/32 dev eth1")
    assert client.succeed("discovery ask 239.255.255.250 1900").strip() == "192.168.1.3"
    client.succeed(f"{NETTUN_DEFAULT} >/var/log/nettun-lan.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-lan.log", timeout=30)
    try:
        print(client.succeed("ip rule show"))
        client.succeed("ip rule show | grep -q 'to 192.168.0.0/16 lookup main suppress_prefixlength 0'")
        client.succeed("ip -6 rule show | grep -q 'to fc00::/7 lookup main suppress_prefixlength 0'")
        # On-link and private: the physical interface, and no proxy.
        client.succeed("ip route get 192.168.1.3 | grep -q 'dev eth1'")
        client.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")
        assert proxied() == before, "a destination on the local network went through the proxy"
        # Private but not on any network of this machine: captured.
        client.succeed("ip route get 10.99.0.1 | grep -q 'dev nettun0'")
        client.succeed("ip route get 192.168.77.1 | grep -q 'dev nettun0'")
        # Public: captured, and still so when the network hands out an on-link
        # route for it, which is how a hostile access point would pull traffic
        # out of a tunnel that trusts whatever is on-link.
        client.succeed("ip route get 203.0.113.1 | grep -q 'dev nettun0'")
        client.succeed("ip route add 203.0.113.0/24 dev eth1")
        try:
            client.succeed("ip route get 203.0.113.1 | grep -q 'dev nettun0'")
        finally:
            client.succeed("ip route del 203.0.113.0/24 dev eth1")
        # Discovery by an application that names no interface: multicast and
        # limited broadcast follow the main table, out of the physical interface,
        # where a device on the local network answers.
        print(client.succeed("ip route get 239.255.255.250; ip route get 255.255.255.255; ip -6 route get ff02::fb || true"))
        client.succeed("ip rule show | grep -q 'to 224.0.0.0/4 lookup main'")
        client.succeed("ip route get 239.255.255.250 | grep -q 'dev eth1'")
        assert client.succeed("discovery ask 239.255.255.250 1900").strip() == "192.168.1.3"
        assert client.succeed("discovery ask 255.255.255.255 1900").strip() == "192.168.1.3"
        # And the other way: a group joined without naming an interface is joined
        # on the physical one, so announcements from the local network arrive.
        client.succeed("discovery listen 239.255.255.250 1900 >/tmp/heard 2>&1 &")
        client.wait_until_succeeds("ip maddr show dev eth1 | grep -q 239.255.255.250", timeout=10)
        server.succeed("discovery shout 239.255.255.250 1900 192.168.1.3")
        client.wait_until_succeeds("grep -q '192.168.1.3 announce' /tmp/heard", timeout=10)
    finally:
        print(client.succeed("grep -v ipstack /var/log/nettun-lan.log | tail -20"))
        client.succeed("pkill -INT -x nettun")
        client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    # With the local network captured, the same application sends into the
    # device, where the relay drops multicast: nobody answers.
    client.succeed(f"{NETTUN} >/var/log/nettun-lan-tunnel.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-lan-tunnel.log", timeout=30)
    try:
        client.succeed("ip route get 239.255.255.250 | grep -q 'dev nettun0'")
        client.fail("discovery ask 239.255.255.250 1900")
    finally:
        client.succeed("pkill -INT -x nettun")
        client.wait_until_fails("ip -br addr show nettun0", timeout=30)
        client.succeed("ip route del 224.0.0.0/4 dev eth1; ip route del 255.255.255.255/32 dev eth1")
    client.fail("ip rule show | grep -q suppress_prefixlength")
    client.fail("ip -6 rule show | grep -q suppress_prefixlength")

with subtest("strict reverse-path filtering: replies to bypassing sockets still arrive"):
    # With rp_filter=1 the kernel drops a packet whose source would not be routed
    # back out of the interface it came in on. That lookup carries neither the
    # socket's mark nor its uid, so a reply to a socket that bypasses the tunnel
    # (the proxy's, a protected one) looks as if it should have come from the
    # device. RHEL-family hosts ship strict filtering; nettun loosens it for the
    # session and restores it.
    saved = client.succeed("sysctl -n net.ipv4.conf.all.rp_filter net.ipv4.conf.eth1.rp_filter").split()
    client.succeed("sysctl -w net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth1.rp_filter=1")
    try:
        # The proxy's sockets, bypassing by uid.
        client.succeed(f"{NETTUN} >/var/log/nettun-rpf.log 2>&1 &")
        client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-rpf.log", timeout=30)
        try:
            # nettun loosened it through conf/all, recorded the original, and
            # left the interface's own value alone.
            client.succeed("test \"$(sysctl -n net.ipv4.conf.all.rp_filter)\" = 2")
            client.succeed("test \"$(sysctl -n net.ipv4.conf.eth1.rp_filter)\" = 1")
            client.succeed("test \"$(cat /run/nettun/rp_filter)\" = 1")
            client.succeed("curl -sf --max-time 15 http://server/ | grep -q hello")
        finally:
            print(client.succeed("grep -i 'reverse-path' /var/log/nettun-rpf.log || true"))
            client.succeed("pkill -INT -x nettun")
            client.wait_until_fails("ip -br addr show nettun0", timeout=30)
        client.wait_until_succeeds("grep -q 'tunnel disconnected' /var/log/nettun-rpf.log", timeout=30)
        client.succeed("test \"$(sysctl -n net.ipv4.conf.all.rp_filter)\" = 1")
        client.fail("test -e /run/nettun/rp_filter")
        # Protected sockets, bypassing by mark.
        abi_start("callbacks", "/var/log/abi-rpf.log")
        try:
            client.succeed("curl -sf --max-time 15 http://server/ | grep -q hello")
        finally:
            abi_stop("/var/log/abi-rpf.log")
        # A run that dies leaves it loosened, with the record; cleanup on request
        # puts it back, as the next start would.
        client.succeed(f"{NETTUN} >/var/log/nettun-rpf2.log 2>&1 &")
        client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-rpf2.log", timeout=30)
        client.succeed("pkill -KILL -x nettun")
        client.wait_until_fails("ip -br addr show nettun0", timeout=30)
        client.succeed("test \"$(sysctl -n net.ipv4.conf.all.rp_filter)\" = 2")
        client.succeed(f"{NETTUN} --cleanup")
        client.succeed("test \"$(sysctl -n net.ipv4.conf.all.rp_filter)\" = 1")
        client.fail("test -e /run/nettun/rp_filter")
        client.fail("ip rule show | grep -q 'lookup 7113'")
    finally:
        client.succeed(f"sysctl -w net.ipv4.conf.all.rp_filter={saved[0]} net.ipv4.conf.eth1.rp_filter={saved[1]}")

# ---- The desktop example's backend: one subtest per protocol of its registry ----
import base64, json

def backend_start(name, spec, log):
    # See NETTUN: the fixtures are on the client's own subnet.
    spec["tunnel"].setdefault("routes", {})["local_network"] = "tunnel"
    client.succeed(f"cat > /tmp/{name}.json <<'EOF'\n{json.dumps(spec)}\nEOF")
    client.succeed(f"nettun-backend -run /tmp/{name}.json -log debug >{log} 2>&1 &")
    try:
        client.wait_until_succeeds(f"grep -q '^started' {log}", timeout=40)
    except Exception:
        print(client.succeed(f"cat {log}"))
        raise
    client.succeed("ip -br addr show nettun0")

def backend_stop(log):
    client.succeed("pkill -INT -x nettun-backend")
    try:
        client.wait_until_succeeds(f"grep -q '^stopped' {log}", timeout=30)
    except Exception:
        # A stop that hangs is rare and leaves nothing else behind: have the Go
        # runtime dump its goroutines into the log (SIGQUIT), then show how far
        # the backend got.
        client.succeed("pkill -QUIT -x nettun-backend; sleep 2")
        print(client.succeed(f"cat {log}"))
        raise
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed(f"cat {log}"))

server_ip = client.succeed("getent ahostsv4 server | awk 'NR==1{print $1}'").strip()
ss_config = "ss://" + base64.b64encode(f"{SS_CIPHER}:{SS_PASSWORD}".encode()).decode() + f"@{server_ip}:8388"

with subtest("desktop backend: wireguard through wireguard-go on the packets shape"):
    server.wait_for_unit("wireguard-wg0.service")
    wg_conf = (
        f"[Interface]\nPrivateKey = {WG_CLIENT_PRIVATE_KEY}\nAddress = 10.87.0.2/24\nMTU = 1420\n\n"
        f"[Peer]\nPublicKey = {WG_SERVER_PUBLIC_KEY}\nEndpoint = {server_ip}:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 5\n"
    )
    backend_start("wg", {"protocol": "wireguard", "config": wg_conf, "tunnel": {}}, "/var/log/backend-wg.log")
    client.succeed("ip -br addr show nettun0 | grep -q 10.87.0.2")
    client.succeed("curl -sf --max-time 30 http://server/ | grep -q hello")
    # The server saw a handshake and data from the client.
    server.succeed("wg show wg0 latest-handshakes | awk '{exit !($2 > 0)}'")
    backend_stop("/var/log/backend-wg.log")
    client.succeed("grep -q '\"tx_bytes\":[1-9]' /var/log/backend-wg.log")

with subtest("desktop backend: the custom udp tunnel on the packets shape"):
    server.wait_for_unit("udptun-server.service")
    spec = {"protocol": "udptun", "config": json.dumps({"server": f"{server_ip}:5553", "key": UDPTUN_KEY}),
            "tunnel": {"ipv4": "10.86.0.2/24", "mtu": 1400}}
    backend_start("udptun", spec, "/var/log/backend-udptun.log")
    client.succeed("curl -sf --max-time 30 http://server/ | grep -q hello")
    server.succeed("journalctl -u udptun-server | grep -q 'client at'")
    backend_stop("/var/log/backend-udptun.log")

with subtest("desktop backend: an ssh server as the vpn, streams over channels"):
    server.wait_for_unit("sshd.service")
    spec = {"protocol": "ssh", "config": json.dumps({"server": f"{server_ip}:22", "user": "vpn", "password": SSH_PASSWORD, "insecure_skip_host_key": True}),
            "tunnel": {}}
    backend_start("ssh", spec, "/var/log/backend-ssh.log")
    client.succeed("curl -sf --max-time 30 http://server/ | grep -q hello")
    server.succeed("journalctl -u sshd | grep -q 'Accepted password for vpn'")
    backend_stop("/var/log/backend-ssh.log")
    client.succeed("grep -q '\"tcp_sessions\":[1-9]' /var/log/backend-ssh.log")

with subtest("desktop backend: the outline sdk from a config string"):
    backend_start("outline", {"protocol": "outline", "config": ss_config, "tunnel": {}}, "/var/log/backend-outline.log")
    client.succeed("curl -sf --max-time 30 http://server/ | grep -q hello")
    backend_stop("/var/log/backend-outline.log")
    client.succeed("grep -q '\"tcp_sessions\":[1-9]' /var/log/backend-outline.log")

with subtest("desktop backend: split by name over the socks5 protocol"):
    spec = {"protocol": "socks5", "config": "127.0.0.1:1080", "tunnel": {
        "dns": ["10.85.0.1"], "linux": {"bypass_uids": [PROXY_UID]}, "reconnect": {"max_attempts": 0},
        "split": {"mode": "exclude", "domains": ["direct.test"], "upstream": ["192.168.1.3"]}}}
    backend_start("split", spec, "/var/log/backend-split.log")
    before = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
    client.succeed("curl -sf --max-time 20 http://tunnel.test/ | grep -q hello")
    via_proxy = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
    assert via_proxy == before + 1, f"tunnel.test did not go through the proxy ({before} -> {via_proxy})"
    client.succeed("curl -sf --max-time 20 http://direct.test/ | grep -q hello")
    after = int(client.succeed("journalctl -u microsocks | grep -c 'connected to 192.168.1.3:80' || true").strip())
    assert after == via_proxy, f"direct.test went through the proxy ({via_proxy} -> {after})"
    backend_stop("/var/log/backend-split.log")

with subtest("desktop backend: the outline sdk's lwip stack over the packets shape"):
    backend_start("lwip", {"protocol": "lwip", "config": ss_config, "tunnel": {}}, "/var/log/backend-lwip.log")
    client.succeed("curl -sf --max-time 30 http://server/ | grep -q hello")
    backend_stop("/var/log/backend-lwip.log")
    client.succeed("grep -q '\"tx_bytes\":[1-9]' /var/log/backend-lwip.log")

with subtest("desktop app: its control client drives the backend over the socket"):
    spec = {"protocol": "wireguard", "config": wg_conf,
            "tunnel": {"kill_switch": True, "routes": {"local_network": "tunnel"}}}
    client.succeed(f"cat > /tmp/cli-wg.json <<'EOF'\n{json.dumps(spec)}\nEOF")
    client.succeed("nettun-desktop-cli connect /tmp/cli-wg.json --exit-after 15 >/var/log/desktop-cli.log 2>&1 &")
    try:
        client.wait_until_succeeds("grep -q '^connected' /var/log/desktop-cli.log", timeout=40)
        client.succeed("ip route show table 7113 | grep -q '^unreachable default'")
        client.succeed("curl -sf --max-time 30 http://server/ | grep -q hello")
        client.wait_until_succeeds("grep -q '^disconnected' /var/log/desktop-cli.log", timeout=40)
    finally:
        print(client.succeed("cat /var/log/desktop-cli.log"))
    client.succeed("grep -q '\"state\":\"connected\"' /var/log/desktop-cli.log")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")

# ---- The JS binding, through its conformance program ----
def jscf_start(mode, log):
    client.succeed(f"nettun-js-conformance {mode} >{log} 2>&1 &")
    try:
        client.wait_until_succeeds(f"grep -q '\"state\":\"connected\"' {log}", timeout=30)
    finally:
        print(client.succeed(f"cat {log}"))
    client.succeed("ip -br addr show nettun0")

def jscf_stop(log):
    client.succeed("pkill -INT -f 'nettun-js-conformance'")
    client.wait_until_succeeds(f"grep -q '^stopped' {log}", timeout=30)
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.fail("ip rule show | grep -q 'lookup 7113'")
    print(client.succeed(f"cat {log}"))

with subtest("JS binding: built-in socks5 transport, probe from inside the process"):
    jscf_start("socks5 127.0.0.1:1080 http://server/", "/var/log/jscf-socks5.log")
    client.wait_until_succeeds("grep -q 'HTTP 200' /var/log/jscf-socks5.log", timeout=30)
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    jscf_stop("/var/log/jscf-socks5.log")
    client.succeed("grep -q '^status: {\"state\":\"connected\"' /var/log/jscf-socks5.log")

with subtest("JS binding: Dialers transport in JS over the non-blocking shape"):
    jscf_start("dialers 127.0.0.1:1080 http://server/", "/var/log/jscf-dialers.log")
    client.wait_until_succeeds("grep -q 'HTTP 200' /var/log/jscf-dialers.log", timeout=30)
    client.succeed("grep -q '^dialStream: 192.168.1.3:80' /var/log/jscf-dialers.log")
    client.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    jscf_stop("/var/log/jscf-dialers.log")

with subtest("JS binding: packets transport reflected in JS"):
    jscf_start("packets", "/var/log/jscf-packets.log")
    client.succeed("ping -c 3 -W 2 192.0.2.1")
    jscf_stop("/var/log/jscf-packets.log")

with subtest("JS binding: device handoff"):
    jscf_start("handoff", "/var/log/jscf-handoff.log")
    client.succeed("grep -q '^attach: fd=' /var/log/jscf-handoff.log")
    jscf_stop("/var/log/jscf-handoff.log")
    client.succeed("grep -q '^detach' /var/log/jscf-handoff.log")

# ---- DNS on a machine without systemd-resolved (the `nores` node) ----
nores.wait_for_unit("microsocks.service")
nores.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")
with subtest("without resolved, /etc/resolv.conf is replaced and restored"):
    nores.succeed("rm -f /etc/resolv.conf && printf 'nameserver 10.9.9.9\\nsearch example.test\\n' > /etc/resolv.conf")
    nores.succeed(f"{NETTUN} >/var/log/nettun-resolv.log 2>&1 &")
    nores.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-resolv.log", timeout=30)
    nores.succeed("grep -q 'using /etc/resolv.conf' /var/log/nettun-resolv.log")
    nores.succeed("grep -q '^# Generated by nettun' /etc/resolv.conf")
    nores.succeed("grep -q '^nameserver 192.168.1.1$' /etc/resolv.conf")
    nores.succeed("grep -q '^search example.test$' /etc/resolv.conf")
    nores.fail("grep -q '10.9.9.9' /etc/resolv.conf")
    nores.succeed("test -f /etc/resolv.conf.nettun-backup")
    nores.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
    # A network manager rewrites the file mid-session, the way they do it: a new
    # file renamed into place. Within seconds it is ours again, with its newer
    # search domains and without its servers.
    nores.succeed("printf 'nameserver 10.9.9.8\\nsearch example.test renewed.test\\n' > /etc/resolv.conf.nm && mv /etc/resolv.conf.nm /etc/resolv.conf")
    nores.wait_until_succeeds("grep -q '^# Generated by nettun' /etc/resolv.conf", timeout=15)
    nores.succeed("grep -q '^nameserver 192.168.1.1$' /etc/resolv.conf")
    nores.succeed("grep -q '^search example.test renewed.test$' /etc/resolv.conf")
    nores.fail("grep -q '10.9.9.8' /etc/resolv.conf")
    nores.succeed("grep -q 're-asserted' /var/log/nettun-resolv.log")
    nores.succeed("pkill -INT -x nettun")
    nores.wait_until_fails("ip -br addr show nettun0", timeout=30)
    nores.succeed("test ! -e /etc/resolv.conf.nettun-backup")
    # The restore brings back the pre-session file, not the rewrite.
    nores.succeed("grep -q '^nameserver 10.9.9.9$' /etc/resolv.conf")
    nores.fail("grep -q nettun /etc/resolv.conf")
    print(nores.succeed("cat /var/log/nettun-resolv.log"))

with subtest("a killed run is cleaned up on request, without a start"):
    client.succeed(f"{NETTUN} >/var/log/nettun-cleanup1.log 2>&1 &")
    client.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-cleanup1.log", timeout=30)
    client.succeed("pkill -KILL -x nettun")
    client.wait_until_fails("ip -br addr show nettun0", timeout=30)
    client.succeed("ip rule show | grep -q 'lookup 7113'")
    client.succeed("ip -6 route show table 7113 | grep -q unreachable")
    print(client.succeed(f"{NETTUN} --cleanup 2>&1"))
    client.fail("ip rule show | grep -q 'lookup 7113'")
    client.fail("ip -6 rule show | grep -q 'lookup 7113'")
    client.fail("ip rule show | grep -q 'fwmark 0x6e74'")
    client.fail("ip -6 route show table 7113 2>/dev/null | grep -q unreachable")
    # Nothing left for the next start to purge.
    client.succeed(f"{NETTUN} --exit-after 5 >/var/log/nettun-cleanup2.log 2>&1")
    client.fail("grep -q 'removed routing state' /var/log/nettun-cleanup2.log")

with subtest("a crashed run's resolv.conf is restored by the next start"):
    nores.succeed(f"{NETTUN} >/var/log/nettun-resolv2.log 2>&1 &")
    nores.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-resolv2.log", timeout=30)
    nores.succeed("pkill -KILL -x nettun")
    nores.wait_until_fails("ip -br addr show nettun0", timeout=30)
    # The crash left our file in place and the backup behind.
    nores.succeed("grep -q '^# Generated by nettun' /etc/resolv.conf")
    nores.succeed("test -f /etc/resolv.conf.nettun-backup")
    # Cleanup on request restores it too; then crash again for the next-start path.
    nores.succeed(f"{NETTUN} --cleanup")
    nores.succeed("grep -q '^nameserver 10.9.9.9$' /etc/resolv.conf")
    nores.succeed("test ! -e /etc/resolv.conf.nettun-backup")
    nores.succeed(f"{NETTUN} >/var/log/nettun-resolv2b.log 2>&1 &")
    nores.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-resolv2b.log", timeout=30)
    nores.succeed("pkill -KILL -x nettun")
    nores.wait_until_fails("ip -br addr show nettun0", timeout=30)
    nores.succeed("test -f /etc/resolv.conf.nettun-backup")
    nores.succeed(f"{NETTUN} >/var/log/nettun-resolv3.log 2>&1 &")
    nores.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-resolv3.log", timeout=30)
    nores.succeed("grep -q 'restored /etc/resolv.conf from a previous run' /var/log/nettun-resolv3.log")
    nores.succeed("pkill -INT -x nettun")
    nores.wait_until_fails("ip -br addr show nettun0", timeout=30)
    nores.succeed("grep -q '^nameserver 10.9.9.9$' /etc/resolv.conf")
    nores.succeed("test ! -e /etc/resolv.conf.nettun-backup")
    print(nores.succeed("cat /var/log/nettun-resolv3.log"))

with subtest("a kernel without ipv6: the tunnel comes up and carries ipv4"):
    # Booted with ipv6.disable=1: the kernel has no IPv6 routing at all, so the
    # IPv6 half of the capture state cannot be installed and must be skipped.
    v4only.wait_for_unit("microsocks.service")
    v4only.fail("test -e /proc/sys/net/ipv6")
    v4only.succeed("curl -sf --max-time 10 http://server/ | grep -q hello")
    v4only.succeed(f"{NETTUN} >/var/log/nettun-no6.log 2>&1 &")
    try:
        v4only.wait_until_succeeds("grep -q 'tunnel connected' /var/log/nettun-no6.log", timeout=30)
        v4only.succeed("ip rule show | grep -q '^7113:.*lookup 7113'")
        v4only.succeed("curl -sf --max-time 20 http://server/ | grep -q hello")
        v4only.succeed("journalctl -u microsocks | grep -q 'connected to 192.168.1'")
    finally:
        print(v4only.succeed("grep -v ipstack /var/log/nettun-no6.log | tail -40"))
    v4only.succeed("pkill -INT -x nettun")
    v4only.wait_until_fails("ip -br addr show nettun0", timeout=30)
    v4only.fail("ip rule show | grep -q 'lookup 7113'")
