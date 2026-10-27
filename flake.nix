{
  description = "nettun: transport-agnostic VPN tunnel plumbing with a C ABI";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      flake-utils,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
          config = {
            allowUnfree = true; # the NDK is unfree
            android_sdk.accept_license = true;
          };
        };
        lib = pkgs.lib;

        # Stable toolchain with the cross targets we build for from Linux.
        # Apple targets need a macOS host and are not listed here.
        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "rust-src"
            "rust-analyzer"
            "clippy"
            "rustfmt"
          ];
          targets = [
            "x86_64-unknown-linux-gnu"
            "aarch64-unknown-linux-gnu"
            "aarch64-linux-android"
            "x86_64-linux-android"
            "x86_64-pc-windows-gnu"
          ];
        };

        rustPlatform = pkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        };

        # Android SDK with NDK, emulator and an x86_64 system image for the sample app.
        # The SDK license is accepted in the nixpkgs config above.
        androidSdk =
          (pkgs.androidenv.composeAndroidPackages {
            platformVersions = [ "35" ];
            buildToolsVersions = [ "35.0.0" ];
            includeNDK = true;
            includeEmulator = true;
            includeSystemImages = true;
            systemImageTypes = [ "google_apis" ];
            abiVersions = [ "x86_64" ];
            extraLicenses = [ "android-sdk-preview-license" ];
          }).androidsdk;
        androidSdkRoot = "${androidSdk}/libexec/android-sdk";

        # Only Rust sources feed the package, so doc edits do not trigger rebuilds.
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
          ];
        };

        nettun = rustPlatform.buildRustPackage {
          pname = "nettun";
          version = "0.1.0";
          inherit src;
          cargoLock.lockFile = ./Cargo.lock;
          # Unit tests run in CI through `cargo test`; keep the VM test build fast.
          doCheck = false;
          postInstall = ''
            install -Dm644 crates/nettun-ffi/include/nettun.h $out/include/nettun.h
          '';
          meta = {
            description = "Transport-agnostic VPN tunnel plumbing";
            license = lib.licenses.asl20;
            mainProgram = "nettun";
          };
        };

        # C consumer of the ABI, built against the installed library and header.
        nettunAbiTest = pkgs.stdenv.mkDerivation {
          name = "nettun-abi-test";
          src = ./tests/c;
          buildInputs = [ nettun ];
          buildPhase = ''
            $CC -Wall -Wextra -O2 -o nettun-abi-test nettun_abi_test.c -lnettun -lpthread
          '';
          installPhase = ''
            install -Dm755 nettun-abi-test $out/bin/nettun-abi-test
          '';
        };

        # The Go binding (bindings/go) needs the header next to it; Go sources that
        # use it via a `replace` directive need it inside their source tree too.
        goSrc = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./bindings/go
            ./examples/go-outline
            ./crates/nettun-ffi/include
          ];
        };

        # Conformance program of the Go binding, run in the VM test.
        goConformance = pkgs.buildGoModule {
          pname = "nettun-go-conformance";
          version = "0.1.0";
          src = goSrc;
          modRoot = "bindings/go";
          vendorHash = "sha256-sMnbsSJWGIIzk6Ia6sqHiJsONFe2vYWYjP3MbqtSisM=";
          buildInputs = [ nettun ];
          env.CGO_ENABLED = 1;
          postInstall = "mv $out/bin/conformance $out/bin/nettun-go-conformance";
        };

        # Go host application using the Outline SDK as the transport, via the binding.
        goOutlineExample = pkgs.buildGoModule {
          pname = "nettun-go-outline";
          version = "0.1.0";
          src = goSrc;
          modRoot = "examples/go-outline";
          vendorHash = "sha256-5rr1s4C29mVFQn2EE60UKJuoAjCNDk2384fXuSn+bkc=";
          buildInputs = [ nettun ];
          env.CGO_ENABLED = 1;
        };

        # Shadowsocks credentials for the test server; test-only values.
        ssPassword = "nettun-test-password";
        ssCipher = "chacha20-ietf-poly1305";

        # Uid the SOCKS proxy runs as inside the test VM; its traffic bypasses the tunnel.
        proxyUid = 990;

        # End-to-end test in QEMU: a client VM tunnels through a local SOCKS5 proxy to a
        # web server VM. Nothing here touches the host's network.
        e2eTest = pkgs.testers.runNixOSTest {
          name = "nettun-e2e";

          nodes = {
            server =
              { ... }:
              {
                networking.firewall.allowedTCPPorts = [
                  80
                  8388
                ];
                networking.firewall.allowedUDPPorts = [ 8388 ];
                services.nginx = {
                  enable = true;
                  virtualHosts."server".locations."/".return = "200 'hello from server'";
                };
                services.shadowsocks = {
                  enable = true;
                  localAddress = [ "0.0.0.0" ];
                  port = 8388;
                  password = ssPassword;
                  encryptionMethod = ssCipher;
                };
              };

            client =
              { pkgs, ... }:
              {
                environment.systemPackages = [
                  nettun
                  nettunAbiTest
                  goOutlineExample
                  goConformance
                  pkgs.curl
                  pkgs.iproute2
                ];
                services.resolved.enable = true;
                users.groups.proxy = { };
                users.users.proxy = {
                  isSystemUser = true;
                  group = "proxy";
                  uid = proxyUid;
                };
                systemd.services.microsocks = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network.target" ];
                  serviceConfig = {
                    User = "proxy";
                    ExecStart = "${pkgs.microsocks}/bin/microsocks -i 127.0.0.1 -p 1080";
                  };
                };
              };
          };

          testScript = ''
            NETTUN = "nettun --socks5 127.0.0.1:1080 --bypass-uid ${toString proxyUid} --dns 192.168.1.1 --log debug"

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
                client.succeed("ip rule show | grep -q 'uidrange ${toString proxyUid}-${toString proxyUid} lookup main'")
                client.succeed("ip route show table 7113 | grep -q 'default dev nettun0'")
                client.succeed("ip -6 route show table 7113 | grep -q '^unreachable default'")
                client.succeed("resolvectl status nettun0 | grep -q '192.168.1.1'")
                client.succeed("resolvectl status nettun0 | grep -q 'Default Route: yes'")

            with subtest("tcp traffic flows through the tunnel and the proxy"):
                out = client.succeed("curl -sf --max-time 20 http://server/")
                assert "hello from server" in out, f"unexpected body: {out!r}"
                client.succeed("journalctl -u microsocks | grep -q 'connected to 192.168.1'")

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
                client.succeed("grep -q 'removed stale routing state' /var/log/nettun3.log")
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
            ABI_CFG = "'{\"linux\":{\"bypass_uids\":[${toString proxyUid}]}}'"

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
                    f"nettun-go-outline -server {server_ip}:8388 -password ${ssPassword} "
                    f"-cipher ${ssCipher} -config '{{\"routes\":{{\"exclude\":[\"{server_ip}/32\"]}}}}' "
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
          '';
        };
      in
      {
        packages = {
          default = nettun;
          inherit nettun nettunAbiTest goOutlineExample goConformance;
        };

        checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          e2e = e2eTest;
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            rustToolchain
            cargo-ndk
            cargo-nextest
            rust-cbindgen
            pkg-config
            iproute2
            # Local SOCKS5 proxy for manual testing inside the VM only. Never run the
            # tunnel on the host: it captures all of its traffic.
            microsocks
            # Windows test VM (scripts/windows/vm.sh).
            qemu_kvm
            swtpm
            xorriso
            socat
            openssh
            # mingw binutils (dlltool, ld) for Windows cross-links; the cc wrapper itself
            # stays off PATH so cgo keeps the native compiler.
            pkgsCross.mingwW64.stdenv.cc.bintools.bintools
            # Android SDK, NDK, emulator (see androidSdk above), plus JDK and Gradle
            # for the sample app. Gradle fetches its dependencies from the network.
            androidSdk
            jdk17
            gradle
            ninja # the SDK's bundled ninja does not run from the nix store
          ];

          ANDROID_HOME = androidSdkRoot;
          ANDROID_SDK_ROOT = androidSdkRoot;
          ANDROID_NDK_HOME = "${androidSdkRoot}/ndk-bundle";
          ANDROID_NDK_ROOT = "${androidSdkRoot}/ndk-bundle";
          JAVA_HOME = "${pkgs.jdk17}";
          NETTUN_NINJA = "${pkgs.ninja}/bin/ninja";

          # Windows cross-linker by full path: putting the mingw cc wrapper on PATH would
          # shadow the native cc that cgo needs.
          CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "${pkgs.pkgsCross.mingwW64.stdenv.cc}/bin/x86_64-w64-mingw32-gcc";
          # The Rust windows-gnu target links libpthread.a, which nixpkgs' mcfgthread-based
          # mingw gcc does not ship; point it at winpthreads.
          CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS = "-L native=${pkgs.pkgsCross.mingwW64.windows.pthreads}/lib";

          OVMF_FD = "${pkgs.OVMF.fd}/FV";

          RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
          RUST_BACKTRACE = "1";
        };

        formatter = pkgs.nixfmt;
      }
    );
}
