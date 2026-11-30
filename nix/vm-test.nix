# End-to-end test in QEMU: a client VM tunnels through a local SOCKS5 proxy and a
# Shadowsocks server to a web server VM. Nothing here touches the host's network.
# The test script itself is vm-test/test.py; the constants below are prepended to it.
{ pkgs, packages }:
let
  # Shadowsocks credentials for the test server; test-only values.
  ssPassword = "nettun-test-password";
  ssCipher = "chacha20-ietf-poly1305";

  # Uid the SOCKS proxy runs as inside the test VM; its traffic bypasses the tunnel.
  proxyUid = 990;

  # Test-only keys for the desktop example's protocols: a WireGuard pair for the
  # server and the client, the custom tunnel's pre-shared key, an SSH password.
  wgServerPrivateKey = "0D6B+0oiPR6Dsz6Xcqzei81H046VEq8C2wnUyVOIWFc=";
  wgServerPublicKey = "NTp9BMRdSHFJJQemAHKzqmotM+BQ4AORO4LPwTLflVQ=";
  wgClientPrivateKey = "oF2Blvs4hv3qBByj4ir9n6Vn8aP2PwMaQZUz+QH2hk8=";
  wgClientPublicKey = "/L38CLVSVleF1QaSVgxzPR6A5+W8nDs4kZ9g4yuuW2o=";
  udptunKey = "6e657474756e2d746573742d6b65792d6e657474756e2d746573742d6b657921";
  sshPassword = "nettun-ssh";

  # Multicast and broadcast probes for the local-network subtest.
  discovery = pkgs.writers.writePython3Bin "discovery" { } (builtins.readFile ./vm-test/discovery.py);

  # A client VM: nettun, the test programs and a local SOCKS5 proxy as a bypass uid.
  clientNode =
    resolved:
    { pkgs, ... }:
    {
      environment.systemPackages = [
        packages.nettun
        packages.nettunAbiTest
        packages.goOutlineExample
        packages.desktopBackend
        packages.desktopCli
        packages.goConformance
        packages.jsConformance
        pkgs.curl
        pkgs.iproute2
        discovery
      ];
      # Discovery: announcements (1900) and the answers to the probe's port, which
      # come from a unicast address the firewall cannot relate to a multicast query.
      networking.firewall.allowedUDPPorts = [
        1900
        50000
      ];
      services.resolved.enable = resolved;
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
in
pkgs.testers.runNixOSTest {
  name = "nettun-e2e";

  nodes = {
    server =
      { pkgs, ... }:
      {
        networking.firewall.allowedTCPPorts = [
          22
          53
          80
          8388
        ];
        networking.firewall.allowedUDPPorts = [
          53
          8388
          51820
          5553
          1900
        ];
        # Names for the split-by-name subtest: both resolve to this server, the
        # proxy's log tells which path a connection took. `proxy.test` is the
        # Shadowsocks server as a transport names it.
        services.dnsmasq = {
          enable = true;
          resolveLocalQueries = false;
          settings = {
            no-resolv = true;
            address = [
              "/tunnel.test/192.168.1.3"
              "/direct.test/192.168.1.3"
              "/proxy.test/192.168.1.3"
            ];
            interface = "eth1";
            bind-interfaces = true;
          };
        };
        # The desktop example's VPN-shaped protocols terminate here: a WireGuard
        # peer and the custom tunnel's server, both with forwarding so the client
        # reaches nginx through them; and an SSH login for the ssh protocol.
        networking.wireguard.interfaces.wg0 = {
          ips = [ "10.87.0.1/24" ];
          listenPort = 51820;
          privateKey = wgServerPrivateKey;
          peers = [
            {
              publicKey = wgClientPublicKey;
              allowedIPs = [ "10.87.0.2/32" ];
            }
          ];
        };
        networking.nat = {
          enable = true;
          internalIPs = [
            "10.87.0.0/24"
            "10.86.0.0/24"
          ];
          externalInterface = "eth1";
        };
        systemd.services.udptun-server = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          path = [ pkgs.iproute2 ];
          serviceConfig.ExecStart = "${packages.desktopBackend}/bin/udptun-server -listen :5553 -key ${udptunKey} -tun-addr 10.86.0.1/24";
        };
        services.openssh = {
          enable = true;
          settings.PasswordAuthentication = true;
        };
        users.users.vpn = {
          isNormalUser = true;
          password = sshPassword;
        };
        environment.systemPackages = [
          pkgs.wireguard-tools
          discovery
        ];
        # The device on the local network that answers discovery.
        systemd.services.discovery = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network-online.target" ];
          wants = [ "network-online.target" ];
          serviceConfig = {
            ExecStart = "${discovery}/bin/discovery respond 239.255.255.250 1900 192.168.1.3";
            Restart = "on-failure";
            RestartSec = 1;
          };
        };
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

    # The main client runs systemd-resolved, like most desktops; `nores` has no
    # resolver daemon at all, so DNS must go through /etc/resolv.conf there.
    client = clientNode true;
    nores = clientNode false;
    # A kernel booted without the IPv6 stack (`ipv6.disable=1`): no IPv6 routing
    # tables or rules exist there, and the tunnel must still carry IPv4. Named to
    # sort after `server`: the test driver numbers the nodes in name order and the
    # script knows the server as 192.168.1.3.
    v4only = {
      imports = [ (clientNode true) ];
      boot.kernelParams = [ "ipv6.disable=1" ];
      networking.enableIPv6 = false;
    };
  };

  testScript = ''
    PROXY_UID = ${toString proxyUid}
    SS_PASSWORD = "${ssPassword}"
    SS_CIPHER = "${ssCipher}"
    WG_CLIENT_PRIVATE_KEY = "${wgClientPrivateKey}"
    WG_SERVER_PUBLIC_KEY = "${wgServerPublicKey}"
    UDPTUN_KEY = "${udptunKey}"
    SSH_PASSWORD = "${sshPassword}"
  ''
  + builtins.readFile ./vm-test/test.py;
}
