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

  # A client VM: nettun, the test programs and a local SOCKS5 proxy as a bypass uid.
  clientNode =
    resolved:
    { pkgs, ... }:
    {
      environment.systemPackages = [
        packages.nettun
        packages.nettunAbiTest
        packages.goOutlineExample
        packages.goConformance
        packages.jsConformance
        pkgs.curl
        pkgs.iproute2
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

    # The main client runs systemd-resolved, like most desktops; `nores` has no
    # resolver daemon at all, so DNS must go through /etc/resolv.conf there.
    client = clientNode true;
    nores = clientNode false;
  };

  testScript = ''
    PROXY_UID = ${toString proxyUid}
    SS_PASSWORD = "${ssPassword}"
    SS_CIPHER = "${ssCipher}"
  ''
  + builtins.readFile ./vm-test/test.py;
}
