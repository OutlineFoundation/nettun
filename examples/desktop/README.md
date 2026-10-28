# nettun desktop example

A desktop VPN client on nettun that speaks several unrelated protocols, to show that
nettun does not care what carries the traffic. Two parts:

- `backend/`: a Go program embedding nettun through the Go binding. The `tunnel`
  package is the protocol registry; every entry is one nettun transport shape:

  | protocol | what it is | nettun shape |
  |---|---|---|
  | `outline` | the Outline SDK from a config string (`ss://...` and the SDK's composable strategies) | dialers |
  | `wireguard` | WireGuard through wireguard-go; nettun carries raw IP packets | packets |
  | `ssh` | an SSH server as the VPN; streams over SSH channels, DNS steered to TCP by truncated replies | dialers |
  | `udptun` | a tiny custom protocol, IP over UDP sealed with ChaCha20-Poly1305; server in `cmd/udptun-server` | packets |
  | `lwip` | the Outline SDK's own lwIP stack over an Outline transport; nettun does device, routes, DNS, protection | packets |
  | `socks5` | nettun's built-in SOCKS5 client | dialers |

  The tunnel options (address, routes, exclusions, DNS, kill switch, reconnect) are
  nettun's `TunnelConfig`, the same for every protocol, passed as the `tunnel`
  member of a spec. `wireguard` fills address, DNS, MTU and routes from the
  configuration file when the spec leaves them unset.

- `app/`: the Electron user interface. It starts the backend elevated (`pkexec`
  on Linux, a UAC prompt on Windows) and drives it over the JSON-lines control
  socket; see its README. `nettun-desktop-cli` is the same client without Electron.

## The backend

```sh
nettun-backend -run spec.json [-exit-after 30]     # one session, events on stdout
nettun-backend -listen 127.0.0.1:7113 -token T    # control socket for the app
```

A spec:

```json
{"protocol": "wireguard", "config": "[Interface]\nPrivateKey = ...\n[Peer]\n...", "tunnel": {"kill_switch": true}}
```

Control protocol, one JSON object per line, first line `{"token":"T"}`:
`{"id":1,"op":"protocols"}`, `{"id":2,"op":"connect","spec":{...}}`,
`{"id":3,"op":"disconnect"}`, `{"id":4,"op":"status"}`, `{"id":5,"op":"shutdown"}`;
nettun's log lines arrive as `{"log":"..."}`; replies carry the `id`,
`ok` and a `result` or `error`; tunnel events arrive as `{"event":{...}}`.

The backend must run as root or elevated: nettun creates the device. Sockets the
protocols open go through nettun's protector, so the proxy, peer or SSH server is
reached on the physical network even with everything routed into the tunnel.

## Tests

The Linux VM test (`nix build .#checks.x86_64-linux.e2e`) runs one subtest per
protocol against fixtures on the server node: a WireGuard peer, `udptun-server`,
sshd with a password login, and the Shadowsocks server the other tests use. Keys
and passwords in `nix/vm-test.nix` are test-only values.
