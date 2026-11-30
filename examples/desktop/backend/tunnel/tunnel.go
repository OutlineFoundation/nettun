// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package tunnel turns a protocol name and a configuration string into a running
// nettun tunnel. It is the piece the desktop backend and, later, the mobile
// library share: every protocol here is one nettun transport shape, and the
// tunnel options (routes, DNS, kill switch) are nettun's own and the same for all.
package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"nettun"
)

// Spec is what a client asks for: a protocol, its configuration, nettun's options.
type Spec struct {
	Protocol string        `json:"protocol"`
	Config   string        `json:"config"`
	Tunnel   nettun.Config `json:"tunnel"`
	// ResolverTCP asks the network's resolvers over TCP only when a protocol
	// resolves its own server's name, for networks that drop UDP to port 53.
	ResolverTCP bool `json:"resolver_tcp,omitempty"`
}

// Protocol describes one entry of the registry for user interfaces.
type Protocol struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
	// Which nettun transport shape it uses: "dialers" (proxy-shaped, nettun's own
	// TCP/IP stack dials per flow) or "packets" (VPN-shaped, raw IP packets).
	Shape      string `json:"shape"`
	ConfigHelp string `json:"config_help"`
	Example    string `json:"example"`
	build      func(s *Session, config string) (nettun.Transport, error)
}

// Protocols lists what Open accepts, in presentation order.
var Protocols = []Protocol{
	{
		Name:       "outline",
		Summary:    "Outline SDK transport from a config string (Shadowsocks and the SDK's composable strategies)",
		Shape:      "dialers",
		ConfigHelp: "An Outline transport config: ss://... or a pipe-separated chain such as tlsfrag:1|ss://...",
		Example:    "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@proxy.example:8388",
		build:      buildOutline,
	},
	{
		Name:       "wireguard",
		Summary:    "WireGuard through wireguard-go, nettun carries raw IP packets",
		Shape:      "packets",
		ConfigHelp: "A WireGuard configuration file ([Interface] and one [Peer]); Address, DNS and AllowedIPs fill the tunnel options unless set explicitly",
		Example:    "[Interface]\nPrivateKey = ...\nAddress = 10.87.0.2/24\n\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example:51820\nAllowedIPs = 0.0.0.0/0",
		build:      buildWireGuard,
	},
	{
		Name:       "ssh",
		Summary:    "An SSH server as the VPN: streams over SSH channels, DNS steered to TCP",
		Shape:      "dialers",
		ConfigHelp: `JSON: {"server":"host:22","user":"...","password":"..."} or "private_key" (PEM); "host_key" pins the server, "insecure_skip_host_key" skips the check`,
		Example:    `{"server":"ssh.example:22","user":"vpn","password":"secret","insecure_skip_host_key":true}`,
		build:      buildSSH,
	},
	{
		Name:       "udptun",
		Summary:    "A tiny custom VPN protocol: IP over UDP sealed with ChaCha20-Poly1305, server in this repository",
		Shape:      "packets",
		ConfigHelp: `JSON: {"server":"host:5553","key":"<64 hex chars>"}; set the tunnel's ipv4 inside the server's subnet`,
		Example:    `{"server":"tun.example:5553","key":"0000...0000"}`,
		build:      buildUDPTun,
	},
	{
		Name:       "lwip",
		Summary:    "The Outline SDK's own lwIP stack over an Outline transport; nettun only does device, routes, DNS and protection",
		Shape:      "packets",
		ConfigHelp: "An Outline transport config, as for outline",
		Example:    "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@proxy.example:8388",
		build:      buildLwIP,
	},
	{
		Name:       "socks5",
		Summary:    "nettun's built-in SOCKS5 client",
		Shape:      "dialers",
		ConfigHelp: "host:port of a SOCKS5 proxy, no authentication",
		Example:    "127.0.0.1:1080",
		build:      buildSocks5,
	},
}

// Lookup finds a protocol by name.
func Lookup(name string) (Protocol, bool) {
	for _, p := range Protocols {
		if p.Name == name {
			return p, true
		}
	}
	return Protocol{}, false
}

// Session is one tunnel: a nettun tunnel plus whatever the protocol runs beside it.
type Session struct {
	Spec Spec

	mu      sync.Mutex
	tunnel  *nettun.Tunnel
	started []func() error // run after nettun is up: open sockets, bring engines up
	cleanup []func()       // run at stop, before nettun stops
}

// Open builds the transport and the nettun tunnel without starting anything.
func Open(spec Spec, onEvent func(nettun.Event)) (*Session, error) {
	p, ok := Lookup(spec.Protocol)
	if !ok {
		return nil, fmt.Errorf("unknown protocol %q", spec.Protocol)
	}
	s := &Session{Spec: spec}
	transport, err := p.build(s, spec.Config)
	if err != nil {
		s.runCleanup()
		return nil, fmt.Errorf("%s: %w", spec.Protocol, err)
	}
	t, err := nettun.New(&s.Spec.Tunnel, transport, onEvent)
	if err != nil {
		s.runCleanup()
		return nil, err
	}
	s.tunnel = t
	return s, nil
}

// Start brings the tunnel up, then the protocol's own machinery (sockets can only
// be protected once nettun runs). A failure of the latter stops the tunnel again.
func (s *Session) Start() error {
	if err := s.tunnel.Start(); err != nil {
		return err
	}
	for _, f := range s.started {
		if err := f(); err != nil {
			_ = s.tunnel.Stop()
			return err
		}
	}
	return nil
}

// StartWithFd is Start over a device the host created (Android's VpnService):
// nettun takes ownership of fd, and protect keeps the protocol's sockets out of
// the tunnel (VpnService.protect).
func (s *Session) StartWithFd(fd int, protect func(fd int) error) error {
	if err := s.tunnel.StartWithFd(fd, protect); err != nil {
		return err
	}
	for _, f := range s.started {
		if err := f(); err != nil {
			_ = s.tunnel.Stop()
			return err
		}
	}
	return nil
}

// Stop tears down the protocol's machinery, then the tunnel. Idempotent.
func (s *Session) Stop() error {
	s.runCleanup()
	return s.tunnel.Stop()
}

// Close releases everything; call Stop first for a clean teardown.
func (s *Session) Close() {
	s.runCleanup()
	s.tunnel.Close()
}

func (s *Session) Status() (nettun.Status, error) { return s.tunnel.Status() }

func (s *Session) runCleanup() {
	s.mu.Lock()
	fns := s.cleanup
	s.cleanup = nil
	s.mu.Unlock()
	for i := len(fns) - 1; i >= 0; i-- {
		fns[i]()
	}
}

func (s *Session) onStarted(f func() error) { s.started = append(s.started, f) }
func (s *Session) onCleanup(f func())       { s.cleanup = append(s.cleanup, f) }

// Protect returns a net.Dialer / net.ListenConfig Control function that keeps a
// socket out of the tunnel. Usable only once the tunnel runs, which is why
// protocols open their sockets in an onStarted hook.
func (s *Session) Protect() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if s.tunnel == nil {
			return errors.New("protect: tunnel not created yet")
		}
		return s.tunnel.Protect()(network, address, c)
	}
}

// Resolver returns the resolver for the names a protocol dials itself, its
// server's first of all. While the tunnel is up the system resolver points at the
// tunnel, and a lookup made there for the protocol's own server would wait on the
// protocol; this one asks the physical network's resolvers over protected sockets.
// It is nil, which net.Dialer reads as the system resolver, before the tunnel runs
// and where the host owns the device (Android): nettun knows no resolver there.
func (s *Session) Resolver() *net.Resolver {
	if s.tunnel == nil {
		return nil
	}
	if st, err := s.tunnel.Status(); err != nil || len(st.SystemResolvers) == 0 {
		return nil
	}
	r := s.tunnel.Resolver()
	if s.Spec.ResolverTCP {
		// Go frames DNS for a stream when the connection it gets is one.
		dial := r.Dial
		r.Dial = func(ctx context.Context, _, address string) (net.Conn, error) {
			return dial(ctx, "tcp", address)
		}
	}
	return r
}

// Dialer returns the dialer for a protocol's own connections: sockets kept out of
// the tunnel, names resolved by [Session.Resolver]. Built per dial, since both
// depend on the session's state.
func (s *Session) Dialer() *net.Dialer {
	return &net.Dialer{Control: s.Protect(), Resolver: s.Resolver()}
}

// ResolveUDPAddr is net.ResolveUDPAddr through [Session.Resolver].
func (s *Session) ResolveUDPAddr(address string) (*net.UDPAddr, error) {
	r := s.Resolver()
	if r == nil {
		return net.ResolveUDPAddr("udp", address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p, err := net.LookupPort("udp", port)
	if err != nil {
		return nil, err
	}
	ips, err := r.LookupNetIP(context.Background(), "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ips[0].Unmap(), uint16(p))), nil
}

// Inject delivers a packet coming back from a packets-shaped protocol to the device.
func (s *Session) Inject(packet []byte) error { return s.tunnel.TransportInject(packet) }

// ParseSpec decodes a Spec from JSON.
func ParseSpec(data []byte) (Spec, error) {
	var spec Spec
	if err := json.Unmarshal(data, &spec); err != nil {
		return spec, err
	}
	if spec.Protocol == "" {
		return spec, errors.New("spec: protocol is required")
	}
	return spec, nil
}
