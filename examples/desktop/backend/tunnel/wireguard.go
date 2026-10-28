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

package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"nettun"
)

// wgConfig is the part of a WireGuard configuration file this example understands.
type wgConfig struct {
	privateKey   string // hex
	addresses    []string
	dns          []string
	mtu          int
	peerPublic   string // hex
	presharedKey string // hex
	endpoint     string
	allowedIPs   []string
	keepalive    int
}

func parseWireGuardKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("not a WireGuard key: %q", b64)
	}
	return hex.EncodeToString(raw), nil
}

func parseWireGuardConfig(text string) (*wgConfig, error) {
	c := &wgConfig{mtu: 1420, keepalive: 25}
	section := ""
	peers := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			if section == "peer" {
				peers++
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("wireguard config: cannot parse %q", line)
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		list := func() []string {
			var out []string
			for _, v := range strings.Split(value, ",") {
				if v = strings.TrimSpace(v); v != "" {
					out = append(out, v)
				}
			}
			return out
		}
		var err error
		switch section + "." + key {
		case "interface.privatekey":
			c.privateKey, err = parseWireGuardKey(value)
		case "interface.address":
			c.addresses = append(c.addresses, list()...)
		case "interface.dns":
			c.dns = append(c.dns, list()...)
		case "interface.mtu":
			c.mtu, err = strconv.Atoi(value)
		case "peer.publickey":
			c.peerPublic, err = parseWireGuardKey(value)
		case "peer.presharedkey":
			c.presharedKey, err = parseWireGuardKey(value)
		case "peer.endpoint":
			c.endpoint = value
		case "peer.allowedips":
			c.allowedIPs = append(c.allowedIPs, list()...)
		case "peer.persistentkeepalive":
			c.keepalive, err = strconv.Atoi(value)
		default:
			// ListenPort, Table, PostUp and friends are the host's business, not ours.
		}
		if err != nil {
			return nil, fmt.Errorf("wireguard config: %s: %w", key, err)
		}
	}
	if c.privateKey == "" || c.peerPublic == "" || c.endpoint == "" {
		return nil, errors.New("wireguard config needs PrivateKey, one [Peer] with PublicKey and Endpoint")
	}
	if peers != 1 {
		return nil, fmt.Errorf("wireguard config: %d peers, this example routes through exactly one", peers)
	}
	if len(c.allowedIPs) == 0 {
		c.allowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	return c, nil
}

// uapi renders the configuration in wireguard-go's IPC format. The endpoint is
// resolved here, before the tunnel is up, with the system resolver.
func (c *wgConfig) uapi() (string, error) {
	ep, err := net.ResolveUDPAddr("udp", c.endpoint)
	if err != nil {
		return "", fmt.Errorf("wireguard endpoint: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\npublic_key=%s\n", c.privateKey, c.peerPublic)
	if c.presharedKey != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", c.presharedKey)
	}
	fmt.Fprintf(&b, "endpoint=%s\npersistent_keepalive_interval=%d\nreplace_allowed_ips=true\n", ep.String(), c.keepalive)
	for _, ip := range c.allowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
	}
	return b.String(), nil
}

// nettunTun is the device wireguard-go reads and writes: packets leaving nettun's
// device arrive through Packets.Send, decrypted packets go back with Inject.
type nettunTun struct {
	s      *Session
	mtu    int
	in     chan []byte
	events chan tun.Event
	closed chan struct{}
}

func (t *nettunTun) File() *os.File { return nil }
func (t *nettunTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}
func (t *nettunTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if err := t.s.Inject(b[offset:]); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}
func (t *nettunTun) MTU() (int, error)        { return t.mtu, nil }
func (t *nettunTun) Name() (string, error)    { return "nettun", nil }
func (t *nettunTun) Events() <-chan tun.Event { return t.events }
func (t *nettunTun) BatchSize() int           { return 1 }
func (t *nettunTun) Close() error {
	select {
	case <-t.closed:
	default:
		close(t.closed)
		close(t.events)
	}
	return nil
}

// protectedBind is wireguard-go's UDP socket, opened through nettun's protector so
// the encrypted packets leave on the physical interface.
type protectedBind struct {
	s    *Session
	conn *net.UDPConn
}

func (b *protectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	lc := net.ListenConfig{Control: b.s.Protect()}
	pc, err := lc.ListenPacket(context.Background(), "udp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, 0, err
	}
	b.conn = pc.(*net.UDPConn)
	actual := uint16(b.conn.LocalAddr().(*net.UDPAddr).Port)
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, err := b.conn.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, actual, nil
}
func (b *protectedBind) Close() error {
	if b.conn != nil {
		return b.conn.Close()
	}
	return nil
}
func (b *protectedBind) SetMark(uint32) error { return nil } // the protector did it
func (b *protectedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.conn == nil {
		return net.ErrClosed
	}
	ap := ep.(*conn.StdNetEndpoint).AddrPort
	for _, buf := range bufs {
		if _, err := b.conn.WriteToUDPAddrPort(buf, ap); err != nil {
			return err
		}
	}
	return nil
}
func (b *protectedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}
func (b *protectedBind) BatchSize() int { return 1 }

func buildWireGuard(s *Session, config string) (nettun.Transport, error) {
	c, err := parseWireGuardConfig(config)
	if err != nil {
		return nil, err
	}
	uapi, err := c.uapi()
	if err != nil {
		return nil, err
	}
	// The configuration file's network settings become nettun's unless the spec
	// set them itself.
	tc := &s.Spec.Tunnel
	for _, a := range c.addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			if p.Addr().Is4() && tc.IPv4 == "" {
				tc.IPv4 = a
			} else if p.Addr().Is6() && tc.IPv6 == "" {
				tc.IPv6 = a
			}
		}
	}
	if len(tc.DNS) == 0 {
		tc.DNS = c.dns
	}
	if tc.MTU == 0 {
		tc.MTU = uint16(c.mtu)
	}
	if tc.Routes == nil || len(tc.Routes.Include) == 0 {
		if tc.Routes == nil {
			tc.Routes = &nettun.Routes{}
		}
		tc.Routes.Include = c.allowedIPs
	}

	t := &nettunTun{s: s, mtu: c.mtu, in: make(chan []byte, 256), events: make(chan tun.Event, 4), closed: make(chan struct{})}
	bind := &protectedBind{s: s}
	level := device.LogLevelError
	if os.Getenv("NETTUN_WG_VERBOSE") != "" {
		level = device.LogLevelVerbose
	}
	dev := device.NewDevice(t, bind, device.NewLogger(level, "wireguard: "))
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard: %w", err)
	}
	s.onStarted(func() error {
		t.events <- tun.EventUp
		if err := dev.Up(); err != nil {
			return fmt.Errorf("wireguard up: %w", err)
		}
		return nil
	})
	s.onCleanup(func() {
		dev.Close() // closes the bind and the tun
	})
	return nettun.Packets{Send: func(packet []byte) error {
		p := make([]byte, len(packet))
		copy(p, packet)
		select {
		case t.in <- p:
		default: // wireguard-go is behind; a real device would drop too
		}
		return nil
	}}, nil
}
