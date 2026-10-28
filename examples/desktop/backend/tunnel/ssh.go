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
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"nettun"
)

type sshConfig struct {
	Server              string `json:"server"`
	User                string `json:"user"`
	Password            string `json:"password,omitempty"`
	PrivateKey          string `json:"private_key,omitempty"` // PEM
	HostKey             string `json:"host_key,omitempty"`    // authorized_keys format
	InsecureSkipHostKey bool   `json:"insecure_skip_host_key,omitempty"`
}

// SSH carries streams only. UDP flows get a packet socket that answers DNS queries
// with a truncated response, which makes resolvers retry over TCP, through the
// tunnel; every other datagram is dropped. Outline shipped years on this trick.
func buildSSH(s *Session, config string) (nettun.Transport, error) {
	var c sshConfig
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return nil, fmt.Errorf("ssh config: %w", err)
	}
	if c.Server == "" || c.User == "" {
		return nil, errors.New("ssh config needs server and user")
	}
	cfg := &ssh.ClientConfig{User: c.User, Timeout: 15 * time.Second}
	if c.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(c.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("ssh private key: %w", err)
		}
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(c.Password))
	}
	switch {
	case c.HostKey != "":
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostKey))
		if err != nil {
			return nil, fmt.Errorf("ssh host key: %w", err)
		}
		cfg.HostKeyCallback = ssh.FixedHostKey(key)
	case c.InsecureSkipHostKey:
		cfg.HostKeyCallback = ssh.InsecureIgnoreHostKey() //nolint:gosec // opted in by the config
	default:
		return nil, errors.New("ssh config needs host_key, or insecure_skip_host_key for testing")
	}

	var (
		mu     sync.Mutex
		client *ssh.Client
	)
	s.onStarted(func() error {
		d := net.Dialer{Control: s.Protect(), Timeout: cfg.Timeout}
		raw, err := d.Dial("tcp", c.Server)
		if err != nil {
			return fmt.Errorf("ssh: %w", err)
		}
		cc, chans, reqs, err := ssh.NewClientConn(raw, c.Server, cfg)
		if err != nil {
			raw.Close()
			return fmt.Errorf("ssh: %w", err)
		}
		mu.Lock()
		client = ssh.NewClient(cc, chans, reqs)
		mu.Unlock()
		return nil
	})
	s.onCleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if client != nil {
			client.Close()
			client = nil
		}
	})
	return nettun.Dialers{
		DialStream: func(ctx context.Context, addr string) (net.Conn, error) {
			mu.Lock()
			cl := client
			mu.Unlock()
			if cl == nil {
				return nil, errors.New("ssh: not connected")
			}
			return cl.DialContext(ctx, "tcp", addr)
		},
		ListenPacket: func(ctx context.Context) (net.PacketConn, error) {
			return newDNSTruncateConn(), nil
		},
	}, nil
}

// dnsTruncateConn is a packet socket that never sends anything: a DNS query gets a
// reply with the TC bit set, so the resolver retries over TCP.
type dnsTruncateConn struct {
	replies chan dnsReply
	closed  chan struct{}
	once    sync.Once
}

type dnsReply struct {
	data []byte
	from net.Addr
}

func newDNSTruncateConn() *dnsTruncateConn {
	return &dnsTruncateConn{replies: make(chan dnsReply, 16), closed: make(chan struct{})}
}

func (c *dnsTruncateConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp.Port != 53 || len(p) < 12 {
		return len(p), nil // not DNS: dropped, there is no UDP over SSH
	}
	// Header: same id, QR=1, opcode and RD copied, TC=1, RA=1; no records, the
	// question section copied as is.
	reply := make([]byte, len(p))
	copy(reply, p)
	flags := binary.BigEndian.Uint16(p[2:4])
	flags = 0x8000 | (flags & 0x7900) | 0x0200 | 0x0080
	binary.BigEndian.PutUint16(reply[2:4], flags)
	binary.BigEndian.PutUint16(reply[6:8], 0)   // ANCOUNT
	binary.BigEndian.PutUint16(reply[8:10], 0)  // NSCOUNT
	binary.BigEndian.PutUint16(reply[10:12], 0) // ARCOUNT
	select {
	case c.replies <- dnsReply{data: reply, from: addr}:
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	return len(p), nil
}

func (c *dnsTruncateConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case r := <-c.replies:
		return copy(p, r.data), r.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *dnsTruncateConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *dnsTruncateConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4zero} }
func (c *dnsTruncateConn) SetDeadline(time.Time) error      { return nil }
func (c *dnsTruncateConn) SetReadDeadline(time.Time) error  { return nil }
func (c *dnsTruncateConn) SetWriteDeadline(time.Time) error { return nil }

var _ net.PacketConn = (*dnsTruncateConn)(nil)
var _ = os.ErrClosed
