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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"nettun"
	"nettun-desktop/udptun"
)

type udptunConfig struct {
	Server string `json:"server"`
	Key    string `json:"key"`
}

const udptunKeepalive = 15 * time.Second

// The custom protocol's client: one protected UDP socket, packets sealed out and
// opened in, a keepalive so the server learns where we are.
func buildUDPTun(s *Session, config string) (nettun.Transport, error) {
	var c udptunConfig
	if err := json.Unmarshal([]byte(config), &c); err != nil {
		return nil, fmt.Errorf("udptun config: %w", err)
	}
	key, err := udptun.ParseKey(c.Key)
	if err != nil {
		return nil, err
	}
	cipher, err := udptun.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if c.Server == "" {
		return nil, errors.New("udptun config needs server")
	}
	var (
		mu   sync.Mutex
		conn *net.UDPConn
		stop = make(chan struct{})
	)
	s.onStarted(func() error {
		server, err := net.ResolveUDPAddr("udp", c.Server)
		if err != nil {
			return fmt.Errorf("udptun server: %w", err)
		}
		lc := net.ListenConfig{Control: s.Protect()}
		pc, err := lc.ListenPacket(context.Background(), "udp", ":0")
		if err != nil {
			return fmt.Errorf("udptun socket: %w", err)
		}
		u := pc.(*net.UDPConn)
		mu.Lock()
		conn = u
		mu.Unlock()
		keepalive := func() {
			mu.Lock()
			defer mu.Unlock()
			_, _ = u.WriteToUDP(cipher.Seal(nil), server)
		}
		keepalive()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, _, err := u.ReadFromUDP(buf)
				if err != nil {
					return
				}
				packet, err := cipher.Open(buf[:n])
				if err != nil || len(packet) == 0 {
					continue
				}
				_ = s.Inject(packet)
			}
		}()
		go func() {
			t := time.NewTicker(udptunKeepalive)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					keepalive()
				case <-stop:
					return
				}
			}
		}()
		return nil
	})
	s.onCleanup(func() {
		close(stop)
		mu.Lock()
		defer mu.Unlock()
		if conn != nil {
			conn.Close()
			conn = nil
		}
	})
	serverAddr := c.Server
	return nettun.Packets{Send: func(packet []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if conn == nil {
			// nettun is up before the onStarted hook has opened the socket, and the
			// OS sends at once; a failed Send would fail the session. Drop instead.
			return nil
		}
		server, err := net.ResolveUDPAddr("udp", serverAddr)
		if err != nil {
			return err
		}
		_, err = conn.WriteToUDP(cipher.Seal(packet), server)
		return err
	}}, nil
}
