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

// Conformance program for the Go binding, mirroring tests/c/nettun_abi_test.c and
// run by the VM test. Modes:
//
//	conformance socks5 HOST:PORT [probe-url]   built-in SOCKS5; fetches probe-url through the tunnel
//	conformance dialers HOST:PORT              Dialers transport over a plain SOCKS5 client in Go
//	conformance packets                        Packets transport; a reflector answers ICMP echo
//	conformance handoff                        DeviceHandoff; the reflector reads the device fd
//
// Events are printed as "event: <json>" lines. SIGINT stops the tunnel cleanly.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/net/proxy"

	"nettun"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: conformance socks5 HOST:PORT [probe] | dialers HOST:PORT | packets | handoff")
		os.Exit(2)
	}
	_ = nettun.InitLogging("debug")
	fmt.Println("version:", nettun.Version())

	// The VM test's server is on the client's own subnet, which nettun leaves on
	// the physical network by default; capture it, so that reaching the server
	// proves the tunnel.
	cfg := &nettun.Config{
		Routes: &nettun.Routes{LocalNetwork: "tunnel"},
		Linux:  &nettun.LinuxCfg{BypassUIDs: []uint32{990}},
	}
	var transport nettun.Transport
	var probe string
	var refl *reflector
	var tunnel *nettun.Tunnel

	switch os.Args[1] {
	case "socks5":
		transport = nettun.Socks5{Address: os.Args[2]}
		if len(os.Args) > 3 {
			probe = os.Args[3]
		}
	case "dialers":
		// A Go SOCKS5 client: the shape an Outline SDK transport has, with the
		// tunnel's Protect hook on the underlying dialer.
		socksAddr := os.Args[2]
		transport = nettun.Dialers{
			DialStream: func(ctx context.Context, addr string) (net.Conn, error) {
				base := &net.Dialer{Control: tunnel.Protect()}
				d, err := proxy.SOCKS5("tcp", socksAddr, nil, base)
				if err != nil {
					return nil, err
				}
				return d.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
			},
			ListenPacket: func(ctx context.Context) (net.PacketConn, error) {
				// microsocks has no UDP ASSOCIATE; plain UDP with the protect hook.
				lc := net.ListenConfig{Control: tunnel.Protect()}
				return lc.ListenPacket(ctx, "udp", ":0")
			},
		}
	case "packets":
		pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
		if err != nil {
			fail("socketpair", err)
		}
		transport = nettun.PacketsFd(pair[0])
		refl = newReflector(pair[1])
		refl.start()
	case "handoff":
		transport = nettun.DeviceHandoff{
			Attach: func(fd int) error {
				fmt.Printf("attach: fd=%d\n", fd)
				refl = newReflector(fd)
				refl.start()
				return nil
			},
			Detach: func() {
				fmt.Println("detach")
				refl.stop()
			},
		}
	default:
		os.Exit(2)
	}

	connected := make(chan struct{}, 1)
	t, err := nettun.New(cfg, transport, func(e nettun.Event) {
		js, _ := json.Marshal(e)
		fmt.Println("event:", string(js))
		if e.Type == "state_changed" && e.State == "connected" {
			select {
			case connected <- struct{}{}:
			default:
			}
		}
	})
	if err != nil {
		fail("New", err)
	}
	tunnel = t
	defer t.Close()
	if err := t.Start(); err != nil {
		fail("Start", err)
	}
	fmt.Println("started")

	if probe != "" {
		go func() {
			<-connected
			client := &http.Client{Timeout: 20 * time.Second}
			resp, err := client.Get(probe)
			if err != nil {
				fmt.Printf("probe %s failed: %v\n", probe, err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fmt.Printf("probe %s -> HTTP %d %q\n", probe, resp.StatusCode, string(body))
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	st, _ := t.Status()
	js, _ := json.Marshal(st)
	fmt.Println("status:", string(js))
	if err := t.Stop(); err != nil {
		fmt.Println("stop failed:", err)
	}
	if refl != nil {
		refl.stop()
	}
	fmt.Println("stopped")
}

func fail(what string, err error) {
	fmt.Fprintf(os.Stderr, "%s failed: %v\n", what, err)
	os.Exit(1)
}

// reflector swaps IPv4 addresses and turns ICMP echo requests into replies on an fd
// speaking raw IP packets, so ping works through a Packets or DeviceHandoff transport.
type reflector struct {
	fd   int
	done chan struct{}
	quit chan struct{}
}

func newReflector(fd int) *reflector {
	return &reflector{fd: fd, done: make(chan struct{}), quit: make(chan struct{})}
}

func (r *reflector) start() {
	go func() {
		defer close(r.done)
		buf := make([]byte, 65536)
		for {
			select {
			case <-r.quit:
				return
			default:
			}
			// Poll with a timeout so quit is observed; the fd is closed by nettun on stop.
			if !readable(r.fd, 200*time.Millisecond) {
				continue
			}
			n, err := syscall.Read(r.fd, buf)
			if n <= 0 {
				if err == syscall.EINTR || err == syscall.EAGAIN {
					continue
				}
				return
			}
			if reflect(buf[:n]) {
				if _, err := syscall.Write(r.fd, buf[:n]); err != nil {
					return
				}
			}
		}
	}()
}

func (r *reflector) stop() {
	select {
	case <-r.quit:
	default:
		close(r.quit)
	}
	<-r.done
}

func readable(fd int, d time.Duration) bool {
	var set syscall.FdSet
	set.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	n, err := syscall.Select(fd+1, &set, nil, nil, &tv)
	return err == nil && n > 0
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func reflect(p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	ihl := int(p[0]&0x0f) * 4
	if len(p) < ihl+8 || p[9] != 1 || p[ihl] != 8 {
		return false
	}
	var tmp [4]byte
	copy(tmp[:], p[12:16])
	copy(p[12:16], p[16:20])
	copy(p[16:20], tmp[:])
	p[ihl] = 0 // echo reply
	p[ihl+2], p[ihl+3] = 0, 0
	binary.BigEndian.PutUint16(p[ihl+2:], checksum(p[ihl:]))
	return true
}
