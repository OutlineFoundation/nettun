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

//go:build linux

// udptun-server: the server side of the example's custom protocol. Creates a TUN
// device, gives it an address, and relays sealed datagrams between the last client
// seen and that device. Forwarding and NAT are the host's job (see the VM test).
//
//	udptun-server -listen :5553 -key <64 hex> -tun-addr 10.86.0.1/24
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"

	"nettun-desktop/udptun"
)

func openTun(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var ifr [unix.IFNAMSIZ + 64]byte
	copy(ifr[:unix.IFNAMSIZ-1], name)
	*(*uint16)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		unix.Close(fd)
		return nil, errno
	}
	return os.NewFile(uintptr(fd), name), nil
}

func main() {
	listen := flag.String("listen", ":5553", "UDP address to listen on")
	hexKey := flag.String("key", "", "pre-shared key, 64 hex characters")
	tunName := flag.String("tun", "udptun0", "TUN device name")
	tunAddr := flag.String("tun-addr", "10.86.0.1/24", "address for the TUN device")
	mtu := flag.Int("mtu", 1400, "TUN MTU")
	flag.Parse()
	key, err := udptun.ParseKey(*hexKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cipher, err := udptun.NewCipher(key)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tun, err := openTun(*tunName)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun:", err)
		os.Exit(1)
	}
	for _, args := range [][]string{
		{"addr", "add", *tunAddr, "dev", *tunName},
		{"link", "set", *tunName, "up", "mtu", fmt.Sprint(*mtu)},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "ip %v: %v: %s\n", args, err, out)
			os.Exit(1)
		}
	}
	laddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	fmt.Printf("udptun-server on %s, device %s %s\n", conn.LocalAddr(), *tunName, *tunAddr)

	var (
		mu     sync.Mutex
		client *net.UDPAddr
	)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				fmt.Fprintln(os.Stderr, "tun read:", err)
				os.Exit(1)
			}
			mu.Lock()
			dst := client
			mu.Unlock()
			if dst == nil {
				continue
			}
			if _, err := conn.WriteToUDP(cipher.Seal(buf[:n]), dst); err != nil {
				fmt.Fprintln(os.Stderr, "send:", err)
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "recv:", err)
			os.Exit(1)
		}
		packet, err := cipher.Open(buf[:n])
		if err != nil {
			continue // not ours
		}
		mu.Lock()
		if client == nil || client.String() != from.String() {
			fmt.Println("client at", from)
			client = from
		}
		mu.Unlock()
		if len(packet) == 0 {
			continue // keepalive
		}
		if _, err := tun.Write(packet); err != nil {
			fmt.Fprintln(os.Stderr, "tun write:", err)
		}
	}
}
