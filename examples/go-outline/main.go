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

// nettun-go-outline: the Outline SDK as a nettun transport, through the Go binding.
// Shadowsocks streams and packets are not OS sockets, so the binding's Dialers
// transport carries them over nettun's blocking-callback mechanism.
//
//	nettun-go-outline -server HOST:PORT -password SECRET [-cipher chacha20-ietf-poly1305] [-config JSON]
//
// Used by the VM test; SIGINT stops the tunnel cleanly.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/transport/shadowsocks"

	"nettun"
)

func main() {
	server := flag.String("server", "", "Shadowsocks server host:port")
	password := flag.String("password", "", "Shadowsocks password")
	cipher := flag.String("cipher", "chacha20-ietf-poly1305", "Shadowsocks cipher")
	configJSON := flag.String("config", "{}", "nettun TunnelConfig JSON")
	flag.Parse()
	if *server == "" || *password == "" {
		fmt.Fprintln(os.Stderr, "usage: nettun-go-outline -server HOST:PORT -password SECRET")
		os.Exit(2)
	}

	var cfg nettun.Config
	if err := json.Unmarshal([]byte(*configJSON), &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(1)
	}
	key, err := shadowsocks.NewEncryptionKey(*cipher, *password)
	if err != nil {
		fmt.Fprintln(os.Stderr, "key:", err)
		os.Exit(1)
	}

	// The tunnel is needed for the protect hook, and the dialers are needed for the
	// tunnel: build the dialers lazily around a pointer the hook reads at dial time.
	var tunnel *nettun.Tunnel
	// The server may be given by name, and the SDK resolves it at every dial. Once
	// the tunnel is up the system resolver points at the tunnel, so the name is
	// resolved by the physical network's resolvers over protected sockets.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if tunnel == nil {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
		return tunnel.Resolver().Dial(ctx, network, address)
	}}
	base := net.Dialer{Resolver: resolver, Control: func(network, address string, c syscall.RawConn) error {
		if tunnel == nil {
			return nil
		}
		return tunnel.Protect()(network, address, c)
	}}
	streamDialer, err := shadowsocks.NewStreamDialer(&transport.TCPEndpoint{Dialer: base, Address: *server}, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stream dialer:", err)
		os.Exit(1)
	}
	packetListener, err := shadowsocks.NewPacketListener(&transport.UDPEndpoint{Dialer: base, Address: *server}, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "packet listener:", err)
		os.Exit(1)
	}
	dialers := nettun.Dialers{
		DialStream: func(ctx context.Context, addr string) (net.Conn, error) {
			return streamDialer.DialStream(ctx, addr)
		},
		ListenPacket: packetListener.ListenPacket,
	}

	_ = nettun.InitLogging("info")
	tunnel, err = nettun.New(&cfg, dialers, func(e nettun.Event) {
		js, _ := json.Marshal(e)
		fmt.Println("event:", string(js))
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "nettun.New:", err)
		os.Exit(1)
	}
	defer tunnel.Close()
	if err := tunnel.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "Start:", err)
		os.Exit(1)
	}
	fmt.Println("started")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	st, _ := tunnel.Status()
	js, _ := json.Marshal(st)
	fmt.Println("status:", string(js))
	tunnel.Stop()
	fmt.Println("stopped")
}
