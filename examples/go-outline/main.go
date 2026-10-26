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

// nettun-go-outline: a Go host application driving nettun through the C ABI with the
// Outline SDK as the transport. Shadowsocks streams and packets are not OS sockets,
// so this uses the blocking-callback dialer mechanism of nettun_transport.
//
//	nettun-go-outline -server HOST:PORT -password SECRET [-cipher chacha20-ietf-poly1305] [-config JSON]
//
// Used by the VM test; SIGINT stops the tunnel cleanly.
package main

/*
#cgo LDFLAGS: -lnettun
#include <stdlib.h>
#include <string.h>
#include "nettun.h"

// cgo exports these without const qualifiers; cast at the assignment below.
extern uint64_t goOpenStream(void*, char*);
extern intptr_t goReadStream(void*, uint64_t, uint8_t*, size_t);
extern intptr_t goWriteStream(void*, uint64_t, uint8_t*, size_t);
extern void     goCloseStream(void*, uint64_t);
extern uint64_t goOpenPacket(void*);
extern intptr_t goSendPacketTo(void*, uint64_t, uint8_t*, size_t, char*);
extern intptr_t goRecvPacketFrom(void*, uint64_t, uint8_t*, size_t, char*, size_t);
extern void     goClosePacket(void*, uint64_t);
extern void     goOnEvent(void*, char*);

static nettun_transport go_dialers(void) {
	nettun_transport t;
	memset(&t, 0, sizeof t);
	t.kind = NETTUN_TRANSPORT_KIND_DIALERS;
	t.packet_fd = -1;
	t.open_stream = (__typeof__(t.open_stream))goOpenStream;
	t.read_stream = (__typeof__(t.read_stream))goReadStream;
	t.write_stream = (__typeof__(t.write_stream))goWriteStream;
	t.close_stream = (__typeof__(t.close_stream))goCloseStream;
	t.open_packet = (__typeof__(t.open_packet))goOpenPacket;
	t.send_packet_to = (__typeof__(t.send_packet_to))goSendPacketTo;
	t.recv_packet_from = (__typeof__(t.recv_packet_from))goRecvPacketFrom;
	t.close_packet = (__typeof__(t.close_packet))goClosePacket;
	return t;
}

static nettun_event_cb go_event_cb(void) { return (nettun_event_cb)goOnEvent; }
*/
import "C"

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/transport/shadowsocks"
)

var (
	tunnel  *C.nettun_tunnel
	streamD transport.StreamDialer
	packetL transport.PacketListener
	handles sync.Map // uint64 -> net.Conn or net.PacketConn
	nextID  atomic.Uint64
)

// Every socket the transport opens must stay out of the tunnel.
func protect(_, _ string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		if tunnel != nil {
			C.nettun_protect_socket(tunnel, C.int64_t(fd), nil)
		}
	})
}

func store(v any) C.uint64_t {
	id := nextID.Add(1)
	handles.Store(id, v)
	return C.uint64_t(id)
}

//export goOpenStream
func goOpenStream(_ unsafe.Pointer, addr *C.char) C.uint64_t {
	conn, err := streamD.DialStream(context.Background(), C.GoString(addr))
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial stream:", err)
		return 0
	}
	return store(conn)
}

//export goReadStream
func goReadStream(_ unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t) C.intptr_t {
	v, ok := handles.Load(uint64(h))
	if !ok {
		return -1
	}
	r, err := v.(net.Conn).Read(unsafe.Slice((*byte)(buf), int(n)))
	if r == 0 && err != nil {
		return 0 // EOF or error: nettun closes the flow
	}
	return C.intptr_t(r)
}

//export goWriteStream
func goWriteStream(_ unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t) C.intptr_t {
	v, ok := handles.Load(uint64(h))
	if !ok {
		return -1
	}
	w, err := v.(net.Conn).Write(unsafe.Slice((*byte)(buf), int(n)))
	if err != nil {
		return -1
	}
	return C.intptr_t(w)
}

//export goCloseStream
func goCloseStream(_ unsafe.Pointer, h C.uint64_t) {
	if v, ok := handles.LoadAndDelete(uint64(h)); ok {
		v.(net.Conn).Close() // unblocks a pending Read, as the ABI requires
	}
}

//export goOpenPacket
func goOpenPacket(_ unsafe.Pointer) C.uint64_t {
	pc, err := packetL.ListenPacket(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen packet:", err)
		return 0
	}
	return store(pc)
}

//export goSendPacketTo
func goSendPacketTo(_ unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t, addr *C.char) C.intptr_t {
	v, ok := handles.Load(uint64(h))
	if !ok {
		return -1
	}
	dst, err := net.ResolveUDPAddr("udp", C.GoString(addr))
	if err != nil {
		return -1
	}
	w, err := v.(net.PacketConn).WriteTo(unsafe.Slice((*byte)(buf), int(n)), dst)
	if err != nil {
		return -1
	}
	return C.intptr_t(w)
}

//export goRecvPacketFrom
func goRecvPacketFrom(_ unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t, addr *C.char, addrLen C.size_t) C.intptr_t {
	v, ok := handles.Load(uint64(h))
	if !ok {
		return -1
	}
	r, src, err := v.(net.PacketConn).ReadFrom(unsafe.Slice((*byte)(buf), int(n)))
	if err != nil {
		return -1
	}
	s := src.String()
	out := unsafe.Slice((*byte)(unsafe.Pointer(addr)), int(addrLen))
	k := copy(out, s)
	if k >= len(out) {
		k = len(out) - 1
	}
	out[k] = 0
	return C.intptr_t(r)
}

//export goClosePacket
func goClosePacket(_ unsafe.Pointer, h C.uint64_t) {
	if v, ok := handles.LoadAndDelete(uint64(h)); ok {
		v.(net.PacketConn).Close()
	}
}

//export goOnEvent
func goOnEvent(_ unsafe.Pointer, json *C.char) {
	fmt.Println("event:", C.GoString(json))
}

func main() {
	server := flag.String("server", "", "Shadowsocks server host:port")
	password := flag.String("password", "", "Shadowsocks password")
	cipher := flag.String("cipher", "chacha20-ietf-poly1305", "Shadowsocks cipher")
	config := flag.String("config", "{}", "nettun TunnelConfig JSON")
	flag.Parse()
	if *server == "" || *password == "" {
		fmt.Fprintln(os.Stderr, "usage: nettun-go-outline -server HOST:PORT -password SECRET")
		os.Exit(2)
	}

	key, err := shadowsocks.NewEncryptionKey(*cipher, *password)
	if err != nil {
		fmt.Fprintln(os.Stderr, "key:", err)
		os.Exit(1)
	}
	base := net.Dialer{Control: protect}
	streamD, err = shadowsocks.NewStreamDialer(&transport.TCPEndpoint{Dialer: base, Address: *server}, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stream dialer:", err)
		os.Exit(1)
	}
	packetL, err = shadowsocks.NewPacketListener(&transport.UDPEndpoint{Dialer: base, Address: *server}, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "packet listener:", err)
		os.Exit(1)
	}

	C.nettun_init_logging(nil)
	cfg := C.CString(*config)
	defer C.free(unsafe.Pointer(cfg))
	t := C.go_dialers()
	var cerr *C.char
	tunnel = C.nettun_new(cfg, &t, C.go_event_cb(), nil, &cerr)
	if tunnel == nil {
		fmt.Fprintln(os.Stderr, "nettun_new:", C.GoString(cerr))
		os.Exit(1)
	}
	if C.nettun_start(tunnel, &cerr) != C.NETTUN_ERROR_CODE_OK {
		fmt.Fprintln(os.Stderr, "nettun_start:", C.GoString(cerr))
		os.Exit(1)
	}
	fmt.Println("started")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	status := C.nettun_status_json(tunnel)
	fmt.Println("status:", C.GoString(status))
	C.nettun_string_free(status)
	C.nettun_stop(tunnel, nil)
	C.nettun_free(tunnel)
	fmt.Println("stopped")
}
