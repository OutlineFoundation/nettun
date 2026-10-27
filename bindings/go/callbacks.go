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

package nettun

// The C side of the binding: functions nettun calls back into. user_data is the
// cgo.Handle of the tunnel's state, so several tunnels can coexist in one process.

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"net"
	"runtime/cgo"
	"unsafe"
)

func stateOf(ud unsafe.Pointer) *tunnelState {
	return cgo.Handle(ud).Value().(*tunnelState)
}

func (s *tunnelState) store(v any) C.uint64_t {
	id := s.nextID.Add(1)
	s.handles.Store(id, v)
	return C.uint64_t(id)
}

func bytesOf(buf *C.uint8_t, n C.size_t) []byte {
	return unsafe.Slice((*byte)(buf), int(n))
}

//export nettunGoOpenStream
func nettunGoOpenStream(ud unsafe.Pointer, addr *C.char) C.uint64_t {
	s := stateOf(ud)
	d := s.transport.(Dialers)
	conn, err := d.DialStream(context.Background(), C.GoString(addr))
	if err != nil {
		return 0
	}
	return s.store(conn)
}

//export nettunGoReadStream
func nettunGoReadStream(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	r, err := v.(net.Conn).Read(bytesOf(buf, n))
	if r == 0 && err != nil {
		return 0 // EOF or error: nettun closes the flow
	}
	return C.intptr_t(r)
}

//export nettunGoWriteStream
func nettunGoWriteStream(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	w, err := v.(net.Conn).Write(bytesOf(buf, n))
	if err != nil {
		return -1
	}
	return C.intptr_t(w)
}

//export nettunGoCloseStream
func nettunGoCloseStream(ud unsafe.Pointer, h C.uint64_t) {
	if v, ok := stateOf(ud).handles.LoadAndDelete(uint64(h)); ok {
		v.(net.Conn).Close() // unblocks a pending Read, as the ABI requires
	}
}

//export nettunGoOpenPacket
func nettunGoOpenPacket(ud unsafe.Pointer) C.uint64_t {
	s := stateOf(ud)
	d := s.transport.(Dialers)
	pc, err := d.ListenPacket(context.Background())
	if err != nil {
		return 0
	}
	return s.store(pc)
}

//export nettunGoSendPacketTo
func nettunGoSendPacketTo(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t, addr *C.char) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	dst, err := net.ResolveUDPAddr("udp", C.GoString(addr))
	if err != nil {
		return -1
	}
	w, err := v.(net.PacketConn).WriteTo(bytesOf(buf, n), dst)
	if err != nil {
		return -1
	}
	return C.intptr_t(w)
}

//export nettunGoRecvPacketFrom
func nettunGoRecvPacketFrom(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t, addr *C.char, addrLen C.size_t) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	r, src, err := v.(net.PacketConn).ReadFrom(bytesOf(buf, n))
	if err != nil {
		return -1
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(addr)), int(addrLen))
	k := copy(out, src.String())
	if k >= len(out) {
		k = len(out) - 1
	}
	out[k] = 0
	return C.intptr_t(r)
}

//export nettunGoClosePacket
func nettunGoClosePacket(ud unsafe.Pointer, h C.uint64_t) {
	if v, ok := stateOf(ud).handles.LoadAndDelete(uint64(h)); ok {
		v.(net.PacketConn).Close()
	}
}

//export nettunGoSendPacket
func nettunGoSendPacket(ud unsafe.Pointer, buf *C.uint8_t, n C.size_t) C.int32_t {
	p := stateOf(ud).transport.(Packets)
	if err := p.Send(bytesOf(buf, n)); err != nil {
		return 1
	}
	return 0
}

//export nettunGoAttachDevice
func nettunGoAttachDevice(ud unsafe.Pointer, fd C.int64_t) C.int32_t {
	d := stateOf(ud).transport.(DeviceHandoff)
	if err := d.Attach(int(fd)); err != nil {
		return 1
	}
	return 0
}

//export nettunGoDetachDevice
func nettunGoDetachDevice(ud unsafe.Pointer) {
	stateOf(ud).transport.(DeviceHandoff).Detach()
}

//export nettunGoRelease
func nettunGoRelease(ud unsafe.Pointer) {
	// The handle is shared with the event callback and freed by Tunnel.Close.
	_ = ud
}

//export nettunGoOnEvent
func nettunGoOnEvent(ud unsafe.Pointer, js *C.char) {
	s := stateOf(ud)
	if s.onEvent == nil {
		return
	}
	var e Event
	if json.Unmarshal([]byte(C.GoString(js)), &e) == nil {
		s.onEvent(e)
	}
}

//export nettunGoProtect
func nettunGoProtect(ud unsafe.Pointer, fd C.int64_t) C.int32_t {
	s := stateOf(ud)
	if s.protect == nil {
		return 0
	}
	if err := s.protect(int(fd)); err != nil {
		return 1
	}
	return 0
}

//export nettunGoOnPacket
func nettunGoOnPacket(ud unsafe.Pointer, buf *C.uint8_t, n C.size_t) {
	s := stateOf(ud)
	if s.onPacket != nil {
		// The buffer is only valid during the call; hand the host a copy.
		pkt := make([]byte, int(n))
		copy(pkt, bytesOf(buf, n))
		s.onPacket(pkt)
	}
}
