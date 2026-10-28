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
//
// Dialers use nettun's non-blocking callback shape: every callback returns at once,
// goroutines do the blocking work on the net.Conn / net.PacketConn, and
// nettun_transport_wake tells nettun when a handle can make progress. A goroutine
// parked in Read costs a few KB; a thread parked in a blocking callback would cost
// a tokio blocking thread per connection.

/*
#include <stdint.h>
#include <stddef.h>
#include "nettun.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime/cgo"
	"sync"
	"unsafe"
)

const (
	// Per-direction high-water mark of a stream's buffer between nettun and the conn.
	streamHighWater = 256 << 10
	// Datagrams queued per packet socket, each direction; newer ones are dropped.
	packetQueue = 256
	wouldBlock  = C.intptr_t(C.NETTUN_WOULD_BLOCK)
	readyRead   = uint32(C.NETTUN_READY_READ)
	readyWrite  = uint32(C.NETTUN_READY_WRITE)
)

func stateOf(ud unsafe.Pointer) *tunnelState {
	return cgo.Handle(ud).Value().(*tunnelState)
}

func (s *tunnelState) store(v any) uint64 {
	id := s.nextID.Add(1)
	s.handles.Store(id, v)
	return id
}

// wake forwards readiness to nettun unless the tunnel is being freed.
func (s *tunnelState) wake(h uint64, ready uint32) {
	s.ptrMu.RLock()
	defer s.ptrMu.RUnlock()
	if s.ptr != nil {
		C.nettun_transport_wake(s.ptr, C.uint64_t(h), C.uint32_t(ready), nil)
	}
}

func bytesOf(buf *C.uint8_t, n C.size_t) []byte {
	return unsafe.Slice((*byte)(buf), int(n))
}

// ---- streams ----------------------------------------------------------------

// stream is one TCP flow: a net.Conn, a reader goroutine filling rbuf, a writer
// goroutine draining wbuf. rwait/wwait record that nettun is parked on that side,
// so wakes are only sent when they matter.
type stream struct {
	mu     sync.Mutex
	cond   *sync.Cond // data taken, data queued, connected or closed
	cancel context.CancelFunc
	conn   net.Conn // nil until the dial completes
	rbuf   []byte
	roff   int
	rerr   error
	rwait  bool
	wbuf   []byte
	spare  []byte
	werr   error
	wwait  bool
	closed bool
}

func newStream(cancel context.CancelFunc) *stream {
	s := &stream{cancel: cancel}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *stream) reader(st *tunnelState, h uint64) {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.conn.Read(buf)
		s.mu.Lock()
		if n > 0 {
			s.rbuf = append(s.rbuf, buf[:n]...)
		}
		if err != nil {
			s.rerr = err
		}
		// Backpressure: hold the conn until nettun has drained the buffer.
		for len(s.rbuf)-s.roff >= streamHighWater && !s.closed && err == nil {
			s.cond.Wait()
		}
		wake := s.rwait
		s.rwait = false
		closed := s.closed
		s.mu.Unlock()
		if wake {
			st.wake(h, readyRead)
		}
		if err != nil || closed {
			return
		}
	}
}

func (s *stream) writer(st *tunnelState, h uint64) {
	for {
		s.mu.Lock()
		for len(s.wbuf) == 0 && !s.closed {
			s.cond.Wait()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		chunk := s.wbuf
		s.wbuf = s.spare[:0]
		s.mu.Unlock()
		_, err := s.conn.Write(chunk)
		s.mu.Lock()
		s.spare = chunk[:0]
		if err != nil {
			s.werr = err
		}
		wake := s.wwait
		s.wwait = false
		s.mu.Unlock()
		if wake {
			st.wake(h, readyWrite)
		}
		if err != nil {
			return
		}
	}
}

//export nettunGoOpenStream
func nettunGoOpenStream(ud unsafe.Pointer, addr *C.char) C.uint64_t {
	st := stateOf(ud)
	d := st.transport.(Dialers)
	address := C.GoString(addr)
	ctx, cancel := context.WithCancel(context.Background())
	s := newStream(cancel)
	h := st.store(s)
	go func() {
		conn, err := d.DialStream(ctx, address)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			if conn != nil {
				conn.Close()
			}
			return
		}
		if err != nil {
			s.rerr, s.werr = err, err
			s.mu.Unlock()
			st.wake(h, readyRead|readyWrite)
			return
		}
		s.conn = conn
		s.mu.Unlock()
		go s.reader(st, h)
		go s.writer(st, h)
		st.wake(h, readyRead|readyWrite)
	}()
	return C.uint64_t(h)
}

//export nettunGoReadStream
func nettunGoReadStream(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	s := v.(*stream)
	s.mu.Lock()
	defer s.mu.Unlock()
	if avail := len(s.rbuf) - s.roff; avail > 0 {
		k := copy(bytesOf(buf, n), s.rbuf[s.roff:])
		s.roff += k
		if s.roff == len(s.rbuf) {
			s.rbuf, s.roff = s.rbuf[:0], 0
		}
		if avail >= streamHighWater && avail-k < streamHighWater {
			s.cond.Broadcast() // the reader goroutine can resume
		}
		return C.intptr_t(k)
	}
	if s.rerr != nil {
		if errors.Is(s.rerr, io.EOF) {
			return 0
		}
		return -1
	}
	s.rwait = true
	return wouldBlock
}

//export nettunGoWriteStream
func nettunGoWriteStream(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	s := v.(*stream)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.werr != nil || s.closed {
		return -1
	}
	room := streamHighWater - len(s.wbuf)
	if room <= 0 {
		s.wwait = true
		return wouldBlock
	}
	in := bytesOf(buf, n)
	if len(in) > room {
		in = in[:room]
	}
	s.wbuf = append(s.wbuf, in...)
	s.cond.Signal()
	return C.intptr_t(len(in))
}

//export nettunGoCloseStream
func nettunGoCloseStream(ud unsafe.Pointer, h C.uint64_t) {
	v, ok := stateOf(ud).handles.LoadAndDelete(uint64(h))
	if !ok {
		return
	}
	s := v.(*stream)
	s.mu.Lock()
	s.closed = true
	s.cancel()
	if s.conn != nil {
		s.conn.Close() // unblocks the reader goroutine
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

// ---- packet sockets ---------------------------------------------------------

type datagram struct {
	payload []byte
	addr    net.Addr
}

type packet struct {
	mu     sync.Mutex
	pc     net.PacketConn
	rq     []datagram
	rerr   error
	rwait  bool
	sq     chan datagram
	closed bool
}

func (p *packet) reader(st *tunnelState, h uint64) {
	buf := make([]byte, 65535)
	for {
		n, src, err := p.pc.ReadFrom(buf)
		p.mu.Lock()
		if n > 0 && len(p.rq) < packetQueue {
			d := datagram{payload: make([]byte, n), addr: src}
			copy(d.payload, buf[:n])
			p.rq = append(p.rq, d)
		}
		if err != nil {
			p.rerr = err
		}
		wake := p.rwait
		p.rwait = false
		p.mu.Unlock()
		if wake {
			st.wake(h, readyRead)
		}
		if err != nil {
			return
		}
	}
}

func (p *packet) sender() {
	for d := range p.sq {
		if _, err := p.pc.WriteTo(d.payload, d.addr); err != nil {
			return
		}
	}
}

//export nettunGoOpenPacket
func nettunGoOpenPacket(ud unsafe.Pointer) C.uint64_t {
	st := stateOf(ud)
	d := st.transport.(Dialers)
	// ListenPacket binds a socket; it does not wait for the network.
	pc, err := d.ListenPacket(context.Background())
	if err != nil {
		return 0
	}
	p := &packet{pc: pc, sq: make(chan datagram, packetQueue)}
	h := st.store(p)
	go p.reader(st, h)
	go p.sender()
	return C.uint64_t(h)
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
	p := v.(*packet)
	d := datagram{payload: make([]byte, int(n)), addr: dst}
	copy(d.payload, bytesOf(buf, n))
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return -1
	}
	select {
	case p.sq <- d:
	default: // UDP: drop under pressure rather than block nettun's I/O thread
	}
	return C.intptr_t(n)
}

//export nettunGoRecvPacketFrom
func nettunGoRecvPacketFrom(ud unsafe.Pointer, h C.uint64_t, buf *C.uint8_t, n C.size_t, addr *C.char, addrLen C.size_t) C.intptr_t {
	v, ok := stateOf(ud).handles.Load(uint64(h))
	if !ok {
		return -1
	}
	p := v.(*packet)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.rq) > 0 {
		d := p.rq[0]
		p.rq[0] = datagram{}
		p.rq = p.rq[1:]
		if len(p.rq) == 0 {
			p.rq = nil
		}
		k := copy(bytesOf(buf, n), d.payload)
		out := unsafe.Slice((*byte)(unsafe.Pointer(addr)), int(addrLen))
		a := copy(out, d.addr.String())
		if a >= len(out) {
			a = len(out) - 1
		}
		out[a] = 0
		return C.intptr_t(k)
	}
	if p.rerr != nil {
		return -1
	}
	p.rwait = true
	return wouldBlock
}

//export nettunGoClosePacket
func nettunGoClosePacket(ud unsafe.Pointer, h C.uint64_t) {
	v, ok := stateOf(ud).handles.LoadAndDelete(uint64(h))
	if !ok {
		return
	}
	p := v.(*packet)
	p.mu.Lock()
	p.closed = true
	close(p.sq)
	p.pc.Close() // unblocks the reader goroutine
	p.mu.Unlock()
}

// ---- other shapes and callbacks --------------------------------------------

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

//export nettunGoLog
func nettunGoLog(_ unsafe.Pointer, line *C.char) {
	if f := logSink.Load(); f != nil {
		(*f)(C.GoString(line))
	}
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
