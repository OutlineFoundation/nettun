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

// Package nettun is the Go binding for nettun, transport-agnostic VPN tunnel
// plumbing. It wraps the C ABI in nettun.h and adds nothing to it.
//
// A [Tunnel] owns the device, routes and DNS. Where captured traffic goes is a
// [Transport] the host supplies: [Dialers] for proxy-shaped engines (the Outline SDK,
// SOCKS, Xray), [Packets] for VPN-shaped ones (WireGuard-style), [DeviceHandoff] for
// engines that drive the device themselves, or the built-in [Socks5] client.
//
// Every socket a transport opens must be kept out of the tunnel with
// [Tunnel.ProtectSocket] (or [Protect] as a net.Dialer Control hook), otherwise its
// traffic loops back into the device it serves.
package nettun

/*
#cgo CFLAGS: -I${SRCDIR}/../../crates/nettun-ffi/include
#cgo !windows,!android LDFLAGS: -L${SRCDIR}/../../target/release -Wl,-rpath,${SRCDIR}/../../target/release -lnettun
#cgo windows LDFLAGS: -L${SRCDIR}/../../target/x86_64-pc-windows-gnu/release -l:libnettun.dll.a
#cgo android,arm64 LDFLAGS: -L${SRCDIR}/../../target/android/arm64-v8a -lnettun
#cgo android,amd64 LDFLAGS: -L${SRCDIR}/../../target/android/x86_64 -lnettun
#include <stdlib.h>
#include <string.h>
#include "nettun.h"

// cgo exports these without const qualifiers; the casts below match the vtable.
extern void     nettunGoLog(void*, char*);
static void nettun_go_init_logging_sink(char *level) {
	// cgo declares the export with char*; the ABI takes const char*.
	nettun_init_logging_with_sink(level, (nettun_log_cb)nettunGoLog, NULL);
}
extern uint64_t nettunGoOpenStream(void*, char*);
extern intptr_t nettunGoReadStream(void*, uint64_t, uint8_t*, size_t);
extern intptr_t nettunGoWriteStream(void*, uint64_t, uint8_t*, size_t);
extern void     nettunGoCloseStream(void*, uint64_t);
extern uint64_t nettunGoOpenPacket(void*);
extern intptr_t nettunGoSendPacketTo(void*, uint64_t, uint8_t*, size_t, char*);
extern intptr_t nettunGoRecvPacketFrom(void*, uint64_t, uint8_t*, size_t, char*, size_t);
extern void     nettunGoClosePacket(void*, uint64_t);
extern int32_t  nettunGoSendPacket(void*, uint8_t*, size_t);
extern int32_t  nettunGoAttachDevice(void*, int64_t);
extern void     nettunGoDetachDevice(void*);
extern void     nettunGoRelease(void*);
extern void     nettunGoOnEvent(void*, char*);
extern int32_t  nettunGoProtect(void*, int64_t);
extern void     nettunGoOnPacket(void*, uint8_t*, size_t);

static void fill_dialers(nettun_transport *t, void *ud) {
	memset(t, 0, sizeof *t);
	t->kind = NETTUN_TRANSPORT_KIND_DIALERS;
	t->packet_fd = -1;
	t->user_data = ud;
	t->release = nettunGoRelease;
	t->nonblocking = true; // goroutines do the waiting; see callbacks.go
	t->open_stream = (__typeof__(t->open_stream))nettunGoOpenStream;
	t->read_stream = (__typeof__(t->read_stream))nettunGoReadStream;
	t->write_stream = (__typeof__(t->write_stream))nettunGoWriteStream;
	t->close_stream = (__typeof__(t->close_stream))nettunGoCloseStream;
	t->open_packet = (__typeof__(t->open_packet))nettunGoOpenPacket;
	t->send_packet_to = (__typeof__(t->send_packet_to))nettunGoSendPacketTo;
	t->recv_packet_from = (__typeof__(t->recv_packet_from))nettunGoRecvPacketFrom;
	t->close_packet = (__typeof__(t->close_packet))nettunGoClosePacket;
}

static void fill_packets(nettun_transport *t, void *ud, int64_t fd) {
	memset(t, 0, sizeof *t);
	t->kind = NETTUN_TRANSPORT_KIND_PACKETS;
	t->user_data = ud;
	t->release = nettunGoRelease;
	t->packet_fd = fd;
	if (fd < 0) t->send_packet = (__typeof__(t->send_packet))nettunGoSendPacket;
}

static void fill_handoff(nettun_transport *t, void *ud) {
	memset(t, 0, sizeof *t);
	t->kind = NETTUN_TRANSPORT_KIND_DEVICE_HANDOFF;
	t->packet_fd = -1;
	t->user_data = ud;
	t->release = nettunGoRelease;
	t->attach_device = nettunGoAttachDevice;
	t->detach_device = nettunGoDetachDevice;
}

// cgo.Handle is a uintptr; crossing to void* in C keeps go vet quiet.
static void *ud_from(uintptr_t h) { return (void *)h; }

static nettun_event_cb event_cb(void) { return (nettun_event_cb)nettunGoOnEvent; }
static nettun_protect_cb protect_cb(void) { return nettunGoProtect; }
static nettun_packet_cb packet_cb(void) { return (nettun_packet_cb)nettunGoOnPacket; }
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Version of the loaded nettun library.
func Version() string { return C.GoString(C.nettun_version()) }

// InitLogging routes library logs to stderr. level is "error", "warn", "info",
// "debug", "trace" or an EnvFilter directive. Call at most once per process.
func InitLogging(level string) error {
	cs := C.CString(level)
	defer C.free(unsafe.Pointer(cs))
	if C.nettun_init_logging(cs) != C.NETTUN_ERROR_CODE_OK {
		return &Error{Kind: "invalid_config", Message: "bad log level"}
	}
	return nil
}

var logSink atomic.Pointer[func(string)]

// InitLoggingSink routes library logs to sink, one line per call, from whichever
// thread produced it. For processes without a useful stderr. Call at most once
// per process, instead of InitLogging.
func InitLoggingSink(level string, sink func(line string)) error {
	logSink.Store(&sink)
	cs := C.CString(level)
	defer C.free(unsafe.Pointer(cs))
	C.nettun_go_init_logging_sink(cs)
	return nil
}

// Cleanup removes everything a crashed run left on the system for cfg (nil for the
// library defaults) without starting a tunnel: routing state, filters, DNS files
// and route records that the next start would otherwise clean up. It needs the
// privileges of Start and must not run while a tunnel with that configuration is
// up, which it would take down too.
func Cleanup(cfg *Config) error {
	cfgJSON := []byte("{}")
	if cfg != nil {
		var err error
		if cfgJSON, err = json.Marshal(cfg); err != nil {
			return &Error{Kind: "invalid_config", Message: err.Error()}
		}
	}
	cs := C.CString(string(cfgJSON))
	defer C.free(unsafe.Pointer(cs))
	var cerr *C.char
	if C.nettun_cleanup(cs, &cerr) != C.NETTUN_ERROR_CODE_OK {
		return takeError(cerr, "nettun_cleanup")
	}
	return nil
}

// Error is what every fallible call returns: the ABI's kind string and message.
type Error struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Kind + ": " + e.Message }

func takeError(cerr *C.char, fallback string) error {
	if cerr == nil {
		return &Error{Kind: "internal", Message: fallback}
	}
	defer C.nettun_string_free(cerr)
	var e Error
	if json.Unmarshal([]byte(C.GoString(cerr)), &e) != nil {
		e = Error{Kind: "internal", Message: C.GoString(cerr)}
	}
	return &e
}

// Config mirrors nettun's TunnelConfig. Zero values mean "library default"; the
// JSON sent to the library omits them.
type Config struct {
	InterfaceName string      `json:"interface_name,omitempty"`
	IPv4          string      `json:"ipv4,omitempty"` // "10.85.0.2/24"
	IPv6          string      `json:"ipv6,omitempty"`
	MTU           uint16      `json:"mtu,omitempty"`
	DNS           []string    `json:"dns,omitempty"`
	Routes        *Routes     `json:"routes,omitempty"`
	Linux         *LinuxCfg   `json:"linux,omitempty"`
	Windows       *WindowsCfg `json:"windows,omitempty"`
	Reconnect     *Reconnect  `json:"reconnect,omitempty"`
	Split         *SplitCfg   `json:"split,omitempty"`
	// Fail closed while reconnecting (Linux and Windows; see nettun's docs).
	KillSwitch bool `json:"kill_switch,omitempty"`
}

type WindowsCfg struct {
	WintunPath      string            `json:"wintun_path,omitempty"`
	DNSFilter       *bool             `json:"dns_filter,omitempty"`
	FlushDNSCache   *bool             `json:"flush_dns_cache,omitempty"`
	KillSwitchAllow []KillSwitchAllow `json:"kill_switch_allow,omitempty"`
}

// SplitCfg is split tunneling at the relay (Dialers transports only): Mode is
// "off", "exclude" (the Domains and Prefixes go directly, the rest through the
// tunnel) or "include" (the reverse). Prefixes are decided per flow by address,
// whatever resolved it; Domains at resolution time. Upstream lists the resolvers for names through the tunnel as
// "ip" or "ip:port"; DirectUpstream those for the direct path (defaults to
// Upstream). DNS must point at the device gateway for nettun to see the names.
// FirefoxCanary (default true) answers Firefox's DNS-over-HTTPS canary domain
// with NXDOMAIN so a Firefox in its default mode uses the system resolver.
type SplitCfg struct {
	Mode           string   `json:"mode,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	Prefixes       []string `json:"prefixes,omitempty"`
	Upstream       []string `json:"upstream,omitempty"`
	DirectUpstream []string `json:"direct_upstream,omitempty"`
	FirefoxCanary  *bool    `json:"firefox_canary,omitempty"`
}

// KillSwitchAllow is one port the Windows kill switch leaves open ("tcp" or "udp").
type KillSwitchAllow struct {
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port"`
}

type Routes struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// LocalNetwork is "direct" (the default: on-link destinations in the private
	// ranges stay on the physical network) or "tunnel" (they are captured).
	LocalNetwork string `json:"local_network,omitempty"`
}

type LinuxCfg struct {
	RoutingTable uint32   `json:"routing_table,omitempty"`
	RulePriority uint32   `json:"rule_priority,omitempty"`
	Fwmark       uint32   `json:"fwmark,omitempty"`
	BypassUIDs   []uint32 `json:"bypass_uids,omitempty"`
	// LoosenRPFilter, nil for the default (true): loosen strict reverse-path
	// filtering for the session.
	LoosenRPFilter *bool `json:"loosen_rp_filter,omitempty"`
}

type Reconnect struct {
	MaxAttempts      uint32 `json:"max_attempts"`
	InitialBackoffMs uint64 `json:"initial_backoff_ms,omitempty"`
	MaxBackoffMs     uint64 `json:"max_backoff_ms,omitempty"`
}

// Event is delivered to the handler given to New, from a thread nettun owns.
type Event struct {
	Type    string `json:"type"`              // state_changed, error, network_changed
	State   string `json:"state,omitempty"`   // for state_changed
	Kind    string `json:"kind,omitempty"`    // for error
	Message string `json:"message,omitempty"` // for error
}

// Status is the tunnel's state and counters.
type Status struct {
	State string `json:"state"`
	Stats Stats  `json:"stats"`
	// SystemResolvers are the resolvers of the physical network, read when the
	// session started. Empty without a session and with a host-provided device.
	SystemResolvers []string `json:"system_resolvers"`
}

type Stats struct {
	TxBytes        uint64 `json:"tx_bytes"`
	RxBytes        uint64 `json:"rx_bytes"`
	TCPSessions    uint64 `json:"tcp_sessions"`
	UDPSessions    uint64 `json:"udp_sessions"`
	ActiveSessions uint64 `json:"active_sessions"`
}

// Transport is one of Dialers, Packets, PacketsFd, DeviceHandoff or Socks5.
type Transport interface {
	fill(t *C.nettun_transport, h cgo.Handle) error
}

// Dialers is a proxy-shaped transport: nettun runs a userspace TCP/IP stack and
// asks for a connection per flow. Both functions are required.
//
// Outline SDK users: DialStream can wrap a transport.StreamDialer, and
// transport.PacketListener.ListenPacket has this exact signature.
type Dialers struct {
	DialStream   func(ctx context.Context, addr string) (net.Conn, error)
	ListenPacket func(ctx context.Context) (net.PacketConn, error)
}

func (d Dialers) fill(t *C.nettun_transport, h cgo.Handle) error {
	if d.DialStream == nil || d.ListenPacket == nil {
		return &Error{Kind: "invalid_config", Message: "Dialers needs DialStream and ListenPacket"}
	}
	C.fill_dialers(t, C.ud_from(C.uintptr_t(h)))
	return nil
}

// Packets is a VPN-shaped transport driven by callbacks: Send receives every IP
// packet leaving the device; packets coming back are fed with Tunnel.TransportInject.
type Packets struct {
	Send func(packet []byte) error
}

func (p Packets) fill(t *C.nettun_transport, h cgo.Handle) error {
	if p.Send == nil {
		return &Error{Kind: "invalid_config", Message: "Packets needs Send"}
	}
	C.fill_packets(t, C.ud_from(C.uintptr_t(h)), -1)
	return nil
}

// PacketsFd is a VPN-shaped transport over a descriptor speaking raw IP packets,
// one per read or write. nettun takes ownership of the descriptor.
type PacketsFd int

func (p PacketsFd) fill(t *C.nettun_transport, h cgo.Handle) error {
	C.fill_packets(t, C.ud_from(C.uintptr_t(h)), C.int64_t(p))
	return nil
}

// DeviceHandoff gives the engine the device descriptor; nettun does routes, DNS,
// protection and lifecycle only. The descriptor is valid until Detach returns.
type DeviceHandoff struct {
	Attach func(fd int) error
	Detach func()
}

func (d DeviceHandoff) fill(t *C.nettun_transport, h cgo.Handle) error {
	if d.Attach == nil || d.Detach == nil {
		return &Error{Kind: "invalid_config", Message: "DeviceHandoff needs Attach and Detach"}
	}
	C.fill_handoff(t, C.ud_from(C.uintptr_t(h)))
	return nil
}

// Socks5 is nettun's built-in SOCKS5 client. Username and password may be empty.
type Socks5 struct {
	Address  string
	Username string
	Password string
}

func (s Socks5) fill(t *C.nettun_transport, _ cgo.Handle) error {
	addr := C.CString(s.Address)
	defer C.free(unsafe.Pointer(addr))
	var user, pass *C.char
	if s.Username != "" {
		user = C.CString(s.Username)
		defer C.free(unsafe.Pointer(user))
		pass = C.CString(s.Password)
		defer C.free(unsafe.Pointer(pass))
	}
	var cerr *C.char
	if C.nettun_transport_socks5(addr, user, pass, t, &cerr) != C.NETTUN_ERROR_CODE_OK {
		return takeError(cerr, "socks5 transport")
	}
	return nil
}

// Tunnel is one nettun tunnel. All methods are safe to call from any goroutine,
// including from inside the event handler.
type Tunnel struct {
	ptr    *C.nettun_tunnel
	handle cgo.Handle // *tunnelState, passed to every C callback as user_data
	state  *tunnelState
	mu     sync.Mutex
	closed bool
}

// tunnelState is what the C callbacks see.
type tunnelState struct {
	transport Transport
	onEvent   func(Event)
	protect   func(fd int) error
	onPacket  func([]byte)
	handles   sync.Map // uint64 -> *stream or *packet
	nextID    atomic.Uint64
	// The tunnel, for nettun_transport_wake from goroutines; nil once freed. Close
	// takes the write lock after stopping, so no wake can reach a freed tunnel.
	ptrMu sync.RWMutex
	ptr   *C.nettun_tunnel
}

// New creates a tunnel. cfg may be nil for library defaults; onEvent may be nil.
// The transport is owned by the tunnel until Close.
func New(cfg *Config, transport Transport, onEvent func(Event)) (*Tunnel, error) {
	if transport == nil {
		return nil, &Error{Kind: "invalid_argument", Message: "transport is nil"}
	}
	cfgJSON := []byte("{}")
	if cfg != nil {
		var err error
		if cfgJSON, err = json.Marshal(cfg); err != nil {
			return nil, &Error{Kind: "invalid_config", Message: err.Error()}
		}
	}
	st := &tunnelState{transport: transport, onEvent: onEvent}
	h := cgo.NewHandle(st)
	var vt C.nettun_transport
	if err := transport.fill(&vt, h); err != nil {
		h.Delete()
		return nil, err
	}
	ccfg := C.CString(string(cfgJSON))
	defer C.free(unsafe.Pointer(ccfg))
	var cerr *C.char
	ptr := C.nettun_new(ccfg, &vt, C.event_cb(), C.ud_from(C.uintptr_t(h)), &cerr)
	if ptr == nil {
		h.Delete()
		return nil, takeError(cerr, "nettun_new")
	}
	st.ptr = ptr
	return &Tunnel{ptr: ptr, handle: h, state: st}, nil
}

func (t *Tunnel) check(code C.enum_nettun_error_code, cerr *C.char, what string) error {
	if code == C.NETTUN_ERROR_CODE_OK {
		return nil
	}
	return takeError(cerr, what)
}

// Start creates the device, routes and DNS. Needs privileges on desktop OSes.
func (t *Tunnel) Start() error {
	var cerr *C.char
	return t.check(C.nettun_start(t.ptr, &cerr), cerr, "nettun_start")
}

// StartWithFd runs over a device the host created (Android VpnService). nettun
// takes ownership of fd. protect, if non-nil, is called for every socket the
// transport opens (VpnService.protect on Android).
func (t *Tunnel) StartWithFd(fd int, protect func(fd int) error) error {
	t.state.protect = protect
	var cb C.nettun_protect_cb
	if protect != nil {
		cb = C.protect_cb()
	}
	var cerr *C.char
	return t.check(C.nettun_start_with_fd(t.ptr, C.int64_t(fd), cb, C.ud_from(C.uintptr_t(t.handle)), &cerr), cerr, "nettun_start_with_fd")
}

// StartWithPackets runs over a host-driven device with no descriptor (iOS):
// onPacket receives every packet leaving the device, InjectPacket feeds packets in.
func (t *Tunnel) StartWithPackets(onPacket func([]byte), protect func(fd int) error) error {
	if onPacket == nil {
		return &Error{Kind: "invalid_argument", Message: "onPacket is nil"}
	}
	t.state.onPacket = onPacket
	t.state.protect = protect
	var pcb C.nettun_protect_cb
	if protect != nil {
		pcb = C.protect_cb()
	}
	var cerr *C.char
	return t.check(C.nettun_start_with_packets(t.ptr, C.packet_cb(), C.ud_from(C.uintptr_t(t.handle)), pcb, C.ud_from(C.uintptr_t(t.handle)), &cerr), cerr, "nettun_start_with_packets")
}

// InjectPacket feeds one inbound IP packet when started with StartWithPackets.
func (t *Tunnel) InjectPacket(packet []byte) error {
	if len(packet) == 0 {
		return nil
	}
	var cerr *C.char
	return t.check(C.nettun_device_inject(t.ptr, (*C.uint8_t)(unsafe.Pointer(&packet[0])), C.size_t(len(packet)), &cerr), cerr, "nettun_device_inject")
}

// TransportInject delivers one IP packet arriving from a Packets transport.
func (t *Tunnel) TransportInject(packet []byte) error {
	if len(packet) == 0 {
		return nil
	}
	var cerr *C.char
	return t.check(C.nettun_transport_inject(t.ptr, (*C.uint8_t)(unsafe.Pointer(&packet[0])), C.size_t(len(packet)), &cerr), cerr, "nettun_transport_inject")
}

// Stop ends the session and undoes routes and DNS. Idempotent.
func (t *Tunnel) Stop() error {
	var cerr *C.char
	return t.check(C.nettun_stop(t.ptr, &cerr), cerr, "nettun_stop")
}

// ProtectSocket keeps fd out of the tunnel. Only valid while connected, and before
// the socket connects or binds.
//
// destination is the address the socket is about to connect to, as "ip" or
// "ip:port", or "" for a socket with no single peer. Windows binds the socket to
// the interface that routes there, so a server on another network than the default
// route's is reached; without it the socket goes to the default route's interface.
// Linux routes a protected socket per packet and ignores it.
func (t *Tunnel) ProtectSocket(fd int, destination string) error {
	var cdest *C.char
	if destination != "" {
		cdest = C.CString(destination)
		defer C.free(unsafe.Pointer(cdest))
	}
	var cerr *C.char
	return t.check(C.nettun_protect_socket(t.ptr, C.int64_t(fd), cdest, &cerr), cerr, "nettun_protect_socket")
}

// Protect returns a net.Dialer / net.ListenConfig Control hook that protects every
// socket through this tunnel. Use it on the dialers a Dialers transport is built from.
// A dialer's hook receives the address being dialed, which is passed on as the
// destination (see [Tunnel.ProtectSocket]); a listener's has none.
func (t *Tunnel) Protect() func(network, address string, c syscall.RawConn) error {
	return func(_, address string, c syscall.RawConn) error {
		// Go gives the hook an ip:port, already resolved. A listener's address has
		// no host or an unspecified one, which is no destination.
		destination := ""
		if ap, err := netip.ParseAddrPort(address); err == nil && !ap.Addr().IsUnspecified() {
			destination = ap.Addr().WithZone("").String()
		}
		var perr error
		cerr := c.Control(func(fd uintptr) { perr = t.ProtectSocket(int(fd), destination) })
		return errors.Join(cerr, perr)
	}
}

// Resolver returns a resolver for the names a transport dials itself, its server's
// first of all. While the tunnel is up the system resolver points at the tunnel,
// and a lookup made there for the transport's own server waits on the transport.
// This one asks the resolvers of the physical network (Status.SystemResolvers)
// over protected sockets. Set it on the dialers a Dialers transport is built from,
// next to Protect:
//
//	net.Dialer{Control: t.Protect(), Resolver: t.Resolver()}
//
// The queries are plain DNS on port 53, also where the system uses the same
// resolvers over HTTPS or TLS: the name is visible on the physical network. A host
// that must not show it resolves before Start, or asks an encrypted resolver of
// its own through a dialer carrying Protect.
//
// It fails without a session and with a host-provided device, where the host
// knows the network and resolves through it.
func (t *Tunnel) Resolver() *net.Resolver {
	dialer := net.Dialer{Control: t.Protect()}
	var next atomic.Uint32
	return &net.Resolver{
		PreferGo: true,
		// The address Go offers comes from the system's configuration, which is
		// the tunnel's; each attempt goes to the next of the network's resolvers.
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			st, err := t.Status()
			if err != nil {
				return nil, err
			}
			if len(st.SystemResolvers) == 0 {
				return nil, &Error{Kind: "invalid_state", Message: "no resolver known for the physical network"}
			}
			server := st.SystemResolvers[int(next.Add(1)-1)%len(st.SystemResolvers)]
			return dialer.DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
	}
}

// Status returns the current state and counters.
func (t *Tunnel) Status() (Status, error) {
	s := C.nettun_status_json(t.ptr)
	if s == nil {
		return Status{}, &Error{Kind: "internal", Message: "no status"}
	}
	defer C.nettun_string_free(s)
	var st Status
	if err := json.Unmarshal([]byte(C.GoString(s)), &st); err != nil {
		return Status{}, &Error{Kind: "internal", Message: fmt.Sprintf("status json: %v", err)}
	}
	return st, nil
}

// Close stops the tunnel if running and releases it. The Tunnel must not be used
// afterwards.
func (t *Tunnel) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	t.closed = true
	// Stop first so every stream is closed, then cut the wake path, then free.
	C.nettun_stop(t.ptr, nil)
	t.state.ptrMu.Lock()
	t.state.ptr = nil
	t.state.ptrMu.Unlock()
	C.nettun_free(t.ptr)
	t.ptr = nil
	t.handle.Delete()
}
