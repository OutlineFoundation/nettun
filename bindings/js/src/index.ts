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

/**
 * Node.js binding for nettun over the C ABI (nettun.h), through koffi.
 *
 * Shape: a {@link Tunnel} class, transports as tagged objects, typed events. Calls
 * that block in the library (`start*`, `stop`, `close`) are asynchronous: nettun
 * calls back into JS from its own threads, and those callbacks can only run while
 * the event loop is free, so the blocking calls run off the main thread.
 *
 * Transports available from JS: the built-in {@link socks5}, {@link dialers} (a
 * connection per flow, over the ABI's non-blocking callback shape: the callbacks
 * return `NETTUN_WOULD_BLOCK` and the binding wakes nettun from the socket events),
 * {@link packets} (send callback plus {@link Tunnel.transportInject}),
 * {@link packetsFd}, and {@link deviceHandoff}.
 *
 * The library is found through NETTUN_LIBRARY, or `libnettun.so` on the loader path.
 */

import type * as dgram from 'node:dgram';
import type { Duplex } from 'node:stream';

import koffi from 'koffi';

const lib = koffi.load(process.env.NETTUN_LIBRARY || 'libnettun.so');

// Callback types, from nettun.h.
const EventCb = koffi.proto('void nettun_event_cb(void *user_data, const char *event_json)');
const ProtectCb = koffi.proto('int32_t nettun_protect_cb(void *user_data, int64_t fd)');
const PacketCb = koffi.proto('void nettun_packet_cb(void *user_data, const uint8_t *packet, size_t len)');
const SendPacketCb = koffi.proto('int32_t nettun_send_packet_cb(void *user_data, const uint8_t *buf, size_t len)');
const AttachCb = koffi.proto('int32_t nettun_attach_cb(void *user_data, int64_t fd)');
const DetachCb = koffi.proto('void nettun_detach_cb(void *user_data)');
// The non-blocking dialers shape: handles are u64, counts are ptrdiff_t.
const OpenStreamCb = koffi.proto('uint64_t nettun_open_stream_cb(void *user_data, const char *address)');
const ReadStreamCb = koffi.proto('intptr_t nettun_read_stream_cb(void *user_data, uint64_t stream, uint8_t *buf, size_t len)');
const WriteStreamCb = koffi.proto('intptr_t nettun_write_stream_cb(void *user_data, uint64_t stream, const uint8_t *buf, size_t len)');
const CloseStreamCb = koffi.proto('void nettun_close_stream_cb(void *user_data, uint64_t stream)');
const OpenPacketCb = koffi.proto('uint64_t nettun_open_packet_cb(void *user_data)');
const SendPacketToCb = koffi.proto('intptr_t nettun_send_packet_to_cb(void *user_data, uint64_t packet, const uint8_t *buf, size_t len, const char *address)');
const RecvPacketFromCb = koffi.proto('intptr_t nettun_recv_packet_from_cb(void *user_data, uint64_t packet, uint8_t *buf, size_t len, char *address, size_t address_len)');
const ClosePacketCb = koffi.proto('void nettun_close_packet_cb(void *user_data, uint64_t packet)');

/** `NETTUN_WOULD_BLOCK`: nothing to do yet, nettun will be woken. */
const WOULD_BLOCK = -11;
const READY_READ = 1;
const READY_WRITE = 2;

// nettun_transport, field for field. Fields this binding never sets stay NULL.
koffi.struct('nettun_transport', {
  kind: 'int',
  user_data: 'void *',
  // Set by the library for socks5; opaque here. JS transports need no release: their
  // callbacks are unregistered by Tunnel.close().
  release: 'void *',
  dial_stream: 'void *',
  listen_packet: 'void *',
  open_stream: koffi.pointer(OpenStreamCb),
  read_stream: koffi.pointer(ReadStreamCb),
  write_stream: koffi.pointer(WriteStreamCb),
  close_stream: koffi.pointer(CloseStreamCb),
  open_packet: koffi.pointer(OpenPacketCb),
  send_packet_to: koffi.pointer(SendPacketToCb),
  recv_packet_from: koffi.pointer(RecvPacketFromCb),
  close_packet: koffi.pointer(ClosePacketCb),
  packet_fd: 'int64_t',
  send_packet: koffi.pointer(SendPacketCb),
  attach_device: koffi.pointer(AttachCb),
  detach_device: koffi.pointer(DetachCb),
  nonblocking: "bool",
});

const KIND = { dialers: 0, packets: 1, deviceHandoff: 2, socks5: 3 } as const;

const C = {
  version: lib.func('const char *nettun_version()'),
  initLogging: lib.func('int nettun_init_logging(const char *level)'),
  cleanup: lib.func('int nettun_cleanup(const char *config_json, _Out_ void **error_out)'),
  transportSocks5: lib.func('int nettun_transport_socks5(const char *address, const char *username, const char *password, _Out_ nettun_transport *out, _Out_ void **error_out)'),
  new: lib.func('void *nettun_new(const char *config_json, const nettun_transport *transport, nettun_event_cb *callback, void *user_data, _Out_ void **error_out)'),
  start: lib.func('int nettun_start(void *t, _Out_ void **error_out)'),
  startWithFd: lib.func('int nettun_start_with_fd(void *t, int64_t fd, nettun_protect_cb *protect, void *protect_user_data, _Out_ void **error_out)'),
  startWithPackets: lib.func('int nettun_start_with_packets(void *t, nettun_packet_cb *on_packet, void *packet_user_data, nettun_protect_cb *protect, void *protect_user_data, _Out_ void **error_out)'),
  deviceInject: lib.func('int nettun_device_inject(void *t, const uint8_t *packet, size_t len, _Out_ void **error_out)'),
  transportInject: lib.func('int nettun_transport_inject(void *t, const uint8_t *packet, size_t len, _Out_ void **error_out)'),
  transportWake: lib.func('int nettun_transport_wake(void *t, uint64_t handle, uint32_t ready, _Out_ void **error_out)'),
  stop: lib.func('int nettun_stop(void *t, _Out_ void **error_out)'),
  protectSocket: lib.func('int nettun_protect_socket(void *t, int64_t fd, const char *destination, _Out_ void **error_out)'),
  statusJson: lib.func('void *nettun_status_json(void *t)'),
  stringFree: lib.func('void nettun_string_free(void *s)'),
  free: lib.func('void nettun_free(void *t)'),
};

type Pointer = unknown;
type OutPtr = [Pointer | null];
// koffi does not export these names; derive them structurally.
type KoffiFunction = ReturnType<typeof lib.func>;
type TypeSpec = ReturnType<typeof koffi.pointer>;
type RegisteredCallback = ReturnType<typeof koffi.register>;

/** Run a koffi function off the main thread; resolves with its return value. */
function callAsync<T>(fn: KoffiFunction, ...args: unknown[]): Promise<T> {
  return new Promise((resolve, reject) => {
    fn.async(...args, (err: Error | null, result: T) => (err ? reject(err) : resolve(result)));
  });
}

// ---- Public types ----

/**
 * Mirrors nettun's TunnelConfig field for field; omitted fields take the library
 * defaults. `fixture-check.ts` proves the mirror against the shared fixture
 * (`crates/nettun-ffi/fixtures/config.json`) at build time.
 */
export interface TunnelConfig {
  interface_name?: string;
  /** e.g. "10.85.0.2/24" */
  ipv4?: string;
  ipv6?: string;
  mtu?: number;
  dns?: string[];
  routes?: Routes;
  linux?: LinuxConfig;
  windows?: WindowsConfig;
  reconnect?: ReconnectConfig;
  /** Split tunneling by name; `Dialers` transports only. */
  split?: SplitConfig;
  /** Fail closed while reconnecting; Linux and Windows, with nettun's own device. */
  kill_switch?: boolean;
}

/**
 * Split tunneling by name. `exclude` sends the domains directly and the rest
 * through the tunnel, `include` the reverse. `dns` must point at the device
 * gateway so nettun sees the names; resolvers are `ip` or `ip:port`.
 * `firefox_canary` (default true) answers Firefox's DNS-over-HTTPS canary domain
 * with NXDOMAIN so a Firefox in its default mode uses the system resolver.
 */
export interface SplitConfig {
  mode?: 'off' | 'exclude' | 'include';
  domains?: string[];
  /** Prefixes (or addresses) decided per flow at the relay, whatever resolved them. */
  prefixes?: string[];
  upstream?: string[];
  direct_upstream?: string[];
  firefox_canary?: boolean;
}

/** Destinations captured by the tunnel; `exclude` wins over `include`. */
export interface Routes {
  include?: string[];
  exclude?: string[];
  /**
   * `direct` (default) keeps on-link destinations in the private ranges on the
   * physical network; `tunnel` captures them.
   */
  local_network?: 'direct' | 'tunnel';
}

/** Linux policy-routing knobs. */
export interface LinuxConfig {
  routing_table?: number;
  rule_priority?: number;
  fwmark?: number;
  bypass_uids?: number[];
  /** Loosen strict reverse-path filtering for the session (default true). */
  loosen_rp_filter?: boolean;
}

/** Windows knobs. */
export interface WindowsConfig {
  wintun_path?: string;
  dns_filter?: boolean;
  flush_dns_cache?: boolean;
  kill_switch_allow?: KillSwitchAllow[];
}

/** A port the Windows kill switch lets through. */
export interface KillSwitchAllow {
  protocol: 'tcp' | 'udp';
  port: number;
}

/** What to do when a running session fails. */
export interface ReconnectConfig {
  max_attempts: number;
  initial_backoff_ms?: number;
  max_backoff_ms?: number;
}

export type TunnelState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'disconnecting';

export type NettunEvent =
  | { type: 'state_changed'; state: TunnelState }
  | { type: 'error'; kind: string; message: string }
  | { type: 'network_changed' };

export interface Stats {
  tx_bytes: number;
  rx_bytes: number;
  tcp_sessions: number;
  udp_sessions: number;
  active_sessions: number;
}

export interface Status {
  state: TunnelState;
  stats?: Stats;
  /**
   * The resolvers of the physical network, read when the session started; empty
   * without a session and with a host-provided device. A transport that names its
   * server resolves it there: the system resolver points at the tunnel.
   */
  system_resolvers?: string[];
}

/**
 * A proxy-shaped transport written in JS: nettun's userspace TCP/IP stack dials
 * one connection per flow through it. `dialStream` gets `host:port` (a name when
 * split tunneling by name routes it through the tunnel) and resolves with any
 * duplex stream, a `net.Socket` typically; `listenPacket` resolves with a bound
 * `dgram.Socket`. Every socket the transport opens must stay out of the tunnel:
 * {@link Tunnel.protectSocket} once it has a descriptor, or a server reached
 * over loopback.
 */
export interface DialersTransport {
  shape: 'dialers';
  dialStream: (address: string) => Promise<Duplex>;
  listenPacket: () => Promise<dgram.Socket>;
}

/** nettun's built-in SOCKS5 client. */
export interface Socks5Transport {
  shape: 'socks5';
  address: string;
  username: string | null;
  password: string | null;
}

/**
 * VPN-shaped transport driven from JS: `send` receives every IP packet leaving the
 * device; packets coming back are fed with {@link Tunnel.transportInject}.
 */
export interface PacketsTransport {
  shape: 'packets';
  send: (packet: Buffer) => void;
}

/** VPN-shaped transport over a descriptor speaking raw IP packets; nettun owns it. */
export interface PacketsFdTransport {
  shape: 'packetsFd';
  fd: number;
}

/** The engine drives the device: `attach(fd)` until `detach()`; never close the fd. */
export interface DeviceHandoffTransport {
  shape: 'deviceHandoff';
  attach: (fd: number) => void;
  detach: () => void;
}

export type Transport = DialersTransport | Socks5Transport | PacketsTransport | PacketsFdTransport | DeviceHandoffTransport;

/** Keeps a socket out of the tunnel; return false (or throw) to report failure. */
export type ProtectFn = (fd: number) => boolean | void;

/** Error carrying the ABI's `kind` string. */
export class NettunError extends Error {
  readonly kind: string;
  readonly detail: string;
  constructor(kind: string, message: string) {
    super(`${kind}: ${message}`);
    this.name = 'NettunError';
    this.kind = kind;
    this.detail = message;
  }
}

function takeString(ptr: Pointer | null): string | null {
  if (!ptr) return null;
  const s = koffi.decode.string(ptr);
  C.stringFree(ptr);
  return s;
}

function takeError(out: OutPtr, fallback: string): NettunError {
  const s = takeString(out[0]);
  if (!s) return new NettunError('internal', fallback);
  try {
    const e = JSON.parse(s) as { kind?: string; message?: string };
    return new NettunError(e.kind || 'internal', e.message || fallback);
  } catch {
    return new NettunError('internal', s);
  }
}

function check(code: number, out: OutPtr, what: string): void {
  if (code !== 0) throw takeError(out, what);
}

/** Library version. */
export function version(): string {
  return C.version() as string;
}

/** Route library logs to stderr at `level` ("error".."trace" or an EnvFilter). */
export function initLogging(level = 'info'): void {
  if (C.initLogging(level) !== 0) throw new NettunError('invalid_config', 'bad log level');
}

/**
 * Remove everything a crashed run left on the system for `config` without starting
 * a tunnel: routing state, filters, DNS files and route records that the next start
 * would otherwise clean up. Needs the privileges of `start`; not while a tunnel with
 * that configuration runs, which it would take down too.
 */
export function cleanup(config: TunnelConfig = {}): void {
  const err: OutPtr = [null];
  check(C.cleanup(JSON.stringify(config), err) as number, err, 'nettun_cleanup');
}

export function dialers(impl: Omit<DialersTransport, 'shape'>): DialersTransport {
  return { shape: 'dialers', ...impl };
}

export function socks5(address: string, username: string | null = null, password: string | null = null): Socks5Transport {
  return { shape: 'socks5', address, username, password };
}

export function packets(send: (packet: Buffer) => void): PacketsTransport {
  return { shape: 'packets', send };
}

export function packetsFd(fd: number): PacketsFdTransport {
  return { shape: 'packetsFd', fd };
}

export function deviceHandoff(attach: (fd: number) => void, detach: () => void): DeviceHandoffTransport {
  return { shape: 'deviceHandoff', attach, detach };
}

function bufferOf(ptr: Pointer, len: number | bigint): Buffer {
  return Buffer.from(koffi.decode(ptr, 'uint8_t', Number(len)) as number[]);
}

// ---- Tunnel ----

/** One stream of a {@link DialersTransport}, as the non-blocking callbacks see it. */
interface StreamState {
  socket: Duplex | null;
  chunks: Buffer[];
  ended: boolean;
  backpressured: boolean;
  error: Error | null;
  closed: boolean;
}

/** One packet socket of a {@link DialersTransport}. */
interface PacketState {
  socket: dgram.Socket | null;
  queue: { data: Buffer; address: string }[];
  error: Error | null;
  closed: boolean;
}

/** `host:port` or `[v6]:port` to what `dgram.send` wants. */
function splitAddress(address: string): { host: string; port: number } {
  const i = address.lastIndexOf(':');
  const host = address.slice(0, i).replace(/^\[|\]$/g, '');
  return { host, port: Number(address.slice(i + 1)) };
}

/** Copy `data` into nettun's buffer of `len` bytes; returns how many fit. */
function copyOut(buf: Pointer, len: number, data: Buffer): number {
  const n = Math.min(len, data.length);
  koffi.encode(buf, koffi.array('uint8_t', n), data.subarray(0, n));
  return n;
}

export class Tunnel {
  private ptr: Pointer | null;
  private callbacks: RegisteredCallback[] = [];
  private streams = new Map<number, StreamState>();
  private packets = new Map<number, PacketState>();
  private nextHandle = 1;

  /**
   * @param config    TunnelConfig (null for library defaults)
   * @param transport from {@link dialers}, {@link socks5}, {@link packets}, {@link packetsFd} or {@link deviceHandoff}
   * @param onEvent   receives typed events from a thread nettun owns
   */
  constructor(config: TunnelConfig | null, transport: Transport, onEvent?: (event: NettunEvent) => void) {
    const vt: Record<string, unknown> = {
      kind: KIND.socks5, user_data: null, release: null,
      dial_stream: null, listen_packet: null, open_stream: null, read_stream: null,
      write_stream: null, close_stream: null, open_packet: null, send_packet_to: null,
      recv_packet_from: null, close_packet: null, packet_fd: -1n,
      send_packet: null, attach_device: null, detach_device: null, nonblocking: false,
    };
    const err: OutPtr = [null];

    switch (transport.shape) {
      case 'socks5': {
        const out: Record<string, unknown> = {};
        check(C.transportSocks5(transport.address, transport.username, transport.password, out, err), err, 'socks5 transport');
        Object.assign(vt, out);
        break;
      }
      case 'dialers':
        vt.kind = KIND.dialers;
        vt.nonblocking = true;
        this.wireDialers(vt, transport);
        break;
      case 'packets':
        vt.kind = KIND.packets;
        vt.send_packet = this.register((_ud: Pointer, buf: Pointer, len: bigint) => {
          try {
            transport.send(bufferOf(buf, len));
            return 0;
          } catch (e) {
            console.error('nettun packets.send threw:', e);
            return 1;
          }
        }, koffi.pointer(SendPacketCb));
        break;
      case 'packetsFd':
        vt.kind = KIND.packets;
        vt.packet_fd = BigInt(transport.fd);
        break;
      case 'deviceHandoff':
        vt.kind = KIND.deviceHandoff;
        vt.attach_device = this.register((_ud: Pointer, fd: bigint) => {
          try { transport.attach(Number(fd)); return 0; } catch (e) { console.error('attach threw:', e); return 1; }
        }, koffi.pointer(AttachCb));
        vt.detach_device = this.register(() => {
          try { transport.detach(); } catch (e) { console.error('detach threw:', e); }
        }, koffi.pointer(DetachCb));
        break;
    }

    let eventCb: RegisteredCallback | null = null;
    if (onEvent) {
      eventCb = this.register((_ud: Pointer, json: string) => {
        try { onEvent(JSON.parse(json) as NettunEvent); } catch (e) { console.error('nettun onEvent threw:', e); }
      }, koffi.pointer(EventCb));
    }
    this.ptr = C.new(JSON.stringify(config || {}), vt, eventCb, null, err);
    if (!this.ptr) {
      this.unregisterAll();
      throw takeError(err, 'nettun_new');
    }
  }

  /** Tell nettun a handle is readable or writable; a no-op once closed. */
  private wake(handle: number, ready: number): void {
    if (!this.ptr) return;
    const err: OutPtr = [null];
    if (C.transportWake(this.ptr, BigInt(handle), ready, err) !== 0) takeError(err, 'wake');
  }

  /**
   * The eight callbacks of the non-blocking dialers shape over Node sockets. They
   * run on the event loop when nettun's threads call them, so they only look at
   * state the socket events maintain, and the events wake nettun.
   */
  private wireDialers(vt: Record<string, unknown>, t: DialersTransport): void {
    vt.open_stream = this.register((_ud: Pointer, address: string) => {
      const h = this.nextHandle++;
      const st: StreamState = { socket: null, chunks: [], ended: false, backpressured: false, error: null, closed: false };
      this.streams.set(h, st);
      t.dialStream(address).then((socket) => {
        if (st.closed) { socket.destroy(); return; }
        st.socket = socket;
        socket.on('data', (d: Buffer) => { st.chunks.push(d); this.wake(h, READY_READ); });
        socket.on('end', () => { st.ended = true; this.wake(h, READY_READ); });
        socket.on('drain', () => { st.backpressured = false; this.wake(h, READY_WRITE); });
        socket.on('error', (e: Error) => { st.error = e; this.wake(h, READY_READ | READY_WRITE); });
        socket.on('close', () => { st.ended = true; this.wake(h, READY_READ | READY_WRITE); });
        this.wake(h, READY_READ | READY_WRITE);
      }, (e: Error) => { st.error = e; this.wake(h, READY_READ | READY_WRITE); });
      return BigInt(h);
    }, koffi.pointer(OpenStreamCb));
    vt.read_stream = this.register((_ud: Pointer, stream: bigint, buf: Pointer, len: bigint) => {
      const st = this.streams.get(Number(stream));
      if (!st) return -1;
      if (st.chunks.length > 0) {
        const n = copyOut(buf, Number(len), st.chunks[0]);
        if (n === st.chunks[0].length) st.chunks.shift();
        else st.chunks[0] = st.chunks[0].subarray(n);
        return n;
      }
      if (st.error) return -1;
      if (st.ended) return 0;
      return WOULD_BLOCK;
    }, koffi.pointer(ReadStreamCb));
    vt.write_stream = this.register((_ud: Pointer, stream: bigint, buf: Pointer, len: bigint) => {
      const st = this.streams.get(Number(stream));
      if (!st || st.error || st.ended) return -1;
      if (!st.socket || st.backpressured) return WOULD_BLOCK;
      // Copied: nettun's buffer is only valid for the duration of the call.
      st.backpressured = !st.socket.write(Buffer.from(bufferOf(buf, len)));
      return Number(len);
    }, koffi.pointer(WriteStreamCb));
    vt.close_stream = this.register((_ud: Pointer, stream: bigint) => {
      const st = this.streams.get(Number(stream));
      if (!st) return;
      st.closed = true;
      st.socket?.destroy();
      this.streams.delete(Number(stream));
    }, koffi.pointer(CloseStreamCb));

    vt.open_packet = this.register(() => {
      const h = this.nextHandle++;
      const st: PacketState = { socket: null, queue: [], error: null, closed: false };
      this.packets.set(h, st);
      t.listenPacket().then((socket) => {
        if (st.closed) { socket.close(); return; }
        st.socket = socket;
        socket.on('message', (data: Buffer, rinfo: dgram.RemoteInfo) => {
          const address = rinfo.family === 'IPv6' ? `[${rinfo.address}]:${rinfo.port}` : `${rinfo.address}:${rinfo.port}`;
          st.queue.push({ data, address });
          this.wake(h, READY_READ);
        });
        socket.on('error', (e: Error) => { st.error = e; this.wake(h, READY_READ | READY_WRITE); });
        this.wake(h, READY_READ | READY_WRITE);
      }, (e: Error) => { st.error = e; this.wake(h, READY_READ | READY_WRITE); });
      return BigInt(h);
    }, koffi.pointer(OpenPacketCb));
    vt.send_packet_to = this.register((_ud: Pointer, packet: bigint, buf: Pointer, len: bigint, address: string) => {
      const st = this.packets.get(Number(packet));
      if (!st || st.error) return -1;
      if (!st.socket) return WOULD_BLOCK;
      const { host, port } = splitAddress(address);
      st.socket.send(Buffer.from(bufferOf(buf, len)), port, host);
      return Number(len);
    }, koffi.pointer(SendPacketToCb));
    vt.recv_packet_from = this.register((_ud: Pointer, packet: bigint, buf: Pointer, len: bigint, address: Pointer, addressLen: bigint) => {
      const st = this.packets.get(Number(packet));
      if (!st) return -1;
      const next = st.queue.shift();
      if (!next) return st.error ? -1 : WOULD_BLOCK;
      const n = copyOut(buf, Number(len), next.data);
      const bytes = Buffer.from(next.address, 'utf8');
      const fit = Math.min(bytes.length, Number(addressLen) - 1);
      koffi.encode(address, koffi.array('uint8_t', fit + 1), Buffer.concat([bytes.subarray(0, fit), Buffer.from([0])]));
      return n;
    }, koffi.pointer(RecvPacketFromCb));
    vt.close_packet = this.register((_ud: Pointer, packet: bigint) => {
      const st = this.packets.get(Number(packet));
      if (!st) return;
      st.closed = true;
      try { st.socket?.close(); } catch { /* already closed */ }
      this.packets.delete(Number(packet));
    }, koffi.pointer(ClosePacketCb));
  }

  private register(fn: (...args: any[]) => unknown, type: TypeSpec): RegisteredCallback {
    const cb = koffi.register(fn, type);
    this.callbacks.push(cb);
    return cb;
  }

  private unregisterAll(): void {
    for (const cb of this.callbacks) koffi.unregister(cb);
    this.callbacks = [];
  }

  private live(): Pointer {
    if (!this.ptr) throw new NettunError('invalid_state', 'tunnel is closed');
    return this.ptr;
  }

  private protectCb(protect: ProtectFn | null): RegisteredCallback | null {
    if (!protect) return null;
    return this.register((_ud: Pointer, fd: bigint) => {
      try { return protect(Number(fd)) === false ? 1 : 0; } catch (e) { console.error('protect threw:', e); return 1; }
    }, koffi.pointer(ProtectCb));
  }

  /** Create the device, routes and DNS. Needs privileges on desktop OSes. */
  async start(): Promise<void> {
    const t = this.live();
    const err: OutPtr = [null];
    check(await callAsync<number>(C.start, t, err), err, 'nettun_start');
  }

  /** Run over a device the host created; nettun takes ownership of `fd`. */
  async startWithFd(fd: number, protect: ProtectFn | null = null): Promise<void> {
    const t = this.live();
    const err: OutPtr = [null];
    check(await callAsync<number>(C.startWithFd, t, BigInt(fd), this.protectCb(protect), null, err), err, 'nettun_start_with_fd');
  }

  /** Run over a host-driven device: `onPacket` gets outbound packets. */
  async startWithPackets(onPacket: (packet: Buffer) => void, protect: ProtectFn | null = null): Promise<void> {
    const t = this.live();
    const pcb = this.register((_ud: Pointer, buf: Pointer, len: bigint) => {
      try { onPacket(bufferOf(buf, len)); } catch (e) { console.error('onPacket threw:', e); }
    }, koffi.pointer(PacketCb));
    const err: OutPtr = [null];
    check(await callAsync<number>(C.startWithPackets, t, pcb, null, this.protectCb(protect), null, err), err, 'nettun_start_with_packets');
  }

  /** Feed one inbound packet when started with {@link startWithPackets}. */
  injectPacket(packet: Buffer): void {
    const err: OutPtr = [null];
    check(C.deviceInject(this.live(), packet, packet.length, err), err, 'nettun_device_inject');
  }

  /** Deliver one packet arriving from a {@link packets} transport. */
  transportInject(packet: Buffer): void {
    const err: OutPtr = [null];
    check(C.transportInject(this.live(), packet, packet.length, err), err, 'nettun_transport_inject');
  }

  /** Stop the session and undo routes and DNS. Idempotent. */
  async stop(): Promise<void> {
    const t = this.live();
    const err: OutPtr = [null];
    check(await callAsync<number>(C.stop, t, err), err, 'nettun_stop');
  }

  /**
   * Keep `fd` out of the tunnel. Only valid while connected, and before the socket
   * connects or binds.
   *
   * `destination` is the address the socket is about to connect to (`"ip"` or
   * `"ip:port"`); leave it out for a socket with no single peer. Windows binds the
   * socket to the interface that routes there, and to the default route's
   * interface without it. Linux ignores it.
   */
  protectSocket(fd: number, destination?: string): void {
    const err: OutPtr = [null];
    check(C.protectSocket(this.live(), BigInt(fd), destination ?? null, err), err, 'nettun_protect_socket');
  }

  status(): Status {
    const s = takeString(C.statusJson(this.live()));
    return s ? (JSON.parse(s) as Status) : { state: 'disconnected' };
  }

  /** Stop if running, release the library handle and the callbacks. */
  async close(): Promise<void> {
    if (!this.ptr) return;
    const t = this.ptr;
    this.ptr = null;
    await callAsync<void>(C.free, t);
    this.unregisterAll();
  }
}
