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
 * Transports available from JS: the built-in {@link socks5}, {@link packets} (send
 * callback plus {@link Tunnel.transportInject}), {@link packetsFd}, and
 * {@link deviceHandoff}. The `Dialers` shape needs blocking socket reads, which JS
 * does not have; run the engine as a local proxy instead.
 *
 * The library is found through NETTUN_LIBRARY, or `libnettun.so` on the loader path.
 */

import koffi from 'koffi';

const lib = koffi.load(process.env.NETTUN_LIBRARY || 'libnettun.so');

// Callback types, from nettun.h.
const EventCb = koffi.proto('void nettun_event_cb(void *user_data, const char *event_json)');
const ProtectCb = koffi.proto('int32_t nettun_protect_cb(void *user_data, int64_t fd)');
const PacketCb = koffi.proto('void nettun_packet_cb(void *user_data, const uint8_t *packet, size_t len)');
const SendPacketCb = koffi.proto('int32_t nettun_send_packet_cb(void *user_data, const uint8_t *buf, size_t len)');
const AttachCb = koffi.proto('int32_t nettun_attach_cb(void *user_data, int64_t fd)');
const DetachCb = koffi.proto('void nettun_detach_cb(void *user_data)');

// nettun_transport, field for field. Fields this binding never sets stay NULL.
koffi.struct('nettun_transport', {
  kind: 'int',
  user_data: 'void *',
  // Set by the library for socks5; opaque here. JS transports need no release: their
  // callbacks are unregistered by Tunnel.close().
  release: 'void *',
  dial_stream: 'void *',
  listen_packet: 'void *',
  open_stream: 'void *',
  read_stream: 'void *',
  write_stream: 'void *',
  close_stream: 'void *',
  open_packet: 'void *',
  send_packet_to: 'void *',
  recv_packet_from: 'void *',
  close_packet: 'void *',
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
  stop: lib.func('int nettun_stop(void *t, _Out_ void **error_out)'),
  protectSocket: lib.func('int nettun_protect_socket(void *t, int64_t fd, _Out_ void **error_out)'),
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
 */
export interface SplitConfig {
  mode?: 'off' | 'exclude' | 'include';
  domains?: string[];
  upstream?: string[];
  direct_upstream?: string[];
}

/** Destinations captured by the tunnel; `exclude` wins over `include`. */
export interface Routes {
  include?: string[];
  exclude?: string[];
}

/** Linux policy-routing knobs. */
export interface LinuxConfig {
  routing_table?: number;
  rule_priority?: number;
  fwmark?: number;
  bypass_uids?: number[];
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

export type Transport = Socks5Transport | PacketsTransport | PacketsFdTransport | DeviceHandoffTransport;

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

export class Tunnel {
  private ptr: Pointer | null;
  private callbacks: RegisteredCallback[] = [];

  /**
   * @param config    TunnelConfig (null for library defaults)
   * @param transport from {@link socks5}, {@link packets}, {@link packetsFd} or {@link deviceHandoff}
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

  /** Keep `fd` out of the tunnel. Only valid while connected. */
  protectSocket(fd: number): void {
    const err: OutPtr = [null];
    check(C.protectSocket(this.live(), BigInt(fd), err), err, 'nettun_protect_socket');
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
