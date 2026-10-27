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
 * Shape: a `Tunnel` class, transports as plain objects, typed events. Calls that
 * block in the library (`start*`, `stop`) are asynchronous: nettun calls back into
 * JS from its own threads, and those callbacks can only run while the event loop
 * is free, so the blocking calls run off the main thread.
 *
 * Transports available from JS: the built-in `socks5`, `packets` (send callback plus
 * `transportInject`), `packetsFd`, and `deviceHandoff`. The `Dialers` shape needs
 * blocking socket reads, which JS does not have; use a local proxy instead.
 *
 * The library is found through NETTUN_LIBRARY, or `libnettun.so` on the loader path.
 */
'use strict';

const koffi = require('koffi');

const lib = koffi.load(process.env.NETTUN_LIBRARY || 'libnettun.so');

// Callback types, from nettun.h.
const EventCb = koffi.proto('void nettun_event_cb(void *user_data, const char *event_json)');
const ProtectCb = koffi.proto('int32_t nettun_protect_cb(void *user_data, int64_t fd)');
const PacketCb = koffi.proto('void nettun_packet_cb(void *user_data, const uint8_t *packet, size_t len)');
const SendPacketCb = koffi.proto('int32_t nettun_send_packet_cb(void *user_data, const uint8_t *buf, size_t len)');
const AttachCb = koffi.proto('int32_t nettun_attach_cb(void *user_data, int64_t fd)');
const DetachCb = koffi.proto('void nettun_detach_cb(void *user_data)');

// nettun_transport, field for field. Fields this binding never sets stay NULL.
const TransportStruct = koffi.struct('nettun_transport', {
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
});

const KIND = { dialers: 0, packets: 1, deviceHandoff: 2, socks5: 3 };

const C = {
  version: lib.func('const char *nettun_version()'),
  initLogging: lib.func('int nettun_init_logging(const char *level)'),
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

/** Run a koffi function off the main thread; resolves with its return value. */
function callAsync(fn, ...args) {
  return new Promise((resolve, reject) => {
    fn.async(...args, (err, result) => (err ? reject(err) : resolve(result)));
  });
}

/** Error carrying the ABI's `kind` string. */
class NettunError extends Error {
  constructor(kind, message) {
    super(`${kind}: ${message}`);
    this.name = 'NettunError';
    this.kind = kind;
    this.detail = message;
  }
}

function takeString(ptr) {
  if (!ptr) return null;
  const s = koffi.decode.string(ptr);
  C.stringFree(ptr);
  return s;
}

function takeError(out, fallback) {
  const s = takeString(out[0]);
  if (!s) return new NettunError('internal', fallback);
  try {
    const e = JSON.parse(s);
    return new NettunError(e.kind || 'internal', e.message || fallback);
  } catch {
    return new NettunError('internal', s);
  }
}

function check(code, out, what) {
  if (code !== 0) throw takeError(out, what);
}

/** Library version. */
function version() {
  return C.version();
}

/** Route library logs to stderr at `level` ("error".."trace" or an EnvFilter). */
function initLogging(level = 'info') {
  if (C.initLogging(level) !== 0) throw new NettunError('invalid_config', 'bad log level');
}

// ---- Transports ----

/** nettun's built-in SOCKS5 client. */
function socks5(address, username = null, password = null) {
  return { shape: 'socks5', address, username, password };
}

/**
 * VPN-shaped transport driven from JS: `send(Buffer)` receives every IP packet
 * leaving the device; packets coming back are fed with `tunnel.transportInject`.
 */
function packets(send) {
  if (typeof send !== 'function') throw new TypeError('packets(send) needs a function');
  return { shape: 'packets', send };
}

/** VPN-shaped transport over a descriptor speaking raw IP packets; nettun owns it. */
function packetsFd(fd) {
  return { shape: 'packetsFd', fd };
}

/** The engine drives the device: `attach(fd)` until `detach()`; never close the fd. */
function deviceHandoff(attach, detach) {
  if (typeof attach !== 'function' || typeof detach !== 'function') {
    throw new TypeError('deviceHandoff(attach, detach) needs two functions');
  }
  return { shape: 'deviceHandoff', attach, detach };
}

// ---- Tunnel ----

class Tunnel {
  /**
   * @param {object|null} config  TunnelConfig as a plain object (null for defaults)
   * @param {object} transport    from socks5(), packets(), packetsFd() or deviceHandoff()
   * @param {(event: object) => void} [onEvent]
   */
  constructor(config, transport, onEvent) {
    if (!transport || !transport.shape) throw new TypeError('transport is required');
    this._callbacks = [];
    this._transport = transport;
    this._onPacket = null;
    this._protect = null;

    const vt = {
      kind: KIND.socks5, user_data: null, release: null,
      dial_stream: null, listen_packet: null, open_stream: null, read_stream: null,
      write_stream: null, close_stream: null, open_packet: null, send_packet_to: null,
      recv_packet_from: null, close_packet: null, packet_fd: -1n,
      send_packet: null, attach_device: null, detach_device: null,
    };
    const err = [null];

    switch (transport.shape) {
      case 'socks5': {
        const out = {};
        check(C.transportSocks5(transport.address, transport.username, transport.password, out, err), err, 'socks5 transport');
        Object.assign(vt, out);
        break;
      }
      case 'packets':
        vt.kind = KIND.packets;
        vt.send_packet = this._register((ud, buf, len) => {
          try {
            transport.send(Buffer.from(koffi.decode(buf, 'uint8_t', Number(len))));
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
        vt.attach_device = this._register((ud, fd) => {
          try { transport.attach(Number(fd)); return 0; } catch (e) { console.error('attach threw:', e); return 1; }
        }, koffi.pointer(AttachCb));
        vt.detach_device = this._register(() => { try { transport.detach(); } catch (e) { console.error('detach threw:', e); } }, koffi.pointer(DetachCb));
        break;
      default:
        throw new TypeError(`unknown transport shape ${transport.shape}`);
    }

    let eventCb = null;
    if (onEvent) {
      eventCb = this._register((ud, json) => {
        try { onEvent(JSON.parse(json)); } catch (e) { console.error('nettun onEvent threw:', e); }
      }, koffi.pointer(EventCb));
    }
    const json = JSON.stringify(config || {});
    this._ptr = C.new(json, vt, eventCb, null, err);
    if (!this._ptr) {
      this._unregisterAll();
      throw takeError(err, 'nettun_new');
    }
  }

  _register(fn, type) {
    const cb = koffi.register(fn, type);
    this._callbacks.push(cb);
    return cb;
  }

  _unregisterAll() {
    for (const cb of this._callbacks) koffi.unregister(cb);
    this._callbacks = [];
  }

  _live() {
    if (!this._ptr) throw new NettunError('invalid_state', 'tunnel is closed');
    return this._ptr;
  }

  _protectCb(protect) {
    if (!protect) return null;
    this._protect = protect;
    return this._register((ud, fd) => {
      try { return protect(Number(fd)) === false ? 1 : 0; } catch (e) { console.error('protect threw:', e); return 1; }
    }, koffi.pointer(ProtectCb));
  }

  /** Create the device, routes and DNS. Needs privileges on desktop OSes. */
  async start() {
    const t = this._live();
    const err = [null];
    const code = await callAsync(C.start, t, err);
    check(code, err, 'nettun_start');
  }

  /** Run over a device the host created; nettun takes ownership of `fd`. */
  async startWithFd(fd, protect = null) {
    const t = this._live();
    const err = [null];
    const code = await callAsync(C.startWithFd, t, BigInt(fd), this._protectCb(protect), null, err);
    check(code, err, 'nettun_start_with_fd');
  }

  /** Run over a host-driven device: `onPacket(Buffer)` gets outbound packets. */
  async startWithPackets(onPacket, protect = null) {
    const t = this._live();
    if (typeof onPacket !== 'function') throw new TypeError('onPacket is required');
    const pcb = this._register((ud, buf, len) => {
      try { onPacket(Buffer.from(koffi.decode(buf, 'uint8_t', Number(len)))); } catch (e) { console.error('onPacket threw:', e); }
    }, koffi.pointer(PacketCb));
    const err = [null];
    const code = await callAsync(C.startWithPackets, t, pcb, null, this._protectCb(protect), null, err);
    check(code, err, 'nettun_start_with_packets');
  }

  /** Feed one inbound packet when started with startWithPackets. */
  injectPacket(packet) {
    const err = [null];
    check(C.deviceInject(this._live(), packet, packet.length, err), err, 'nettun_device_inject');
  }

  /** Deliver one packet arriving from a packets() transport. */
  transportInject(packet) {
    const err = [null];
    check(C.transportInject(this._live(), packet, packet.length, err), err, 'nettun_transport_inject');
  }

  /** Stop the session and undo routes and DNS. Idempotent. */
  async stop() {
    const t = this._live();
    const err = [null];
    const code = await callAsync(C.stop, t, err);
    check(code, err, 'nettun_stop');
  }

  /** Keep `fd` out of the tunnel. Only valid while connected. */
  protectSocket(fd) {
    const err = [null];
    check(C.protectSocket(this._live(), BigInt(fd), err), err, 'nettun_protect_socket');
  }

  /** `{ state, stats }` */
  status() {
    const s = takeString(C.statusJson(this._live()));
    return s ? JSON.parse(s) : { state: 'disconnected' };
  }

  /** Stop if running, release the library handle and the callbacks. */
  async close() {
    if (!this._ptr) return;
    const t = this._ptr;
    this._ptr = null;
    await callAsync(C.free, t);
    this._unregisterAll();
  }
}

module.exports = { Tunnel, NettunError, version, initLogging, socks5, packets, packetsFd, deviceHandoff };
