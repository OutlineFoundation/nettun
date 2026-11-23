#!/usr/bin/env node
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
 * Conformance program for the JS binding, mirroring tests/c/nettun_abi_test.c and
 * run by the VM test. Modes:
 *
 *   nettun-js-conformance socks5 HOST:PORT [probe-url]   built-in SOCKS5; fetches probe-url through the tunnel
 *   nettun-js-conformance packets                        packets() transport; a JS reflector answers ICMP echo
 *   nettun-js-conformance handoff                        deviceHandoff(); reports the fd it was given
 *
 * Events are printed as "event: <json>" lines. SIGINT stops the tunnel cleanly.
 */

import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import * as nettun from './index';

function checksum(b: Buffer): number {
  let sum = 0;
  for (let i = 0; i + 1 < b.length; i += 2) sum += b.readUInt16BE(i);
  if (b.length % 2 === 1) sum += b[b.length - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return ~sum & 0xffff;
}

/** Swap IPv4 addresses and turn an ICMP echo request into a reply; null to drop. */
function reflect(p: Buffer): Buffer | null {
  if (p.length < 20 || p[0] >> 4 !== 4) return null;
  const ihl = (p[0] & 0x0f) * 4;
  if (p.length < ihl + 8 || p[9] !== 1 || p[ihl] !== 8) return null;
  const out = Buffer.from(p);
  p.copy(out, 12, 16, 20);
  p.copy(out, 16, 12, 16);
  out[ihl] = 0;
  out[ihl + 2] = 0;
  out[ihl + 3] = 0;
  out.writeUInt16BE(checksum(out.subarray(ihl)), ihl + 2);
  return out;
}

/** A SOCKS5 CONNECT to `address` through the proxy at `proxy`, no authentication. */
function socks5Connect(proxy: string, address: string): Promise<net.Socket> {
  const i = proxy.lastIndexOf(':');
  const sock = net.connect(Number(proxy.slice(i + 1)), proxy.slice(0, i));
  const j = address.lastIndexOf(':');
  const host = address.slice(0, j).replace(/^\[|\]$/g, '');
  const port = Number(address.slice(j + 1));
  // IPv4 literals as ATYP 1, everything else as a domain name (ATYP 3).
  const addr = net.isIP(host) === 4
    ? Buffer.concat([Buffer.from([1]), Buffer.from(host.split('.').map(Number))])
    : Buffer.concat([Buffer.from([3, host.length]), Buffer.from(host)]);
  return new Promise((resolve, reject) => {
    let stage = 0;
    let pending = Buffer.alloc(0);
    const fail = (e: Error) => { sock.destroy(); reject(e); };
    const onData = (d: Buffer) => {
      pending = Buffer.concat([pending, d]);
      if (stage === 0 && pending.length >= 2) {
        if (pending[1] !== 0) return fail(new Error('proxy refused no-auth'));
        pending = pending.subarray(2);
        stage = 1;
        sock.write(Buffer.concat([Buffer.from([5, 1, 0]), addr, Buffer.from([port >> 8, port & 255])]));
      }
      if (stage === 1 && pending.length >= 4) {
        if (pending[1] !== 0) return fail(new Error(`socks5 reply ${pending[1]}`));
        const need = pending[3] === 1 ? 10 : pending[3] === 4 ? 22 : 7 + pending[4];
        if (pending.length < need) return;
        sock.removeListener('data', onData);
        const rest = pending.subarray(need);
        if (rest.length) sock.unshift(rest);
        resolve(sock);
      }
    };
    sock.once('error', fail);
    sock.on('data', onData);
    sock.once('connect', () => sock.write(Buffer.from([5, 1, 0])));
  });
}

async function main(): Promise<void> {
  const [mode, arg, probe] = process.argv.slice(2);
  if (!mode) {
    console.error('usage: nettun-js-conformance socks5 HOST:PORT [probe] | dialers HOST:PORT [probe] | packets | handoff');
    process.exit(2);
  }
  nettun.initLogging('debug');
  console.log('version:', nettun.version());

  // The VM test's server is on the client's own subnet, which nettun leaves on
  // the physical network by default; capture it, so that reaching the server
  // proves the tunnel.
  const config: nettun.TunnelConfig = {
    routes: { local_network: 'tunnel' },
    linux: { bypass_uids: [990] },
  };
  let tunnel: nettun.Tunnel | null = null;
  let transport: nettun.Transport;
  switch (mode) {
    case 'socks5':
      transport = nettun.socks5(arg);
      break;
    case 'dialers':
      // A Dialers transport in JS: TCP through a SOCKS5 proxy reached over
      // loopback (never captured), UDP from a dgram socket protected once bound.
      transport = nettun.dialers({
        dialStream: async (address) => {
          console.log(`dialStream: ${address}`);
          return socks5Connect(arg, address);
        },
        listenPacket: async () => {
          const sock = dgram.createSocket('udp4');
          await new Promise<void>((resolve) => sock.bind(0, resolve));
          const fd = (sock as unknown as { _handle?: { fd?: number } })._handle?.fd;
          if (fd !== undefined && tunnel) tunnel.protectSocket(fd);
          return sock;
        },
      });
      break;
    case 'packets':
      transport = nettun.packets((pkt) => {
        const reply = reflect(pkt);
        if (reply && tunnel) tunnel.transportInject(reply);
      });
      break;
    case 'handoff':
      transport = nettun.deviceHandoff(
        (fd) => { fs.fstatSync(fd); console.log(`attach: fd=${fd}`); },
        () => console.log('detach'),
      );
      break;
    default:
      process.exit(2);
  }

  let onConnected: (() => void) | null = null;
  const connected = new Promise<void>((resolve) => { onConnected = resolve; });
  tunnel = new nettun.Tunnel(config, transport, (e) => {
    console.log('event:', JSON.stringify(e));
    if (e.type === 'state_changed' && e.state === 'connected' && onConnected) onConnected();
  });

  await tunnel.start();
  console.log('started');

  if ((mode === 'socks5' || mode === 'dialers') && probe) {
    void connected.then(() => {
      http.get(probe, { timeout: 15000 }, (res) => {
        let body = '';
        res.on('data', (d) => { body += d; });
        res.on('end', () => console.log(`probe ${probe} -> HTTP ${res.statusCode} ${JSON.stringify(body)}`));
      }).on('error', (e) => console.log(`probe ${probe} failed: ${e.message}`));
    });
  }

  // Signal listeners alone do not keep the event loop alive; a timer does.
  const keepAlive = setInterval(() => {}, 1000);
  await new Promise<void>((resolve) => {
    process.once('SIGINT', () => resolve());
    process.once('SIGTERM', () => resolve());
  });
  clearInterval(keepAlive);
  console.log('status:', JSON.stringify(tunnel.status()));
  await tunnel.stop();
  await tunnel.close();
  console.log('stopped');
}

main().catch((e: Error) => {
  console.error(`${e.name || 'error'}: ${e.message}`);
  process.exit(1);
});
