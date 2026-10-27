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

import fs from 'node:fs';
import http from 'node:http';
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

async function main(): Promise<void> {
  const [mode, arg, probe] = process.argv.slice(2);
  if (!mode) {
    console.error('usage: nettun-js-conformance socks5 HOST:PORT [probe] | packets | handoff');
    process.exit(2);
  }
  nettun.initLogging('debug');
  console.log('version:', nettun.version());

  const config: nettun.TunnelConfig = { linux: { bypass_uids: [990] } };
  let tunnel: nettun.Tunnel | null = null;
  let transport: nettun.Transport;
  switch (mode) {
    case 'socks5':
      transport = nettun.socks5(arg);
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

  if (mode === 'socks5' && probe) {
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
