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

// Conformance page: on load, starts the tunnel through the plugin with the
// built-in SOCKS5 transport pointed at the host (10.0.2.2:1080 from the emulator),
// waits for `connected`, probes a URL through the tunnel, reports status, stops.
// Every line is logged with the `nettun-sample:` prefix so logcat can follow it.
import { Nettun } from '@nettun/capacitor';

const params = new URLSearchParams(location.search);
const socks = params.get('socks') || '10.0.2.2:1080';
const probe = params.get('probe') || 'http://192.168.8.130:8000/';
// A protocol of the backend registry instead of the built-in SOCKS5 client
// (run-emulator.sh sets these; "outline" with an ss:// URL, for instance).
const BACKEND = '';
const BACKEND_CONFIG = '';

const out = document.getElementById('log');
function log(line) {
  console.log(`nettun-sample: ${line}`);
  out.textContent += `${line}\n`;
}

async function main() {
  await Nettun.addListener('stateChanged', (e) => log(`state: ${e.state}`));
  await Nettun.addListener('error', (e) => log(`error: ${e.kind}: ${e.message}`));
  await Nettun.addListener('networkChanged', () => log('network changed'));

  const connected = new Promise((resolve) => {
    Nettun.addListener('stateChanged', (e) => { if (e.state === 'connected') resolve(); });
  });

  const { protocols } = await Nettun.protocols();
  log(`backend protocols: ${protocols.map((p) => `${p.name} (${p.shape})`).join(', ') || 'none built'}`);
  const transport = BACKEND
    ? { type: 'backend', protocol: BACKEND, config: BACKEND_CONFIG }
    : { type: 'socks5', address: socks };
  log(`starting via ${BACKEND ? `backend ${BACKEND}` : socks}`);
  await Nettun.start({ transport, tunnel: { dns: ['1.1.1.1'] } });
  log('start resolved');
  await connected;
  // Android installs the VPN routes shortly after the service reports connected.
  await new Promise((r) => setTimeout(r, 3000));

  try {
    const res = await fetch(probe, { cache: 'no-store' });
    const body = await res.text();
    log(`probe ${probe} -> HTTP ${res.status} ${JSON.stringify(body.trim())}`);
  } catch (e) {
    log(`probe ${probe} failed: ${e}`);
  }
  log(`status: ${JSON.stringify(await Nettun.status())}`);
  await Nettun.stop();
  log('stop resolved');
}

main().catch((e) => log(`failed: ${e}`));
