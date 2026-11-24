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

// The sample app: the desktop example's page on a phone. Lists the backend's
// protocols, exposes the tunnel options Android lets a host set (the device,
// routes and DNS are the VpnService's; the kill switch is Android's own), the
// split by name, a leak check, status and events. With AUTO (set by
// run-emulator.sh for the conformance run) it connects on load, probes, and
// stops, logging every step with the `nettun-sample:` prefix logcat follows.
import { Nettun } from '@nettun/capacitor';

// run-emulator.sh patches these before syncing the page into the project.
const AUTO = false;
const BACKEND = '';
const BACKEND_CONFIG = '';
const PROBE = 'http://192.168.8.130:8000/';
const SOCKS = '10.0.2.2:1080';

const $ = (id) => document.getElementById(id);
const v = (id) => $(id).value.trim();
const list = (s) => {
  const items = s.split(',').map((x) => x.trim()).filter(Boolean);
  return items.length ? items : undefined;
};
const append = (id, line) => {
  const el = $(id);
  el.textContent += `${new Date().toLocaleTimeString()} ${line}\n`;
  el.scrollTop = el.scrollHeight;
};
function log(line) {
  console.log(`nettun-sample: ${line}`);
  append('events', line);
}

let protocols = [];

function showProtocol(name) {
  const p = protocols.find((x) => x.name === name);
  if (!p) return;
  $('summary').textContent = `${p.summary} (${p.shape} shape)`;
  $('config-help').textContent = p.config_help;
  $('config').value = p.example;
  const dialers = p.shape === 'dialers';
  for (const id of ['split-mode', 'split-domains', 'split-prefixes', 'split-upstream', 'split-direct-upstream']) $(id).disabled = !dialers;
  $('split-hint').textContent = dialers
    ? 'nettun answers DNS on the device gateway; names under the list take the other path than the mode\'s default, dialed by name.'
    : `${p.name} is ${p.shape}-shaped: nettun never sees individual flows there, so names cannot be split.`;
}

/** The first host of the device subnet: where nettun answers DNS. */
function gatewayOf(ipv4) {
  const [addr, len] = (ipv4 || '10.85.0.2/24').split('/');
  const o = addr.split('.').map(Number);
  if (o.length !== 4 || o.some(Number.isNaN)) return '10.85.0.1';
  const bits = Number(len || '24');
  const n = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  let gw = ((n & mask) >>> 0) + 1;
  if (gw === n) gw += 1;
  return [gw >>> 24, (gw >>> 16) & 255, (gw >>> 8) & 255, gw & 255].join('.');
}

function tunnelOptions() {
  const t = {};
  if (v('ipv4')) t.ipv4 = v('ipv4');
  if (v('ipv6')) t.ipv6 = v('ipv6');
  if (v('mtu')) t.mtu = Number(v('mtu'));
  if (list(v('dns'))) t.dns = list(v('dns'));
  const include = list(v('include')), exclude = list(v('exclude'));
  const local = v('local-network');
  if (include || exclude || local) t.routes = { include, exclude, local_network: local || undefined };
  if (list(v('excluded-apps'))) t.excluded_apps = list(v('excluded-apps'));
  if (v('reconnect')) t.reconnect = { max_attempts: Number(v('reconnect')) };
  const mode = $('split-mode');
  if (!mode.disabled && mode.value !== 'off') {
    t.split = {
      mode: mode.value,
      domains: list(v('split-domains')) ?? [],
      prefixes: list(v('split-prefixes')) ?? [],
      upstream: list(v('split-upstream')) ?? [],
      direct_upstream: list(v('split-direct-upstream')),
    };
    const gateway = gatewayOf(v('ipv4'));
    if (!t.dns?.includes(gateway)) t.dns = [gateway, ...(t.dns ?? [])];
  }
  return t;
}

function setState(state) {
  const el = $('state');
  el.textContent = state;
  el.className = `state ${state}`;
  const up = state !== 'disconnected';
  $('connect').disabled = up;
  $('disconnect').disabled = !up;
}

async function connect() {
  const transport = $('protocol').value === 'socks5-builtin'
    ? { type: 'socks5', address: v('config') || SOCKS }
    : { type: 'backend', protocol: $('protocol').value, config: v('config') };
  const tunnel = tunnelOptions();
  log(`connect ${transport.type === 'backend' ? `backend ${transport.protocol}` : 'socks5'} ${JSON.stringify(tunnel)}`);
  setState('connecting');
  try {
    await Nettun.start({ transport, tunnel });
    log('start resolved');
  } catch (e) {
    log(`connect failed: ${e}`);
    setState('disconnected');
  }
}

async function probe() {
  const url = v('probe-url');
  $('probe-result').textContent = `fetching ${url} ...`;
  try {
    const res = await fetch(url, { cache: 'no-store' });
    const body = (await res.text()).trim();
    $('probe-result').textContent = `HTTP ${res.status} ${body}`;
    log(`probe ${url} -> HTTP ${res.status} ${JSON.stringify(body)}`);
  } catch (e) {
    $('probe-result').textContent = `failed: ${e}`;
    log(`probe ${url} failed: ${e}`);
  }
}

async function main() {
  $('probe-url').value = PROBE;
  await Nettun.addListener('stateChanged', (e) => { log(`state: ${e.state}`); setState(e.state); });
  await Nettun.addListener('error', (e) => log(`error: ${e.kind}: ${e.message}`));
  await Nettun.addListener('networkChanged', () => log('network changed'));

  const { protocols: list_ } = await Nettun.protocols();
  protocols = [
    ...list_,
    { name: 'socks5-builtin', summary: "nettun's built-in SOCKS5 client", shape: 'dialers', config_help: 'host:port of a SOCKS5 proxy', example: SOCKS },
  ];
  log(`backend protocols: ${list_.map((p) => `${p.name} (${p.shape})`).join(', ') || 'none built'}`);
  const select = $('protocol');
  for (const p of protocols) {
    const o = document.createElement('option');
    o.value = p.name;
    o.textContent = `${p.name} (${p.shape})`;
    select.appendChild(o);
  }
  select.onchange = () => showProtocol(select.value);
  select.value = BACKEND || 'socks5-builtin';
  showProtocol(select.value);
  if (BACKEND) $('config').value = BACKEND_CONFIG;
  $('dns').value = '1.1.1.1';
  $('connect').onclick = connect;
  $('disconnect').onclick = async () => { try { await Nettun.stop(); log('stop resolved'); } catch (e) { log(`stop failed: ${e}`); } };
  $('probe').onclick = probe;
  setInterval(async () => {
    try { $('stats').textContent = JSON.stringify(await Nettun.status(), null, 1); } catch { /* not yet */ }
  }, 2000);

  if (!AUTO) return;
  // The conformance run: connect, wait for the routes, probe, report, stop.
  const connected = new Promise((resolve) => {
    Nettun.addListener('stateChanged', (e) => { if (e.state === 'connected') resolve(); });
  });
  if (!$('split-mode').disabled) {
    // Split by name with the network's own resolvers on the direct path: the
    // service must read them from the system before the device exists.
    $('split-mode').value = 'exclude';
    $('split-domains').value = 'excluded.test';
    $('split-upstream').value = '1.1.1.1';
    $('split-direct-upstream').value = 'system';
    log('split: excluded.test direct, direct resolvers from the system');
  }
  log(`starting via ${BACKEND ? `backend ${BACKEND}` : SOCKS}`);
  await connect();
  await connected;
  await new Promise((r) => setTimeout(r, 3000));
  await probe();
  log(`status: ${JSON.stringify(await Nettun.status())}`);
  await Nettun.stop();
  log('stop resolved');
}

main().catch((e) => log(`failed: ${e}`));
