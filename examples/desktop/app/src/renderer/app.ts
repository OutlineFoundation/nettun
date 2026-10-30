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

// The page: pick a protocol, paste its config, set nettun's options, connect, and
// watch what happens. Everything goes through window.nettun from the preload.

import type { NettunApi, ProtocolInfo, Spec, TunnelOptions } from "../types";

declare global {
  interface Window {
    nettun: NettunApi;
  }
}

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
const list = (s: string): string[] | undefined => {
  const items = s.split(",").map((x) => x.trim()).filter(Boolean);
  return items.length ? items : undefined;
};
const append = (id: string, line: string) => {
  const el = $<HTMLPreElement>(id);
  el.textContent += `${new Date().toLocaleTimeString()} ${line}\n`;
  el.scrollTop = el.scrollHeight;
};

let protocols: ProtocolInfo[] = [];

function showProtocol(name: string): void {
  const p = protocols.find((x) => x.name === name);
  if (!p) return;
  $("summary").textContent = `${p.summary} (${p.shape} shape)`;
  $("config-help").textContent = p.config_help;
  $<HTMLTextAreaElement>("config").value = p.example;
  // Split by name needs nettun to dial each flow: dialers-shaped protocols only.
  const dialers = p.shape === "dialers";
  for (const id of ["split-mode", "split-domains", "split-prefixes", "split-upstream", "split-direct-upstream"]) {
    $<HTMLInputElement>(id).disabled = !dialers;
  }
  $("split-hint").textContent = dialers
    ? "nettun answers DNS on the device gateway; names under the list take the other path than the mode's default, dialed by name."
    : `${p.name} is ${p.shape}-shaped: nettun never sees individual flows there, so names cannot be split.`;
}

/** The first host of the device subnet: where nettun answers DNS. */
function gatewayOf(ipv4: string): string {
  const [addr, len] = (ipv4 || "10.85.0.2/24").split("/");
  const octets = addr.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => Number.isNaN(o))) return "10.85.0.1";
  const bits = Number(len || "24");
  const n = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  let gw = ((n & mask) >>> 0) + 1;
  if (gw === n) gw += 1;
  return [gw >>> 24, (gw >>> 16) & 255, (gw >>> 8) & 255, gw & 255].join(".");
}

function tunnelOptions(platform: string): TunnelOptions {
  const t: TunnelOptions = {};
  const v = (id: string) => $<HTMLInputElement>(id).value.trim();
  if (v("ipv4")) t.ipv4 = v("ipv4");
  if (v("ipv6")) t.ipv6 = v("ipv6");
  if (v("mtu")) t.mtu = Number(v("mtu"));
  if (list(v("dns"))) t.dns = list(v("dns"));
  const include = list(v("include")), exclude = list(v("exclude"));
  if (include || exclude) t.routes = { include, exclude };
  if ($<HTMLInputElement>("kill-switch").checked) t.kill_switch = true;
  if (v("reconnect")) t.reconnect = { max_attempts: Number(v("reconnect")) };
  const mode = $<HTMLSelectElement>("split-mode");
  if (!mode.disabled && mode.value !== "off") {
    t.split = {
      mode: mode.value as "exclude" | "include",
      domains: list(v("split-domains")) ?? [],
      prefixes: list(v("split-prefixes")) ?? [],
      upstream: list(v("split-upstream")) ?? [],
      direct_upstream: list(v("split-direct-upstream")),
    };
    // nettun must be the resolver for the names to reach it.
    const gateway = gatewayOf(v("ipv4"));
    if (!t.dns?.includes(gateway)) t.dns = [gateway, ...(t.dns ?? [])];
  }
  if (platform === "win32") {
    t.windows = {
      dns_filter: $<HTMLInputElement>("dns-filter").checked,
      flush_dns_cache: $<HTMLInputElement>("flush-dns").checked,
      kill_switch_allow: (list(v("ks-allow")) ?? []).map((s) => {
        const [protocol, port] = s.split(":");
        return { protocol: protocol as "tcp" | "udp", port: Number(port) };
      }),
    };
  }
  return t;
}

function setState(state: string): void {
  const el = $("state");
  el.textContent = state;
  el.className = `state ${state}`;
  const up = state !== "disconnected";
  $<HTMLButtonElement>("connect").disabled = up;
  $<HTMLButtonElement>("disconnect").disabled = !up;
}

async function refreshStatus(): Promise<void> {
  try {
    const st = await window.nettun.status();
    const s = st.stats;
    $("stats").textContent = s
      ? `state: ${st.state}\ntx: ${s.tx_bytes} bytes   rx: ${s.rx_bytes} bytes\ntcp sessions: ${s.tcp_sessions}   udp sessions: ${s.udp_sessions}   active: ${s.active_sessions}`
      : `state: ${st.state}`;
  } catch (e) {
    $("stats").textContent = String(e);
  }
}

async function main(): Promise<void> {
  const platform = await window.nettun.platform();
  document.body.classList.add(platform);
  window.nettun.onEvent((e) => {
    append("events", JSON.stringify(e));
    if (e.type === "state_changed" && e.state) setState(e.state);
  });
  window.nettun.onBackendLog((line) => append("log", line));

  try {
    protocols = await window.nettun.protocols();
  } catch (e) {
    append("log", `backend unavailable: ${e}`);
    return;
  }
  const select = $<HTMLSelectElement>("protocol");
  for (const p of protocols) {
    const o = document.createElement("option");
    o.value = p.name;
    o.textContent = `${p.name} (${p.shape})`;
    select.appendChild(o);
  }
  select.onchange = () => showProtocol(select.value);
  showProtocol(protocols[0].name);

  $("connect").onclick = async () => {
    const spec: Spec = { protocol: select.value, config: $<HTMLTextAreaElement>("config").value, tunnel: tunnelOptions(platform) };
    append("events", `connect ${spec.protocol} ${JSON.stringify(spec.tunnel)}`);
    setState("connecting");
    try {
      await window.nettun.connect(spec);
    } catch (e) {
      append("events", `connect failed: ${e}`);
      setState("disconnected");
    }
  };
  $("disconnect").onclick = async () => {
    try {
      await window.nettun.disconnect();
    } catch (e) {
      append("events", `disconnect failed: ${e}`);
    }
  };
  $("probe").onclick = async () => {
    const url = $<HTMLInputElement>("probe-url").value;
    const started = performance.now();
    try {
      const res = await fetch(url, { cache: "no-store" });
      const text = await res.text();
      $("probe-result").textContent = `${res.status} in ${Math.round(performance.now() - started)} ms\n${text.slice(0, 500)}`;
    } catch (e) {
      $("probe-result").textContent = `failed in ${Math.round(performance.now() - started)} ms: ${e}`;
    }
  };
  setInterval(refreshStatus, 2000);
}

main();
