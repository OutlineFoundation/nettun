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

// Shapes shared by the main process, the preload bridge and the page.

/** nettun's TunnelConfig, as the backend forwards it (zero values are omitted). */
export interface TunnelOptions {
  interface_name?: string;
  ipv4?: string;
  ipv6?: string;
  mtu?: number;
  dns?: string[];
  routes?: { include?: string[]; exclude?: string[]; local_network?: 'direct' | 'tunnel' };
  reconnect?: { max_attempts: number; initial_backoff_ms?: number; max_backoff_ms?: number };
  split?: { mode: "off" | "exclude" | "include"; domains?: string[]; prefixes?: string[]; upstream?: string[]; direct_upstream?: string[]; firefox_canary?: boolean };
  kill_switch?: boolean;
  windows?: {
    dns_filter?: boolean;
    flush_dns_cache?: boolean;
    kill_switch_allow?: { protocol: "tcp" | "udp"; port: number }[];
  };
}

export interface Spec {
  protocol: string;
  config: string;
  tunnel: TunnelOptions;
}

export interface ProtocolInfo {
  name: string;
  summary: string;
  shape: "dialers" | "packets";
  config_help: string;
  example: string;
}

export interface TunnelEvent {
  type: "state_changed" | "error" | "network_changed";
  state?: string;
  kind?: string;
  message?: string;
}

export interface Status {
  state: string;
  stats?: {
    tx_bytes: number;
    rx_bytes: number;
    tcp_sessions: number;
    udp_sessions: number;
    active_sessions: number;
  };
}

/** What the preload script exposes to the page as `window.nettun`. */
export interface NettunApi {
  protocols(): Promise<ProtocolInfo[]>;
  connect(spec: Spec): Promise<void>;
  disconnect(): Promise<void>;
  status(): Promise<Status>;
  onEvent(handler: (event: TunnelEvent) => void): void;
  onBackendLog(handler: (line: string) => void): void;
  platform(): Promise<string>;
}
