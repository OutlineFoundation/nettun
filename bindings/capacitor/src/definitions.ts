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

import type { PluginListenerHandle } from '@capacitor/core';

/**
 * The nettun Capacitor plugin is a control plane: it starts and stops the tunnel
 * that runs natively (an Android `VpnService`, an iOS Network Extension) and
 * forwards its events. Everything crossing this API is plain data, because on iOS
 * the tunnel lives in another process: transports are chosen by name and
 * configured with an object, never implemented in JavaScript.
 */

/** Device, routing and DNS settings; mirrors nettun's `TunnelConfig`. All optional. */
export interface TunnelConfig {
  /** Address and prefix of the device, e.g. "10.85.0.2/24". */
  ipv4?: string;
  ipv6?: string;
  mtu?: number;
  dns?: string[];
  /**
   * `local_network` (default `direct`) keeps the private-range subnets the device
   * is on-link with out of the tunnel, read from the network when the tunnel
   * starts; `tunnel` captures them.
   */
  routes?: { include?: string[]; exclude?: string[]; local_network?: 'direct' | 'tunnel' };
  reconnect?: { max_attempts: number; initial_backoff_ms?: number; max_backoff_ms?: number };
  /** Split tunneling by name (dialers-shaped protocols); `dns` must include the device gateway. */
  split?: { mode: 'off' | 'exclude' | 'include'; domains?: string[]; prefixes?: string[]; upstream?: string[]; direct_upstream?: string[]; firefox_canary?: boolean };
  /** Shown in the system's VPN UI where the platform has one. */
  session?: string;
  /**
   * Applications kept out of the tunnel, by package name: the platform's own
   * per-application split (`VpnService.Builder.addDisallowedApplication`).
   * Unknown packages are skipped.
   */
  excluded_apps?: string[];
}

/** nettun's built-in SOCKS5 client. */
export interface Socks5Transport {
  type: 'socks5';
  address: string;
  username?: string;
  password?: string;
}

/**
 * A transport the app registered natively under `type` (for example an engine
 * linked through the Kotlin or Swift binding). `config` is handed to it as is.
 */
export interface NativeTransport {
  type: string;
  [key: string]: unknown;
}

/**
 * One of the protocols of `examples/desktop/backend`, when its gomobile build is
 * part of the app (see `protocols()`): the Outline SDK, WireGuard, SSH, the custom
 * UDP tunnel, lwIP, SOCKS5. `config` is the protocol's own configuration string.
 */
export interface BackendTransport {
  type: 'backend';
  protocol: string;
  config: string;
}

export type TransportConfig = Socks5Transport | BackendTransport | NativeTransport;

/** One entry of the backend's protocol registry. */
export interface ProtocolInfo {
  name: string;
  summary: string;
  shape: 'dialers' | 'packets';
  config_help: string;
  example: string;
}

export interface StartOptions {
  transport: TransportConfig;
  tunnel?: TunnelConfig;
}

export type TunnelState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'disconnecting';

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

export interface StateChangedEvent {
  state: TunnelState;
}

export interface ErrorEvent {
  kind: string;
  message: string;
}

export interface NettunPlugin {
  /**
   * Start the tunnel. On Android this asks for the user's VPN consent the first
   * time; the promise resolves once the native service has been started, and
   * `stateChanged` reports the rest.
   */
  start(options: StartOptions): Promise<void>;

  /** Stop the tunnel. Idempotent. */
  stop(): Promise<void>;

  /** Current state and counters. */
  status(): Promise<Status>;

  /** The backend's protocols; empty when the app was built without them. */
  protocols(): Promise<{ protocols: ProtocolInfo[] }>;

  addListener(eventName: 'stateChanged', listener: (event: StateChangedEvent) => void): Promise<PluginListenerHandle>;
  addListener(eventName: 'error', listener: (event: ErrorEvent) => void): Promise<PluginListenerHandle>;
  addListener(eventName: 'networkChanged', listener: () => void): Promise<PluginListenerHandle>;
  removeAllListeners(): Promise<void>;
}
