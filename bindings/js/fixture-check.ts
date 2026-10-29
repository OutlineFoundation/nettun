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

// Compile-time proof that `TunnelConfig` mirrors nettun's configuration: the
// shared fixture (every field set) must have exactly the keys of each type, at
// every level, and be assignable to it. A field added in Rust and to the fixture
// fails this build until the binding carries it. Type-checked by
// `tsconfig.fixture.json`; never emitted.

import type {
  KillSwitchAllow,
  LinuxConfig,
  ReconnectConfig,
  Routes,
  SplitConfig,
  TunnelConfig,
  WindowsConfig,
} from './src/index';
import fixture from '../../crates/nettun-ffi/fixtures/config.json';

/** `true` when A and B have the same keys, `never` otherwise. */
type SameKeys<A, B> = [Exclude<keyof A, keyof B>] extends [never]
  ? [Exclude<keyof B, keyof A>] extends [never]
    ? true
    : never
  : never;

/** The fixture's string literals come in as `string`; widen the type to match. */
type Loose<T> = T extends string ? string : T extends object ? { [K in keyof T]: Loose<T[K]> } : T;

export const sameKeys: [
  SameKeys<typeof fixture, Required<TunnelConfig>>,
  SameKeys<typeof fixture.routes, Required<Routes>>,
  SameKeys<typeof fixture.linux, Required<LinuxConfig>>,
  SameKeys<typeof fixture.windows, Required<WindowsConfig>>,
  SameKeys<(typeof fixture.windows.kill_switch_allow)[number], Required<KillSwitchAllow>>,
  SameKeys<typeof fixture.reconnect, Required<ReconnectConfig>>,
  SameKeys<typeof fixture.split, Required<SplitConfig>>,
] = [true, true, true, true, true, true, true];

export const assignable: Loose<TunnelConfig> = fixture;
