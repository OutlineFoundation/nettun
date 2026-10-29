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

import { WebPlugin } from '@capacitor/core';

import type { NettunPlugin, ProtocolInfo, StartOptions, Status } from './definitions.js';

/** There is no tunnel in a browser; every call reports that. */
export class NettunWeb extends WebPlugin implements NettunPlugin {
  async start(_options: StartOptions): Promise<void> {
    throw this.unavailable('nettun is not available on the web');
  }

  async stop(): Promise<void> {
    throw this.unavailable('nettun is not available on the web');
  }

  async protocols(): Promise<{ protocols: ProtocolInfo[] }> {
    throw this.unavailable('nettun is not available on the web');
  }

  async status(): Promise<Status> {
    return { state: 'disconnected' };
  }
}
