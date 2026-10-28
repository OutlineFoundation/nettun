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

// Preload: the only bridge between the page and the main process.

import { contextBridge, ipcRenderer } from "electron";

import type { NettunApi, Spec, TunnelEvent } from "./types";

const api: NettunApi = {
  protocols: () => ipcRenderer.invoke("protocols"),
  connect: (spec: Spec) => ipcRenderer.invoke("connect", spec),
  disconnect: () => ipcRenderer.invoke("disconnect"),
  status: () => ipcRenderer.invoke("status"),
  onEvent: (handler: (event: TunnelEvent) => void) => {
    ipcRenderer.on("tunnel-event", (_e, event) => handler(event));
  },
  onBackendLog: (handler: (line: string) => void) => {
    ipcRenderer.on("backend-log", (_e, line) => handler(line));
  },
  platform: () => ipcRenderer.invoke("platform"),
};

contextBridge.exposeInMainWorld("nettun", api);
