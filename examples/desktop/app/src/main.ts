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

// Electron main process: starts the backend through the privilege prompt and
// bridges the page to it.

import { app, BrowserWindow, ipcMain } from "electron";
import * as fs from "node:fs";
import * as path from "node:path";

import { Backend, findBackend } from "./backend";
import type { Spec } from "./types";

let backend: Backend | undefined;
let win: BrowserWindow | undefined;

function sendToPage(channel: string, payload: unknown): void {
  win?.webContents.send(channel, payload);
}

async function ensureBackend(): Promise<Backend> {
  if (backend) return backend;
  const b = new Backend({
    binary: findBackend(path.join(__dirname, "..")),
    elevate: !process.env.NETTUN_NO_ELEVATE,
    log: (line) => sendToPage("backend-log", line),
  });
  b.on("event", (e) => sendToPage("tunnel-event", e));
  b.on("closed", () => {
    backend = undefined;
    sendToPage("backend-log", "control connection closed");
  });
  await b.start();
  backend = b;
  return b;
}

function createWindow(): void {
  win = new BrowserWindow({
    width: 1100,
    height: 820,
    title: "nettun desktop",
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: true },
  });
  win.loadFile(path.join(__dirname, "..", "www", "index.html"));
  // Headless check: NETTUN_SCREENSHOT=file.png captures the page once it has
  // talked to the backend, then quits.
  const shot = process.env.NETTUN_SCREENSHOT;
  if (shot) {
    win.webContents.once("did-finish-load", () => {
      setTimeout(async () => {
        const image = await win!.webContents.capturePage();
        fs.writeFileSync(shot, image.toPNG());
        await backend?.stop();
        app.quit();
      }, 4000);
    });
  }
}

ipcMain.handle("protocols", async () => (await ensureBackend()).protocols());
ipcMain.handle("connect", async (_e, spec: Spec) => (await ensureBackend()).connectTunnel(spec));
ipcMain.handle("disconnect", async () => (await ensureBackend()).disconnectTunnel());
ipcMain.handle("status", async () => (backend ? backend.status() : { state: "disconnected" }));
ipcMain.handle("platform", async () => process.platform);

app.whenReady().then(createWindow);
app.on("window-all-closed", async () => {
  await backend?.stop();
  app.quit();
});
