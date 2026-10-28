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

// The backend process and its control socket. The backend needs root or an
// elevated token (nettun creates the device), so it is started through the
// platform's privilege prompt and reached over a loopback TCP socket with a
// one-time token, since an elevated child shares no stdio with us.

import { ChildProcess, spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";

import type { ProtocolInfo, Spec, Status, TunnelEvent } from "./types";

interface Reply {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: string;
}

export interface BackendOptions {
  /** Path of nettun-backend. */
  binary: string;
  /** Start it with a privilege prompt (pkexec, UAC). Off for tests run as root. */
  elevate: boolean;
  /** Where the backend's own output goes when it runs unelevated. */
  log?: (line: string) => void;
}

/** Find nettun-backend: $NETTUN_BACKEND, next to the app, or on PATH. */
export function findBackend(appDir: string): string {
  const name = process.platform === "win32" ? "nettun-backend.exe" : "nettun-backend";
  const candidates = [
    process.env.NETTUN_BACKEND,
    path.join(path.dirname(process.execPath), name), // packaged: next to the executable
    path.join(appDir, name),
    path.join(appDir, "..", "backend", name),
    path.join(appDir, "..", "..", "..", "target", "x86_64-pc-windows-gnu", "release", name),
  ].filter((c): c is string => !!c);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return name; // let the OS search PATH
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as net.AddressInfo).port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

/** One backend process and one control connection to it. */
export class Backend extends EventEmitter {
  private child?: ChildProcess;
  private exited?: number | null;
  private socket?: net.Socket;
  private nextId = 1;
  private pending = new Map<number, (r: Reply) => void>();
  private buffer = "";

  constructor(private readonly opts: BackendOptions) {
    super();
  }

  /** Start the process and open the control connection. */
  async start(): Promise<void> {
    const port = await freePort();
    const token = randomBytes(16).toString("hex");
    const args = ["-listen", `127.0.0.1:${port}`, "-token", token, "-log", "debug"];
    this.launch(args);
    await this.connectWithRetry(port, token, 60);
  }

  private launch(args: string[]): void {
    const bin = this.opts.binary;
    const log = this.opts.log ?? (() => {});
    if (!this.opts.elevate) {
      this.child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
    } else if (process.platform === "win32") {
      // The elevated process is detached from us; the socket is the only channel.
      const quoted = args.map((a) => `'${a}'`).join(",");
      this.child = spawn("powershell.exe", [
        "-NoProfile",
        "-Command",
        `Start-Process -FilePath '${bin}' -ArgumentList ${quoted} -Verb RunAs -WindowStyle Hidden`,
      ], { stdio: ["ignore", "pipe", "pipe"] });
    } else if (process.platform === "linux") {
      this.child = spawn("pkexec", [bin, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    } else {
      throw new Error(`no elevation method for ${process.platform} yet`);
    }
    this.child.stdout?.on("data", (d) => d.toString().split("\n").filter(Boolean).forEach(log));
    this.child.stderr?.on("data", (d) => d.toString().split("\n").filter(Boolean).forEach(log));
    this.child.on("exit", (code) => {
      this.exited = code;
      this.emit("exit", code);
    });
  }

  private async connectWithRetry(port: number, token: string, attempts: number): Promise<void> {
    let lastErr: unknown;
    for (let i = 0; i < attempts; i++) {
      // A refused prompt (or a missing binary) ends the launcher at once; do not
      // keep knocking for half a minute.
      if (this.exited !== undefined && !(this.opts.elevate && process.platform === "win32")) {
        throw new Error(`backend did not start (exit code ${this.exited}); a declined privilege prompt?`);
      }
      try {
        await this.connect(port, token);
        return;
      } catch (e) {
        lastErr = e;
        await new Promise((r) => setTimeout(r, 500));
      }
    }
    throw new Error(`backend did not answer on 127.0.0.1:${port}: ${lastErr}`);
  }

  private connect(port: number, token: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ host: "127.0.0.1", port }, () => {
        this.socket = s;
        s.on("data", (d) => this.onData(d.toString()));
        s.on("close", () => this.emit("closed"));
        this.request("hello", { token }).then(() => resolve(), reject);
      });
      s.on("error", (e) => {
        if (this.socket !== s) reject(e);
      });
    });
  }

  private onData(chunk: string): void {
    this.buffer += chunk;
    let i: number;
    while ((i = this.buffer.indexOf("\n")) >= 0) {
      const line = this.buffer.slice(0, i);
      this.buffer = this.buffer.slice(i + 1);
      if (!line.trim()) continue;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      if ("event" in msg) {
        this.emit("event", msg.event as TunnelEvent);
      } else if ("log" in msg) {
        this.emit("log", String(msg.log));
      } else if (typeof msg.id === "number" && this.pending.has(msg.id)) {
        this.pending.get(msg.id)!(msg as unknown as Reply);
        this.pending.delete(msg.id);
      }
    }
  }

  private request(op: string, extra: Record<string, unknown> = {}): Promise<unknown> {
    const id = this.nextId++;
    const line = JSON.stringify({ id, op, ...extra }) + "\n";
    return new Promise((resolve, reject) => {
      if (!this.socket) return reject(new Error("backend not connected"));
      this.pending.set(id, (r) => (r.ok ? resolve(r.result) : reject(new Error(r.error ?? "backend error"))));
      this.socket.write(line);
    });
  }

  protocols(): Promise<ProtocolInfo[]> {
    return this.request("protocols") as Promise<ProtocolInfo[]>;
  }
  connectTunnel(spec: Spec): Promise<void> {
    return this.request("connect", { spec }) as Promise<void>;
  }
  disconnectTunnel(): Promise<void> {
    return this.request("disconnect") as Promise<void>;
  }
  status(): Promise<Status> {
    return this.request("status") as Promise<Status>;
  }

  /** Disconnect the tunnel if any and end the process, through the socket: an
   *  elevated backend cannot be signalled by us. */
  async stop(): Promise<void> {
    try {
      await this.request("shutdown");
    } catch {
      // not connected, or the backend is gone
    }
    this.socket?.end();
    this.socket = undefined;
    if (this.child && !this.opts.elevate) this.child.kill("SIGINT");
  }
}
