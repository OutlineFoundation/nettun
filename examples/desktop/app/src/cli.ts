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

// nettun-desktop-cli: the app's backend client without Electron, for the VM test
// and for scripting. Starts the backend unelevated (run this as root), speaks the
// control protocol, prints events.
//
//   nettun-desktop-cli protocols
//   nettun-desktop-cli connect SPEC.json [--exit-after SECONDS]

import * as fs from "node:fs";

import { Backend, findBackend } from "./backend";

async function main(): Promise<number> {
  const [cmd, ...rest] = process.argv.slice(2);
  const backend = new Backend({
    binary: findBackend(process.cwd()),
    elevate: false,
    log: (line) => console.log("backend:", line),
  });
  backend.on("event", (e) => console.log("event:", JSON.stringify(e)));
  backend.on("log", (line) => console.log("backend:", line));
  await backend.start();
  try {
    switch (cmd) {
      case "protocols": {
        for (const p of await backend.protocols()) console.log(`${p.name}\t${p.shape}\t${p.summary}`);
        return 0;
      }
      case "connect": {
        const spec = JSON.parse(fs.readFileSync(rest[0], "utf8"));
        const exitAfter = rest.indexOf("--exit-after") >= 0 ? Number(rest[rest.indexOf("--exit-after") + 1]) : 0;
        await backend.connectTunnel(spec);
        console.log("connected");
        await new Promise<void>((resolve) => {
          process.on("SIGINT", () => resolve());
          process.on("SIGTERM", () => resolve());
          if (exitAfter > 0) setTimeout(resolve, exitAfter * 1000);
        });
        console.log("status:", JSON.stringify(await backend.status()));
        await backend.disconnectTunnel();
        console.log("disconnected");
        return 0;
      }
      default:
        console.error("usage: nettun-desktop-cli protocols | connect SPEC.json [--exit-after SECONDS]");
        return 2;
    }
  } finally {
    await backend.stop();
  }
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(String(err));
    process.exit(1);
  },
);
