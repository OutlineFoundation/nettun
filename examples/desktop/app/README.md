# nettun desktop app

The Electron half of the desktop example. One window: pick a protocol, paste its
configuration, set nettun's options (address, routes, exclusions, DNS, kill switch,
reconnect policy, the Windows DNS filter switches), connect, and watch the state,
counters and events. A leak check fetches a URL from the window itself, so it goes
wherever the system routes it: through the tunnel once connected, unless excluded.

The app never runs privileged. On the first Connect it starts `nettun-backend`
through the platform's prompt (`pkexec` on Linux, a UAC prompt on Windows) and talks
to it over a loopback TCP socket with a one-time token, since an elevated process
shares no stdio. Until then an unprivileged backend answers the protocol list.

```sh
# inside `nix develop` (Electron comes from nixpkgs, npm skips its binary)
cd examples/desktop/backend && go build -o nettun-backend ./cmd/nettun-backend
cd ../app && npm install && npm run build && npm start
```

`npm start` passes `--no-sandbox`: Chromium's setuid sandbox helper cannot run from
the nix store and Electron dies with SIGILL without the flag. A packaged build keeps
the sandbox, its helper is installed with the right permissions then.

The backend is found through `NETTUN_BACKEND`, next to the app, in `../backend`,
or on `PATH`. `NETTUN_NO_ELEVATE=1` starts it as the current user (for a root shell
or a test VM); `NETTUN_SCREENSHOT=file.png` captures the page and quits.

`dist/cli.js` (`nettun-desktop-cli`) is the same backend client without Electron:
`protocols`, or `connect SPEC.json [--exit-after SECONDS]`. The Linux VM test runs
it as root to prove the control path the app uses.

`./package-windows.sh` assembles a Windows build from Linux without wine: the
official Electron zip for the locked version, the compiled app as `resources/app`,
and `nettun-backend.exe`, `nettun.dll` and `wintun.dll` next to
`nettun-desktop.exe`, in `dist-win/` (folder and zip). Copy it to a Windows
machine and run the executable; Connect raises the UAC prompt for the backend.
An installer (electron-builder) is left for later.
