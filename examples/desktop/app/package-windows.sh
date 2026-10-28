#!/usr/bin/env bash
# Copyright 2026 The Outline Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Assemble the desktop app for Windows, from Linux, without wine: the official
# Electron zip for the version in package-lock.json, the compiled app as
# resources/app, and nettun-backend.exe, nettun.dll and wintun.dll next to the
# executable. Output: dist-win/nettun-desktop/ and dist-win/nettun-desktop-win64.zip.
#
# Run inside `nix develop`. wintun.dll comes from $WINTUN_DLL, or is downloaded
# from wintun.net (its licence allows redistribution with the unmodified binary).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
OUT="$HERE/dist-win"
APPDIR="$OUT/nettun-desktop"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/nettun-desktop"
WINTUN_VERSION="${WINTUN_VERSION:-0.14.1}"
ELECTRON_VERSION="$(node -p "require('$HERE/node_modules/electron/package.json').version")"

step() { echo; echo "== $*"; }

step "nettun.dll and nettun-backend.exe (cross-compiled)"
(cd "$ROOT" && cargo build -q -p nettun-ffi --release --target x86_64-pc-windows-gnu)
mkdir -p "$CACHE"
(cd "$ROOT/examples/desktop/backend" && GOOS=windows GOARCH=amd64 CGO_ENABLED=1 \
  CC="$CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER" CGO_LDFLAGS="$NETTUN_MINGW_LDFLAGS" \
  go build -o "$CACHE/nettun-backend.exe" ./cmd/nettun-backend)

step "app"
(cd "$HERE" && npm run build >/dev/null)

step "electron $ELECTRON_VERSION for win32-x64"
ZIP="$CACHE/electron-v$ELECTRON_VERSION-win32-x64.zip"
[ -f "$ZIP" ] || curl -fL --progress-bar -o "$ZIP" \
  "https://github.com/electron/electron/releases/download/v$ELECTRON_VERSION/electron-v$ELECTRON_VERSION-win32-x64.zip"

step "wintun.dll"
if [ -n "${WINTUN_DLL:-}" ]; then
  cp "$WINTUN_DLL" "$CACHE/wintun.dll"
elif [ ! -f "$CACHE/wintun.dll" ]; then
  curl -fL --progress-bar -o "$CACHE/wintun.zip" "https://www.wintun.net/builds/wintun-$WINTUN_VERSION.zip"
  python3 - "$CACHE" <<'PY'
import sys, zipfile
cache = sys.argv[1]
with zipfile.ZipFile(f"{cache}/wintun.zip") as z:
    open(f"{cache}/wintun.dll", "wb").write(z.read("wintun/bin/amd64/wintun.dll"))
PY
fi

step "assembling $APPDIR"
rm -rf "$APPDIR"
mkdir -p "$OUT"
python3 - "$ZIP" "$APPDIR" <<'PY'
import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])
PY
mv "$APPDIR/electron.exe" "$APPDIR/nettun-desktop.exe"
rm -f "$APPDIR/resources/default_app.asar"
mkdir -p "$APPDIR/resources/app"
cp -r "$HERE/package.json" "$HERE/dist" "$HERE/www" "$APPDIR/resources/app/"
cp "$CACHE/nettun-backend.exe" "$CACHE/wintun.dll" "$APPDIR/"
cp "$ROOT/target/x86_64-pc-windows-gnu/release/nettun.dll" "$APPDIR/"
cp "$ROOT/LICENSE" "$APPDIR/LICENSE.nettun.txt" 2>/dev/null || true

step "zip"
rm -f "$OUT/nettun-desktop-win64.zip"
python3 - "$OUT" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(f"{out}/nettun-desktop-win64.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk(f"{out}/nettun-desktop"):
        for f in files:
            p = os.path.join(root, f)
            z.write(p, os.path.relpath(p, out))
PY
du -sh "$APPDIR" "$OUT/nettun-desktop-win64.zip"
echo "run $APPDIR/nettun-desktop.exe on Windows; Connect asks for elevation (UAC)"
