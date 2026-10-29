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

# Build the protocol registry for Android with gomobile: an AAR exposing the
# `mobile` package (class `mobile.Mobile`), linked against the per-ABI nettun
# library that cargo-ndk puts under target/android. Run inside `nix develop`.
#
#   examples/desktop/backend/build-android.sh [OUT.aar]
#
# The AAR carries only the Go code (libgojni.so); libnettun.so comes from the
# Kotlin binding's AAR, which every app using this one already includes. Default
# output: bindings/capacitor/android/libs/nettun-tunnel.aar, where the Capacitor
# plugin's `backend` transport finds it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:-$root/bindings/capacitor/android/libs/nettun-tunnel.aar}

for abi in arm64-v8a x86_64; do
  [ -f "$root/target/android/$abi/libnettun.so" ] || {
    echo "missing target/android/$abi/libnettun.so; run: task android:lib" >&2
    exit 1
  }
done

# gomobile runs `gobind` from PATH, under the target's GOOS and GOARCH, so it must
# be a host binary built ahead of time; both tools are pinned in go.mod.
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
cd "$here"
GOOS= GOARCH= go build -o "$tools/gobind" golang.org/x/mobile/cmd/gobind
export PATH="$tools:$PATH"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk-bundle}"
# gomobile runs gobind once per target with GOOS=android and that target's
# GOARCH, but with the ambient C compiler: a wrapper picks the NDK compiler of
# the architecture being built, and the host compiler for anything else.
ndk_bin=$(echo "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
host_cc=$(command -v cc)
cat > "$tools/cc-for-target" <<EOS
#!/bin/sh
case "\${GOOS:-}/\${GOARCH:-}" in
  android/arm64) exec "$ndk_bin/aarch64-linux-android26-clang" "\$@" ;;
  android/amd64) exec "$ndk_bin/x86_64-linux-android26-clang" "\$@" ;;
  *) exec "$host_cc" "\$@" ;;
esac
EOS
chmod +x "$tools/cc-for-target"
export CC="$tools/cc-for-target" CGO_ENABLED=1

mkdir -p "$(dirname "$out")"
cd "$here"
go tool gomobile bind -target android/arm64,android/amd64 -androidapi 26 \
  -javapkg org.nettun -o "$out" ./mobile
echo "built $out"
unzip -l "$out" | grep -E "\.so$|classes.jar"
