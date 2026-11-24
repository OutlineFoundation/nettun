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

# Build the sample app on the Kotlin binding, boot a headless emulator, run the
# tunnel through a SOCKS5 proxy on the host with both transports (built-in socks5 and
# the Kotlin Dialers), and print the evidence. Run inside `nix develop` from the repo
# root. The emulator and the proxy are torn down at the end.
#
#   examples/android/run-emulator.sh            # full cycle
#   examples/android/run-emulator.sh build      # APK only
#   examples/android/run-emulator.sh avd        # (re)create the AVD only

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP="$ROOT/examples/android"
LIB="$ROOT/bindings/kotlin"
AVD_NAME=nettun
PROBE="${PROBE:-https://example.com/}"
LOG="${LOG:-debug}"      # nettun log level inside the app
WAIT="${WAIT:-20}"       # seconds to leave each transport running

build() {
  (cd "$ROOT" && cargo ndk -t x86_64 -t arm64-v8a -o "$LIB/nettun/src/main/jniLibs" build -p nettun-ffi --release)
  # The nix SDK is read-only and NixOS cannot run Gradle's downloaded aapt2; use the SDK's.
  (cd "$APP" && gradle assembleDebug -q --no-daemon \
     "-Pandroid.aapt2FromMavenOverride=$ANDROID_HOME/build-tools/35.0.0/aapt2")
  ls -la "$APP/app/build/outputs/apk/debug/app-debug.apk"
}

# avdmanager cannot read device profiles from the nix system image; write the AVD by hand.
avd() {
  local dir="$HOME/.android/avd/$AVD_NAME.avd"
  mkdir -p "$dir"
  cat > "$HOME/.android/avd/$AVD_NAME.ini" <<INI
avd.ini.encoding=UTF-8
path=$dir
path.rel=avd/$AVD_NAME.avd
target=android-35
INI
  cat > "$dir/config.ini" <<INI
AvdId=$AVD_NAME
PlayStore.enabled=false
abi.type=x86_64
avd.ini.displayname=$AVD_NAME
avd.ini.encoding=UTF-8
disk.dataPartition.size=2G
hw.audioInput=no
hw.audioOutput=no
hw.cpu.arch=x86_64
hw.cpu.ncore=2
hw.gpu.enabled=yes
hw.gpu.mode=swiftshader_indirect
hw.keyboard=yes
hw.lcd.density=420
hw.lcd.height=1920
hw.lcd.width=1080
hw.mainKeys=no
hw.ramSize=2048
hw.sdCard=no
image.sysdir.1=system-images/android-35/google_apis/x86_64/
tag.display=Google APIs
tag.id=google_apis
vm.heapSize=256
INI
  echo "AVD $AVD_NAME written"
}

run_transport() {
  local transport="$1"
  echo "==== transport: $transport"
  adb logcat -c
  adb shell am start -W -n org.nettun.sample/.MainActivity \
    --es transport "$transport" --es socks 10.0.2.2:1080 --es probe "$PROBE" --es log "$LOG" >/dev/null
  sleep "$WAIT"
  echo "== app log"
  adb logcat -d -s nettun:* AndroidRuntime:E | grep -vE '^-{5}' || true
  echo "== device"
  adb shell ip addr show tun0 || true
  # The local network (the emulator's 10.0.2.0/24) is left out of the routes.
  adb shell ip -4 route show table all | grep ' dev tun0 ' | grep -vE '^(local|broadcast) ' | awk '{print $1}' | sort -u | tr '\n' ' ' || true
  echo
  adb shell am start -W -a org.nettun.sample.STOP -n org.nettun.sample/.MainActivity >/dev/null
  sleep 3
  echo "== after stop"
  adb shell ip addr show tun0 2>&1 | head -1 || true
}

run() {
  [ -d "$HOME/.android/avd/$AVD_NAME.avd" ] || avd
  pkill -x microsocks 2>/dev/null || true  # a proxy left by an interrupted run would be stale
  microsocks -i 127.0.0.1 -p 1080 &
  socks_pid=$!
  emulator -avd "$AVD_NAME" -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect &
  emu_pid=$!
  trap 'adb emu kill >/dev/null 2>&1 || true; kill $socks_pid $emu_pid 2>/dev/null || true' EXIT

  adb wait-for-device
  until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do sleep 2; done
  adb install -r "$APP/app/build/outputs/apk/debug/app-debug.apk"
  # Pre-approve the VPN so no consent dialog is needed; only the app may start its VpnService.
  adb shell appops set org.nettun.sample ACTIVATE_VPN allow
  run_transport socks5
  run_transport dialers
}

case "${1:-all}" in
  build) build ;;
  avd) avd ;;
  run) run ;;
  all) build; run ;;
  *) echo "usage: $0 [build|avd|run|all]" >&2; exit 2 ;;
esac
