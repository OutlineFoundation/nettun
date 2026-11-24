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

# Generate the Capacitor Android project, wire in the Kotlin binding, build the app,
# and run it in a headless emulator against a SOCKS5 proxy and a web server on the
# host. The page (www/app.js) starts the tunnel on load, probes through it, stops.
# Run inside `nix develop` from the repo root; see examples/android/run-emulator.sh
# for the AVD and the emulator conventions this reuses.
#
#   examples/capacitor/run-emulator.sh          # full cycle: the page runs the check itself
#   examples/capacitor/run-emulator.sh build    # project + APK only
#   examples/capacitor/run-emulator.sh app      # the interactive app in a visible emulator
#   examples/capacitor/run-emulator.sh phone    # the interactive app on the phone plugged in over USB
#
# BACKEND=outline (the default) runs the backend's Outline protocol against a
# Shadowsocks server on the host; BACKEND= runs the built-in SOCKS5 client against
# microsocks as before. SHOW=1 opens the emulator's window (headless otherwise).

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP="$ROOT/examples/capacitor"
AVD_NAME=nettun
# The probe must not need DNS (the test proxy has no UDP) nor TLS to an IP (cert
# names); a plain HTTP server on the host's LAN address does.
PROBE_HOST_IP="${PROBE_HOST_IP:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')}"
BACKEND="${BACKEND-outline}"
SS_PASSWORD=nettun-emulator-test
SS_METHOD=chacha20-ietf-poly1305
# Where the device finds this machine: the emulator at 10.0.2.2, a phone on the
# LAN at this machine's address. The SDK takes ss://base64(method:password)@host:port.
DEVICE_SEES_HOST="${DEVICE_SEES_HOST:-10.0.2.2}"
ss_url() { printf 'ss://%s@%s:8388' "$(printf '%s:%s' "$SS_METHOD" "$SS_PASSWORD" | base64 -w0)" "$DEVICE_SEES_HOST"; }

generate() {
  cd "$APP"
  [ -d node_modules ] || npm install --no-audit --no-fund
  (cd "$ROOT/bindings/capacitor" && [ -d node_modules ] || npm install --no-audit --no-fund; npm run build >/dev/null)
  [ -d android ] || npx cap add android
  # The page imports bare specifiers through an import map; vendor the ESM builds.
  rm -rf www/vendor && mkdir -p www/vendor/nettun-capacitor
  cp node_modules/@capacitor/core/dist/index.js www/vendor/capacitor-core.js
  cp node_modules/@nettun/capacitor/dist/esm/*.js www/vendor/nettun-capacitor/
  # The sample page's defaults: proxy on the host, probe the host's web server,
  # and the backend protocol when one is selected. Before the sync copies www.
  sed -i "s|^const PROBE = .*|const PROBE = 'http://$PROBE_HOST_IP:8000/';|" www/app.js
  sed -i "s|^const AUTO = .*|const AUTO = ${AUTO:-true};|; s|^const BACKEND = .*|const BACKEND = '$BACKEND';|; s|^const BACKEND_CONFIG = .*|const BACKEND_CONFIG = '$(ss_url)';|; s|^const SOCKS = .*|const SOCKS = '$DEVICE_SEES_HOST:1080';|" www/app.js
  npx cap sync android >/dev/null
  # The copy in the project keeps the run's values; the source goes back to neutral.
  sed -i "s|^const AUTO = .*|const AUTO = false;|; s|^const BACKEND = .*|const BACKEND = '';|; s|^const BACKEND_CONFIG = .*|const BACKEND_CONFIG = '';|; s|^const PROBE = .*|const PROBE = 'http://192.168.8.130:8000/';|; s|^const SOCKS = .*|const SOCKS = '10.0.2.2:1080';|" www/app.js

  # Capacitor's generated project knows nothing about Kotlin or our composite build.
  grep -q kotlin-gradle-plugin android/build.gradle || sed -i \
    "s|        classpath 'com.android.tools.build:gradle:8.13.0'|        classpath 'com.android.tools.build:gradle:8.13.0'\n        classpath 'org.jetbrains.kotlin:kotlin-gradle-plugin:2.1.0'|" \
    android/build.gradle
  grep -q "bindings/kotlin" android/settings.gradle || cat >> android/settings.gradle <<'EOS'

// nettun's Kotlin binding, as a composite build (no publishing).
includeBuild('../../../bindings/kotlin') {
    dependencySubstitution {
        substitute module('org.nettun:nettun') using project(':nettun')
    }
}
EOS
  # The plugin's Kotlin binding needs API 26 (Capacitor generates 24).
  sed -i 's/minSdkVersion = 24/minSdkVersion = 26/' android/variables.gradle
  if [ -n "$BACKEND" ]; then
    # The registry as a gomobile AAR: the plugin compiles against it, the app bundles it.
    "$ROOT/examples/desktop/backend/build-android.sh"
    grep -q nettun-tunnel.aar android/app/build.gradle || sed -i \
      "s|^dependencies {|dependencies {\n    implementation files('../../../../bindings/capacitor/android/libs/nettun-tunnel.aar')|" \
      android/app/build.gradle
  fi
}

build() {
  generate
  (cd "$ROOT" && cargo ndk -t x86_64 -t arm64-v8a -o "$ROOT/bindings/kotlin/nettun/src/main/jniLibs" build -p nettun-ffi --release)
  # The same libraries where the backend's cgo link lines look for them.
  (cd "$ROOT" && cargo ndk -t x86_64 -t arm64-v8a -o "$ROOT/target/android" build -p nettun-ffi --release)
  (cd "$APP/android" && gradle assembleDebug -q --no-daemon \
     "-Pandroid.aapt2FromMavenOverride=$ANDROID_HOME/build-tools/36.0.0/aapt2")
  ls -la "$APP/android/app/build/outputs/apk/debug/app-debug.apk"
}

# The servers on this machine: the web page for the leak check, a SOCKS5 proxy,
# the Shadowsocks server. The proxy listens on loopback for the emulator (which
# reaches it through 10.0.2.2) and on every interface only for a phone on the LAN
# (BIND=0.0.0.0, set by the phone mode; the firewall must admit 8000, 1080, 8388).
start_servers() {
  # Helpers left by an interrupted run hold the ports and answer for the wrong run.
  pkill -f "probe-server.py 8000" 2>/dev/null || true
  pkill -x microsocks 2>/dev/null || true
  pkill -x ssserver 2>/dev/null || true
  python3 "$APP/probe-server.py" 8000 &
  httpd_pid=$!
  microsocks -i "${BIND:-127.0.0.1}" -p 1080 &
  socks_pid=$!
  if [ -n "$BACKEND" ]; then
    # From the dev shell (shadowsocks-rust); a shell older than that addition
    # lacks it, and a missing server would only show as a failed probe.
    command -v ssserver >/dev/null || { echo "ssserver not found: re-enter the dev shell (nix develop, or direnv reload)" >&2; exit 1; }
    ssserver -s 0.0.0.0:8388 -k "$SS_PASSWORD" -m "$SS_METHOD" >/dev/null 2>&1 &
    ss_pid=$!
    echo "shadowsocks server on :8388 for the device's $(ss_url)"
  else
    ss_pid=
  fi
  trap 'kill $socks_pid $ss_pid $httpd_pid 2>/dev/null || true' EXIT
}

# The host side of an emulator run: the servers, then the emulator; `$1` is the window flag.
start_host() {
  start_servers
  # shellcheck disable=SC2086
  emulator -avd "$AVD_NAME" $1 -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect &
  emu_pid=$!
  trap 'adb emu kill >/dev/null 2>&1 || true; kill $socks_pid $ss_pid $emu_pid $httpd_pid 2>/dev/null || true' EXIT

  adb wait-for-device
  until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do sleep 2; done
  adb install -r "$APP/android/app/build/outputs/apk/debug/app-debug.apk"
  adb shell appops set org.nettun.capacitor.sample ACTIVATE_VPN allow
  adb logcat -c
  adb shell am start -W -n org.nettun.capacitor.sample/.MainActivity >/dev/null
}

run() {
  window=-no-window
  [ -n "${SHOW:-}" ] && window=
  start_host "$window"
  # The routes Android gave the device, caught while the session is up.
  routes=
  for _ in $(seq 1 60); do
    routes="$(adb shell ip -4 route show table all 2>/dev/null | grep -E ' dev tun[0-9]+ ' | grep -vE '^(local|broadcast) ' || true)"
    [ -n "$routes" ] && break
    sleep 0.5
  done
  for _ in $(seq 1 10); do
    sleep 5
    adb logcat -d -s Capacitor/Console:* 2>/dev/null | grep -q "stop resolved" && break
  done
  echo "== page log"
  adb logcat -d -s Capacitor/Console:* | grep "nettun-sample:" | sed 's/.*nettun-sample: //'
  echo "== nettun log"
  adb logcat -d -s nettun:* | grep -vE '^-{5}' | grep -E "INFO|ERROR|WARN" | cut -c34- | head -20 || true
  # The page asked for the network's resolvers on the direct path; the service
  # must have read them from the system (the emulator's is 10.0.2.3).
  if line="$(adb logcat -d -s nettun:* | grep -o 'direct_upstream "system" = .*' | head -1)" && [ -n "$line" ]; then
    echo "== $line"
  else
    echo "FAIL: the service did not expand direct_upstream \"system\"" >&2
    exit 1
  fi
  # The local network stays direct by default: the emulator's own subnet must be
  # read from the network and left out of the device's routes.
  if line="$(adb logcat -d -s nettun:* | grep -o 'local network left direct: .*' | head -1)" && [[ "$line" == *10.0.2.0/24* ]]; then
    echo "== $line"
  else
    echo "FAIL: the service did not leave 10.0.2.0/24 direct" >&2
    exit 1
  fi
  echo "== device routes"
  echo "$routes"
  if grep -qE '^(default|0\.0\.0\.0/0|10\.0\.2\.0/24) ' <<<"$routes"; then
    echo "FAIL: the device still has a route covering the local network" >&2
    exit 1
  fi
}

# The interactive app: a visible emulator with the host helpers up, until Ctrl-C.
app() {
  AUTO=false build
  start_host ""
  echo
  echo "== the app is running; the host serves a web page at http://$PROBE_HOST_IP:8000/ (the page's leak check),"
  echo "   a Shadowsocks server at 10.0.2.2:8388 (the outline protocol's example config) and a SOCKS5 proxy at 10.0.2.2:1080."
  echo "   Ctrl-C stops everything. Page log follows (logcat):"
  adb logcat -s Capacitor/Console:* nettun:* | grep --line-buffered -E "nettun-sample:|nettun  :" | sed -u 's/.*nettun-sample: /page: /'
}

# The interactive app on a phone plugged in over USB (adb -d), with the servers on
# this machine reached at its LAN address; Ctrl-C stops the servers, the app stays.
phone() {
  adb -d get-state >/dev/null 2>&1 || { echo "no phone over USB (adb -d): plug it in with USB debugging on" >&2; exit 1; }
  DEVICE_SEES_HOST="$PROBE_HOST_IP" AUTO=false build
  BIND=0.0.0.0 start_servers
  adb -d install -r "$APP/android/app/build/outputs/apk/debug/app-debug.apk"
  adb -d logcat -c
  adb -d shell am start -W -n org.nettun.capacitor.sample/.MainActivity >/dev/null
  echo
  echo "== the app is on the phone; this machine serves the leak-check page at http://$PROBE_HOST_IP:8000/,"
  echo "   Shadowsocks at $PROBE_HOST_IP:8388 (the outline protocol's config) and SOCKS5 at $PROBE_HOST_IP:1080."
  echo "   That page is on the phone's own network, which stays out of the tunnel by default: set"
  echo "   \"Local network\" to tunnel for the leak check to mean anything."
  echo "   Android asks for VPN consent once. Ctrl-C stops the servers. Page log follows (logcat):"
  adb -d logcat -s Capacitor/Console:* nettun:* | grep --line-buffered -E "nettun-sample:|nettun  :" | sed -u 's/.*nettun-sample: /page: /'
}

case "${1:-all}" in
  build) build ;;
  run) run ;;
  app) app ;;
  phone) phone ;;
  all) build; run ;;
  *) echo "usage: $0 [build|run|all|app|phone]" >&2; exit 2 ;;
esac
