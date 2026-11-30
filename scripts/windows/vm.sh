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

# Windows 11 test VM for the nettun Windows adapter. QEMU/KVM, user-mode networking
# only (the host's network is never touched), SSH forwarded to 127.0.0.1:$SSH_PORT.
#
#   vm.sh build        install Windows from $WIN_ISO into $VM_DIR/base.qcow2 (once, ~30 min)
#   vm.sh start        boot a throwaway overlay of the base image, wait for SSH
#   vm.sh ssh [cmd]    run a PowerShell command (or open a shell) in the VM
#   vm.sh scp SRC DST  copy a file into the VM (DST is a Windows path)
#   vm.sh screenshot   dump the screen to $VM_DIR/screen.ppm (debugging)
#   vm.sh stop         power the VM off
#   vm.sh reset        stop and discard the overlay
#
# Run inside `nix develop` (qemu, OVMF, swtpm, xorriso, socat are in the dev shell).
# $VM_NET_EXTRA is appended to the user-mode netdev options (test.sh uses it for
# `restrict=on` and the proxy stub's `guestfwd`); $VM_NET2, when set, is the options
# of a second user-mode network on a second adapter (test.sh: a network that only
# that adapter reaches). For another Windows release, point
# $WIN_ISO, $VM_DIR and $SSH_PORT elsewhere and set $WIN_IMAGE_NAME (the edition in
# the ISO, default "Windows 11 Pro") and $WIN_UI_LANGUAGE (default en-US; en-GB for
# the "English International" ISOs), e.g.
#   VM_DIR=~/vms/win10 SSH_PORT=2223 WIN_ISO=~/Downloads/Win10_22H2_EnglishInternational_x64v1.iso \
#   WIN_IMAGE_NAME="Windows 10 Pro" WIN_UI_LANGUAGE=en-GB vm.sh build

set -euo pipefail

VM_DIR="${VM_DIR:-$HOME/vms/win11}"
WIN_ISO="${WIN_ISO:-$HOME/Downloads/Windows11_Client_x64_en-us_26300_9457.iso}"
SSH_PORT="${SSH_PORT:-2222}"
WIN_IMAGE_NAME="${WIN_IMAGE_NAME:-Windows 11 Pro}"
WIN_UI_LANGUAGE="${WIN_UI_LANGUAGE:-en-US}"
VM_MEM="${VM_MEM:-4096}"
VM_CPUS="${VM_CPUS:-4}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BASE="$VM_DIR/base.qcow2"
OVERLAY="$VM_DIR/run.qcow2"
VARS="$VM_DIR/OVMF_VARS.fd"
MON="$VM_DIR/monitor.sock"
PIDFILE="$VM_DIR/qemu.pid"
KEY="$VM_DIR/id_ed25519"
TPM_DIR="$VM_DIR/tpm"
UNATTEND_ISO="$VM_DIR/unattend.iso"

ovmf_code() {
  local p
  for p in "${OVMF_FD:-}" /run/current-system/sw/share/OVMF; do
    [ -n "$p" ] && [ -f "$p/OVMF_CODE.fd" ] && { echo "$p/OVMF_CODE.fd"; return; }
  done
  echo "OVMF_CODE.fd not found; set OVMF_FD to its directory" >&2
  exit 1
}

monitor() { echo "$*" | socat - "UNIX-CONNECT:$MON" >/dev/null 2>&1 || true; }

ssh_cmd() {
  # Windows sshd is slow to answer the first connection and ConnectTimeout also
  # bounds the banner exchange; IdentitiesOnly keeps agent keys from exhausting auth.
  ssh -p "$SSH_PORT" -i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 -o LogLevel=ERROR nettun@127.0.0.1 "$@"
}

stop_tpm() {
  # swtpm outlives QEMU; stop it by its pid file.
  if [ -f "$TPM_DIR/pid" ]; then
    kill "$(cat "$TPM_DIR/pid")" 2>/dev/null || true
    rm -f "$TPM_DIR/pid"
  fi
}

start_tpm() {
  stop_tpm
  mkdir -p "$TPM_DIR"
  swtpm socket --tpmstate "dir=$TPM_DIR" --ctrl "type=unixio,path=$TPM_DIR/sock" --tpm2 --daemon \
        --pid "file=$TPM_DIR/pid" --log "file=$TPM_DIR/log,level=1"
}

launch() {
  local disk="$1"; shift
  local net2=()
  if [ -n "${VM_NET2:-}" ]; then
    net2=(-netdev "user,id=n1,$VM_NET2" -device e1000,netdev=n1)
  fi
  start_tpm
  qemu-system-x86_64 \
    -enable-kvm -machine q35,accel=kvm -cpu host -smp "$VM_CPUS" -m "$VM_MEM" \
    -drive "if=pflash,format=raw,readonly=on,file=$(ovmf_code)" \
    -drive "if=pflash,format=raw,file=$VARS" \
    -chardev "socket,id=chrtpm,path=$TPM_DIR/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
    -device ahci,id=ahci \
    -drive "id=disk,file=$disk,if=none,format=qcow2,discard=unmap" -device ide-hd,drive=disk,bus=ahci.0,bootindex=1 \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22${VM_NET_EXTRA:-}" -device e1000,netdev=n0 \
    -device VGA -display none \
    -monitor "unix:$MON,server,nowait" -serial none \
    -pidfile "$PIDFILE" -daemonize \
    "${net2[@]}" "$@"
}

wait_ssh() {
  local deadline=$(( $(date +%s) + ${1:-600} ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if ssh_cmd 'echo ok' 2>/dev/null | grep -q ok; then return 0; fi
    sleep 10
  done
  return 1
}

is_running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

cmd_build() {
  mkdir -p "$VM_DIR"
  [ -f "$WIN_ISO" ] || { echo "Windows ISO not found at $WIN_ISO" >&2; exit 1; }
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C nettun-vm -f "$KEY"
  is_running && { echo "a VM is already running; stop it first" >&2; exit 1; }

  local stage="$VM_DIR/unattend"
  rm -rf "$stage" && mkdir -p "$stage"
  cp "$HERE/setup.ps1" "$KEY.pub" "$stage/"
  sed -e "s|<Value>Windows 11 Pro</Value>|<Value>$WIN_IMAGE_NAME</Value>|" \
      -e "s|<UILanguage>en-US</UILanguage>|<UILanguage>$WIN_UI_LANGUAGE</UILanguage>|g" \
      "$HERE/autounattend.xml" > "$stage/autounattend.xml"
  xorriso -as mkisofs -quiet -J -R -V UNATTEND -o "$UNATTEND_ISO" "$stage" 2>/dev/null

  rm -f "$BASE" "$OVERLAY" "$VARS"
  qemu-img create -q -f qcow2 "$BASE" 48G
  local vars_src; vars_src="$(dirname "$(ovmf_code)")/OVMF_VARS.fd"
  cp "$vars_src" "$VARS" && chmod u+w "$VARS"

  echo "booting installer (log: $VM_DIR/build.log)"
  launch "$BASE" \
    -drive "id=cd0,file=$WIN_ISO,if=none,media=cdrom,format=raw" -device ide-cd,drive=cd0,bus=ahci.1,bootindex=0 \
    -drive "id=cd1,file=$UNATTEND_ISO,if=none,media=cdrom,format=raw" -device ide-cd,drive=cd1,bus=ahci.2

  # The Windows EFI loader asks to "press any key to boot from CD" for a few
  # seconds on the first boot only; later boots fall through to the installed disk.
  # Keep this window short: once Setup is up, Enter would hit its Cancel button.
  for _ in $(seq 1 12); do monitor sendkey ret; sleep 1; done

  echo "waiting for first-boot setup to finish (up to 60 min)"
  if ! wait_ssh 3600; then
    echo "setup did not come up; take a screenshot with: $0 screenshot" >&2
    exit 1
  fi
  ssh_cmd 'Get-Content C:\nettun-ready.txt' | grep -q ready
  echo "image ready; powering off"
  ssh_cmd 'Stop-Computer -Force' || true
  for _ in $(seq 1 60); do is_running || break; sleep 2; done
  is_running && monitor quit
  rm -f "$PIDFILE"
  echo "base image built: $BASE"
}

cmd_start() {
  is_running && { echo "already running"; return; }
  [ -f "$BASE" ] || { echo "no base image; run: $0 build" >&2; exit 1; }
  [ -f "$OVERLAY" ] || qemu-img create -q -f qcow2 -b "$BASE" -F qcow2 "$OVERLAY"
  launch "$OVERLAY"
  wait_ssh 300 || { echo "VM did not come up" >&2; exit 1; }
  echo "VM up: ssh -p $SSH_PORT -i $KEY nettun@127.0.0.1"
}

cmd_stop() {
  is_running || { rm -f "$PIDFILE"; return; }
  ssh_cmd 'Stop-Computer -Force' 2>/dev/null || true
  for _ in $(seq 1 30); do is_running || break; sleep 2; done
  is_running && monitor quit
  sleep 1
  rm -f "$PIDFILE"
  stop_tpm
}

case "${1:-}" in
  build) cmd_build ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  reset) cmd_stop; rm -f "$OVERLAY" ;;
  ssh) shift; ssh_cmd "$@" ;;
  scp) shift; scp -P "$SSH_PORT" -i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=30 -o LogLevel=ERROR "$1" "nettun@127.0.0.1:$2" ;;
  screenshot) monitor "screendump $VM_DIR/screen.ppm"; echo "$VM_DIR/screen.ppm" ;;
  monitor) shift; monitor "$@" ;;
  *) sed -n '15,27p' "$0"; exit 1 ;;
esac
