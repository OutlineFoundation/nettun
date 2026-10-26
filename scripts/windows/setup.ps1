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

# First-boot setup for the nettun Windows test VM. Runs once as the local admin
# from the answer-file disc. Installs OpenSSH Server with key auth and PowerShell as
# the default shell, then writes C:\nettun-ready.txt so vm.sh knows the image is done.

$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\nettun-setup.log -Force

# Never sleep or hibernate; this is a test machine.
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0
powercfg /hibernate off

# OpenSSH Server: in-box capability (downloads from Windows Update if not staged).
$attempt = 0
while (-not (Get-Service sshd -ErrorAction SilentlyContinue) -and $attempt -lt 10) {
    $attempt++
    Write-Output "Installing OpenSSH Server, attempt $attempt"
    try {
        $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
        Add-WindowsCapability -Online -Name $cap.Name | Out-Null
    } catch {
        Write-Output "capability install failed: $_"
    }
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { Start-Sleep -Seconds 30 }
}

Set-Service sshd -StartupType Automatic
Start-Service sshd
if (-not (Get-NetFirewallRule -Name nettun-sshd -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name nettun-sshd -DisplayName 'OpenSSH Server (nettun)' -Enabled True `
        -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
}
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell `
    -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null

# Key auth for administrators.
$pub = Get-Content -Path (Join-Path $PSScriptRoot 'id_ed25519.pub') -Raw
$ak = 'C:\ProgramData\ssh\administrators_authorized_keys'
Set-Content -Path $ak -Value $pub -Encoding ascii -NoNewline
icacls $ak /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
Restart-Service sshd

Set-Content -Path C:\nettun-ready.txt -Value 'ready'
Write-Output 'nettun setup complete'
Stop-Transcript
