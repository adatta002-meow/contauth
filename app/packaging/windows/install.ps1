# Install Cadence Guard on Windows. Run from an elevated PowerShell in the repository root
# after: cargo build --release -p cadenced --features vendored-openssl
#Requires -RunAsAdministrator
param(
    [string]$Binary = "$PSScriptRoot\..\..\target\release\cadenced.exe",
    [string]$OnnxRuntime = "$PSScriptRoot\..\..\vendor\onnxruntime.dll"
)
$ErrorActionPreference = "Stop"

$dest = Join-Path $env:ProgramFiles "Cadence Guard"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

# Program directory: SYSTEM + Administrators full, Users read/execute only — so a
# standard user cannot replace the binary the service launches as the agent.
icacls $dest /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

if (Get-Service CadenceGuard -ErrorAction SilentlyContinue) {
    Stop-Service CadenceGuard -Force
    & "$dest\cadenced.exe" uninstall
    Start-Sleep -Seconds 2
}
Copy-Item -Force $Binary (Join-Path $dest "cadenced.exe")
if (Test-Path $OnnxRuntime) { Copy-Item -Force $OnnxRuntime (Join-Path $dest "onnxruntime.dll") }

# Registers an auto-start LocalSystem service with restart-on-failure and starts it.
& (Join-Path $dest "cadenced.exe") install
if ($LASTEXITCODE -ne 0) { throw "service installation failed" }

New-Item -ItemType Directory -Force -Path (Join-Path $env:ProgramData "CadenceGuard\models") | Out-Null

Write-Host @"

Cadence Guard installed and running.

  1. Install the dashboard: run the NSIS/MSI installer produced by ``npm run tauri build`` in ui\
     (it installs to "$dest\cadence-guard.exe", where the agent looks for the OTP prompt).
  2. Set up Windows Hello (PIN / face / fingerprint) for step-up authentication.
  3. Open the dashboard > Out-of-band alerts and configure your SMTP account.

The first ~2,000 keystrokes are collected silently (no locking).
Logs: $env:ProgramData\CadenceGuard\private\cadenced.log (Administrators only)
"@
