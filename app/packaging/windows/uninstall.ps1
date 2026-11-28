#Requires -RunAsAdministrator
param([switch]$Purge)
$ErrorActionPreference = "Continue"
$dest = Join-Path $env:ProgramFiles "Cadence Guard"
if (Test-Path "$dest\cadenced.exe") { & "$dest\cadenced.exe" uninstall }
Get-Process cadenced -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Force "$dest\cadenced.exe", "$dest\onnxruntime.dll" -ErrorAction SilentlyContinue
if ($Purge) {
    Remove-Item -Recurse -Force (Join-Path $env:ProgramData "CadenceGuard")
    Write-Host "Encrypted vault, DPAPI-sealed key and models removed."
}
Write-Host "Cadence Guard service removed."
