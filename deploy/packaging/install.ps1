# SPDX-License-Identifier: Apache-2.0
# Installs a Keyway package on Windows: copies it to C:\Program Files\Keyway and adds that folder to the system PATH.
# Run from the unpacked package folder in PowerShell opened with "Run as administrator":   .\install.ps1
# Remove: .\install.ps1 -Remove        Keyway is EXPERIMENTAL and has not been audited.
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$dest = Join-Path $env:ProgramFiles 'Keyway'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this in PowerShell opened with "Run as administrator".'
}
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($Remove) {
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    [Environment]::SetEnvironmentVariable('Path', (($path -split ';') | Where-Object { $_ -and $_ -ne $dest }) -join ';', 'Machine')
    "Removed $dest. Services and C:\ProgramData\Keyway were left alone (run 'keyway-connector service uninstall' etc. first)."
    return
}
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item -Recurse -Force (Join-Path $PSScriptRoot '*') $dest
if (($path -split ';') -notcontains $dest) { [Environment]::SetEnvironmentVariable('Path', "$path;$dest", 'Machine') }
"Installed to $dest (added to PATH for new windows). Try: keyway help"
& (Join-Path $dest 'keyway.exe') help | Out-Null
if ($LASTEXITCODE -eq 0) { 'keyway runs on this system.' } else { Write-Warning "'keyway help' failed; see docs\PLATFORMS.md." }
