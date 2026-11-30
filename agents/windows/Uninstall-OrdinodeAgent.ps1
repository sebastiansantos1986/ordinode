<#
.SYNOPSIS
  Removes the Ordinode Windows agent, its scheduled task, settings, enrollment token and client certificate from this computer.
  The device stays listed in Ordinode until you remove it there.
#>
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an elevated PowerShell (Run as administrator).' }
$settingsPath = Join-Path $env:ProgramData 'Ordinode\agent.json'
if (Test-Path $settingsPath) {
  try {
    $thumb = (Get-Content $settingsPath -Raw | ConvertFrom-Json).cert_thumbprint
    if ($thumb) { Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $thumb } | Remove-Item -DeleteKey -ErrorAction SilentlyContinue }
  } catch { }
}
Unregister-ScheduledTask -TaskName 'Ordinode Agent' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramFiles 'Ordinode') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData 'Ordinode') -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Ordinode agent removed.' -ForegroundColor Green
