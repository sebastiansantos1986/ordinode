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
# CSRs left pending by an interrupted enrollment (their keys live in the machine key store).
Get-ChildItem Cert:\LocalMachine\REQUEST -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq 'CN=ordinode-agent-request' } | Remove-Item -DeleteKey -ErrorAction SilentlyContinue
# Any other certificate this agent was issued (renewals interrupted half-way).
Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like 'CN=ordinode-agent:*' } | Remove-Item -DeleteKey -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'Ordinode Agent' -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'Ordinode Agent Popups' -Confirm:$false -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName 'Ordinode Popup *' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName 'Ordinode Patch Prompt *' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramFiles 'Ordinode') -Recurse -Force -ErrorAction SilentlyContinue
# rmdir /s does not follow junctions or symbolic links; a data folder that is itself a reparse point
# is removed as a link only (never its target).
$dataDirectory = Join-Path $env:ProgramData 'Ordinode'
if (Test-Path -LiteralPath $dataDirectory) {
  if (([int]([IO.File]::GetAttributes($dataDirectory) -band [IO.FileAttributes]::ReparsePoint)) -ne 0) { [IO.Directory]::Delete($dataDirectory, $false) }
  else { & { $ErrorActionPreference = 'Continue'; & cmd.exe /d /c rmdir /s /q $dataDirectory 2>$null } }
}
Write-Host 'Ordinode agent removed.' -ForegroundColor Green
