<#
.SYNOPSIS
  Removes the Ordinode Windows agent, its scheduled task, settings, enrollment token and client certificate from this computer.
  If the computer is remote-locked, normal sign-in is restored first.
  The device stays listed in Ordinode until you remove it there.
#>
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an elevated PowerShell (Run as administrator).' }
# A remote-locked computer gets normal sign-in back first (docs/remote-lock-windows.md): the lock
# task, the sign-in screen message and the one-time break-glass account are removed, with the
# agent's own code when it is still there, or with the minimal steps below.
$agentPath = Join-Path $env:ProgramFiles 'Ordinode\OrdinodeAgent.ps1'
$lockKey = 'HKLM:\SOFTWARE\Ordinode\Lock'
$unlocked = $false
$left = @()
if (Test-Path -LiteralPath $agentPath) {
  try {
    . $agentPath -NoRun
    Use-LockMutex -Force { Disable-OrdinodeLock -Via 'local' -NoReport; Invoke-PendingAccountCleanup }
    $unlocked = $true
  }
  catch { Write-Warning ("Remote lock cleanup with the agent failed: " + $_.Exception.Message) }
}
if (-not $unlocked) {
  Unregister-ScheduledTask -TaskName 'Ordinode Lock' -Confirm:$false -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $lockKey) {
    try {
      $lock = Get-ItemProperty -LiteralPath $lockKey
      $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
      if ($lock.Restore) {
        $restore = $lock.Restore | ConvertFrom-Json
        foreach ($pair in @(@('legalnoticecaption', $restore.caption), @('legalnoticetext', $restore.text))) {
          if ($pair[1].exists) { New-ItemProperty -LiteralPath $system -Name $pair[0] -Value ([string]$pair[1].value) -PropertyType String -Force | Out-Null }
          else { Remove-ItemProperty -LiteralPath $system -Name $pair[0] -ErrorAction SilentlyContinue }
        }
      }
      $pending = @((Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Ordinode' -Name PendingAccountCleanup -ErrorAction SilentlyContinue).PendingAccountCleanup)
      if ($lock.UnlockAccountSid) { $pending += [string]$lock.UnlockAccountSid }
      $left = @()
      foreach ($sid in @($pending | Where-Object { $_ } | Select-Object -Unique)) {
        try { if (Get-LocalUser -SID $sid -ErrorAction SilentlyContinue) { Remove-LocalUser -SID $sid -ErrorAction Stop } }
        catch {
          Disable-LocalUser -SID $sid -ErrorAction SilentlyContinue
          Write-Warning "Break-glass account $sid could not be deleted (disabled instead); delete it manually."
          $left += $sid
        }
      }
    } catch { Write-Warning ("Remote lock cleanup: " + $_.Exception.Message) }
    Remove-Item -LiteralPath $lockKey -Recurse -Force -ErrorAction SilentlyContinue
  }
  Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -Name 'OrdinodeUnlock' -ErrorAction SilentlyContinue
  # Kept when an account could not be deleted, so the leftover is visible (and listed above).
  if (-not $left) { Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Ordinode' -Name PendingAccountCleanup -ErrorAction SilentlyContinue }
}
$ErrorActionPreference = 'Stop'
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
Unregister-ScheduledTask -TaskName 'Ordinode Lock' -Confirm:$false -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName 'Ordinode Popup *' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramFiles 'Ordinode') -Recurse -Force -ErrorAction SilentlyContinue
# rmdir /s does not follow junctions or symbolic links; a data folder that is itself a reparse point
# is removed as a link only (never its target).
$dataDirectory = Join-Path $env:ProgramData 'Ordinode'
if (Test-Path -LiteralPath $dataDirectory) {
  if (([int]([IO.File]::GetAttributes($dataDirectory) -band [IO.FileAttributes]::ReparsePoint)) -ne 0) { [IO.Directory]::Delete($dataDirectory, $false) }
  else { & { $ErrorActionPreference = 'Continue'; & cmd.exe /d /c rmdir /s /q $dataDirectory 2>$null } }
}
# HKLM:\SOFTWARE\Ordinode (remote lock state) when nothing else is left in it.
$ordinodeKey = 'HKLM:\SOFTWARE\Ordinode'
if ((Test-Path -LiteralPath $ordinodeKey) -and -not (Get-ChildItem -LiteralPath $ordinodeKey -ErrorAction SilentlyContinue) -and
    -not ((Get-Item -LiteralPath $ordinodeKey).GetValueNames() | Where-Object { $_ })) {
  Remove-Item -LiteralPath $ordinodeKey -Force -ErrorAction SilentlyContinue
}
Write-Host 'Ordinode agent removed.' -ForegroundColor Green
