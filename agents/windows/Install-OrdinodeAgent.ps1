<#
.SYNOPSIS
  Installs the Ordinode Windows agent (read-only inventory) on this computer.

.EXAMPLE
  # From an elevated PowerShell, in the folder that contains OrdinodeAgent.ps1:
  powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 -ServerUrl https://mdm.example.com -EnrollmentToken '<token>'

  The enrollment token is created in the Ordinode console (Computers > Agents > Enrollment tokens).
  It is short-lived and only used once to obtain the agent's client certificate. When Ordinode
  installs the agent through MDM (signed MSI, later), the MSI passes SERVERURL and ENROLLMENTTOKEN
  (an install ticket "ticket:...") to this script.

.DESCRIPTION
  - Copies OrdinodeAgent.ps1 to C:\Program Files\Ordinode (only administrators can change it).
  - Stores the server URL in C:\ProgramData\Ordinode\agent.json and the enrollment token encrypted
    for this computer (DPAPI) in secrets.bin until the first enrollment. That folder is readable only by
    SYSTEM and Administrators. The agent's client certificate lives in Cert:\LocalMachine\My.
  - Registers the "Ordinode Agent" scheduled task: runs as SYSTEM at startup and every IntervalMinutes.
  - Runs the agent once so the device shows up in Ordinode right away.
  Re-running it updates the agent and settings in place. Remove it with Uninstall-OrdinodeAgent.ps1.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl,
  [Parameter(Mandatory = $true)][string]$EnrollmentToken,
  [ValidateRange(15, 1440)][int]$IntervalMinutes = 60,
  # Optional: Ordinode's CA certificate (.cer, DER or PEM) when the server uses a TLS certificate
  # issued by Ordinode itself (tls_auto) and that CA is not trusted by this computer.
  [string]$ServerCACertificate,
  [switch]$AllowHttp
)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an elevated PowerShell (Run as administrator).' }

$ServerUrl = $ServerUrl.TrimEnd('/')
$uri = [Uri]$ServerUrl
# The agent authenticates with a client certificate over TLS: plain HTTP is only for a local lab.
if ($uri.Scheme -ne 'https' -and -not $AllowHttp -and $uri.Host -notin @('localhost', '127.0.0.1')) { throw 'Use an https:// server URL (or -AllowHttp for a lab network).' }

$source = Join-Path $PSScriptRoot 'OrdinodeAgent.ps1'
if (-not (Test-Path $source)) { throw "Keep OrdinodeAgent.ps1 next to this installer ($source not found)." }
if ([string]::IsNullOrWhiteSpace($EnrollmentToken) -or $EnrollmentToken -notmatch '^[A-Za-z0-9_\-:.]{16,200}$') { throw 'The enrollment token is missing or malformed. Create one in the Ordinode console.' }

$programDirectory = Join-Path $env:ProgramFiles 'Ordinode'
$dataDirectory = Join-Path $env:ProgramData 'Ordinode'
$agentPath = Join-Path $programDirectory 'OrdinodeAgent.ps1'

New-Item -ItemType Directory -Force -Path $programDirectory, $dataDirectory | Out-Null
Copy-Item $source $agentPath -Force
Unblock-File $agentPath -ErrorAction SilentlyContinue

# Lock the data folder down to SYSTEM and Administrators (it holds the device token).
& icacls.exe $dataDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# Reuse the agent's own functions for settings and DPAPI-protected secrets.
. $agentPath -NoRun
$existing = $null
if (Test-Path $SettingsPath) { $existing = Get-Content $SettingsPath -Raw | ConvertFrom-Json }
# A reinstall always enrolls again with the new token (the server replaces the previous agent of
# this device); the old certificate is removed after the new one is installed.
$oldThumbprint = $null
if ($existing -and $existing.cert_thumbprint) { $oldThumbprint = $existing.cert_thumbprint }
$pin = $false
if ($ServerCACertificate) {
  if (-not (Test-Path $ServerCACertificate)) { throw "CA certificate not found: $ServerCACertificate" }
  $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $ServerCACertificate).Path)
  [IO.File]::WriteAllBytes($CaPath, $ca.RawData)
  $pin = $true
}
Save-AgentSettings ([pscustomobject]@{ server_url = $ServerUrl; agent_id = $null; device_id = $null; cert_thumbprint = $oldThumbprint; unauthorized_at = $null; interval_minutes = $IntervalMinutes; installed_at = (Get-Date).ToUniversalTime().ToString('o'); force_enroll = $true; pin_server_ca = $pin; allow_http = [bool]$AllowHttp })
Save-AgentSecrets ([pscustomobject]@{ enrollment_token = $EnrollmentToken })

$taskName = 'Ordinode Agent'
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$agentPath`""
$atStartup = New-ScheduledTaskTrigger -AtStartup
$atStartup.Delay = 'PT5M'
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$runAs = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($atStartup, $repeat) -Principal $runAs -Settings $settings -Description 'Ordinode Agent (read-only inventory)' -Force | Out-Null

Write-Host 'Running the first check-in...'
Start-ScheduledTask -TaskName $taskName
$deadline = (Get-Date).AddMinutes(3)
do { Start-Sleep -Seconds 3 } while ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running' -and (Get-Date) -lt $deadline)
$log = Join-Path $dataDirectory 'agent.log'
if (Test-Path $log) { Get-Content $log -Tail 3 }
$result = (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
if ($result -eq 0) { Write-Host "Ordinode agent installed. It reports every $IntervalMinutes minutes." -ForegroundColor Green }
else { Write-Warning "Installed, but the first check-in failed (result $result). See $log." }
