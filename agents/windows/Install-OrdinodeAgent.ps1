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
    for this computer (DPAPI) in secrets.bin until the first enrollment. That folder is owned by SYSTEM,
    does not inherit permissions and grants access only to SYSTEM and Administrators. If the folder
    already exists but is a reparse point, is owned by someone else, or lets anyone else write to it
    (e.g. a standard user created it first), it is moved aside and recreated.
    The agent's client certificate lives in Cert:\LocalMachine\My.
  - -ServerCACertificate pins Ordinode's CA for the server's TLS certificate. The pin is set only here;
    the agent never changes it. Reinstalling without -ServerCACertificate removes the pin.
  - Registers the "Ordinode Agent" scheduled task: runs as SYSTEM at startup and every IntervalMinutes.
  - Registers "Ordinode Agent Popups" (SYSTEM, every 2 minutes): checks for a remote lock or unlock
    from the console, shows popups from the console to the signed-in user through
    Show-OrdinodePopup.ps1 and reports which button they clicked.
  - If this computer is remote-locked, re-running the installer (upgrade) restores normal sign-in
    first; the new agent locks it again at its next check (about 2 minutes) if the console still
    says locked. See docs/remote-lock-windows.md.
  - Runs the agent once so the device shows up in Ordinode right away.
  Re-running it updates the agent and settings in place. Remove it with Uninstall-OrdinodeAgent.ps1.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl,
  [Parameter(Mandatory = $true)][string]$EnrollmentToken,
  [ValidateRange(15, 1440)][int]$IntervalMinutes = 60,
  # Optional: Ordinode's CA certificate (.cer, DER or PEM) when the server uses a TLS certificate
  # issued by Ordinode itself (MDM_TLS_AUTO). The agent then accepts only a server certificate that
  # chains to this CA, has the serverAuth EKU and matches the ServerUrl host. Get the file from the
  # server administrator over a trusted channel, never from the server's own TLS connection.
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

New-Item -ItemType Directory -Force -Path $programDirectory | Out-Null
Copy-Item $source $agentPath -Force
$popupSource = Join-Path $PSScriptRoot 'Show-OrdinodePopup.ps1'
if (Test-Path $popupSource) { Copy-Item $popupSource (Join-Path $programDirectory 'Show-OrdinodePopup.ps1') -Force }
else { Write-Warning 'Show-OrdinodePopup.ps1 is not next to this installer: popups from the console will not be shown.' }
Unblock-File $agentPath -ErrorAction SilentlyContinue

# Reuse the agent's own functions (settings, DPAPI-protected secrets, reparse point helpers).
. $agentPath -NoRun

# The data folder holds the enrollment token and the CA pin. A standard user can create folders in
# C:\ProgramData, so an existing folder is trusted only if it is a real directory, owned by SYSTEM or
# Administrators, and nobody else may write to it. Otherwise it is moved aside (renaming needs only
# rights on C:\ProgramData, not on the folder) and recreated.
function Test-TrustedDataDirectory([string]$Path) {
  if (Test-ReparsePoint $Path) { return $false }
  # A folder whose ACL we cannot even read (owner removed our access) is not trusted.
  try { $acl = Get-Acl -LiteralPath $Path } catch { return $false }
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $TrustedOwnerSids) { return $false }
  $write = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
  foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -ne 'Allow' -or $rule.IdentityReference.Value -in $TrustedOwnerSids) { continue }
    if (([int]($rule.FileSystemRights -band $write)) -ne 0) { return $false }
  }
  return $true
}

function Initialize-OrdinodeDataDirectory([string]$Path) {
  if ((Test-Path -LiteralPath $Path) -and -not ([IO.Directory]::Exists($Path) -and (Test-TrustedDataDirectory $Path))) {
    $aside = '{0}.untrusted-{1}' -f $Path, (Get-Date).ToString('yyyyMMddHHmmss')
    Write-Warning "$Path is not owned and locked down by SYSTEM or Administrators; moving it to $aside and recreating it."
    if (Test-ReparsePoint $Path) {
      Remove-ReparsePoint $Path   # the junction or link only, never its target
    } else {
      [IO.Directory]::Move($Path, $aside)
      # rmdir /s does not follow junctions or symbolic links inside the folder.
      & { $ErrorActionPreference = 'Continue'; & cmd.exe /d /c rmdir /s /q $aside 2>$null }
      if (Test-Path -LiteralPath $aside) { Write-Warning "Could not delete $aside; delete it manually." }
    }
  }
  # Created with its final DACL (protected: no inheritance from C:\ProgramData).
  $security = New-Object Security.AccessControl.DirectorySecurity
  $security.SetAccessRuleProtection($true, $false)
  foreach ($sid in $TrustedOwnerSids) {
    $identity = New-Object Security.Principal.SecurityIdentifier $sid
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
    $security.AddAccessRule($rule)
  }
  [void][IO.Directory]::CreateDirectory($Path, $security)
  # CreateDirectory does nothing if someone re-created the folder in between: set the owner and the
  # DACL explicitly and check the result.
  & icacls.exe $Path /setowner '*S-1-5-18' /L /Q | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Could not make SYSTEM the owner of $Path." }
  [IO.Directory]::SetAccessControl($Path, $security)
  if (-not (Test-TrustedDataDirectory $Path)) { throw "$Path could not be locked down to SYSTEM and Administrators." }
  $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($owner -ne 'S-1-5-18') { throw "$Path is owned by $owner, not SYSTEM." }
}

Initialize-OrdinodeDataDirectory $dataDirectory

# Upgrade while remote-locked: restore normal sign-in with the NEW agent's code (the lock task of the
# old version is removed). The server still knows the lock, so the new agent re-applies it at its
# next check unless it was unlocked meanwhile. A break-glass unlock waiting to be reported is kept.
try {
  Use-LockMutex -Force {
    $lockState = Get-OrdinodeLockState
    if (Test-OrdinodeLocked $lockState) {
      Disable-OrdinodeLock -Via 'local' -NoReport
      Write-Warning "This computer was remote-locked (lock $($lockState.LockId)). Normal sign-in is restored; the agent locks it again within a few minutes if the Ordinode console still says locked."
    } elseif (-not $lockState) {
      Unregister-LockEnforcerTask
    }
    Invoke-PendingAccountCleanup
  }
} catch { Write-Warning ("Could not check the remote lock state: " + $_.Exception.Message) }
# Precompiled session/LSA helpers: the sign-in task does not have to compile C# while a locked user
# waits to be signed out.
try { Install-NativeApi } catch { Write-Warning ("Could not precompile the native helpers (compiled on use instead): " + $_.Exception.Message) }

$existing = $null
if (Test-Path $SettingsPath) { $existing = Get-Content $SettingsPath -Raw | ConvertFrom-Json }
# A reinstall always enrolls again with the new token (the server replaces the previous agent of
# this device); the old certificate is removed after the new one is installed.
$oldThumbprint = $null
if ($existing -and $existing.cert_thumbprint) { $oldThumbprint = $existing.cert_thumbprint }
# The CA pin is set here and only here (the agent never writes server-ca.cer). A reinstall without
# -ServerCACertificate removes a previous pin.
$pin = $false
if (Test-ReparsePoint $CaPath) { Remove-ReparsePoint $CaPath }
if ($ServerCACertificate) {
  if (-not (Test-Path -LiteralPath $ServerCACertificate)) { throw "CA certificate not found: $ServerCACertificate" }
  $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path -LiteralPath $ServerCACertificate).Path)
  $constraints = $ca.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } | Select-Object -First 1
  if (-not $constraints -or -not $constraints.CertificateAuthority) { throw "$ServerCACertificate is not a CA certificate (pass Ordinode's CA, not the server certificate)." }
  [IO.File]::WriteAllBytes($CaPath, $ca.RawData)
  $pin = $true
  Write-Host ("Pinned server CA: {0} (SHA-1 {1})" -f $ca.Subject, $ca.Thumbprint)
} elseif (Test-Path -LiteralPath $CaPath) {
  Remove-Item -LiteralPath $CaPath -Force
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

# Remote lock and popups from the console: checked every 2 minutes (popups are shown to the
# signed-in user).
$popupAction = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$agentPath`" -Popups"
$popupRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
$popupSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'Ordinode Agent Popups' -Action $popupAction -Trigger $popupRepeat -Principal $runAs -Settings $popupSettings -Description 'Ordinode Agent: remote lock checks and popups from the Ordinode console' -Force | Out-Null

Write-Host 'Running the first check-in...'
Start-ScheduledTask -TaskName $taskName
$deadline = (Get-Date).AddMinutes(3)
do { Start-Sleep -Seconds 3 } while ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running' -and (Get-Date) -lt $deadline)
$log = Join-Path $dataDirectory 'agent.log'
if (Test-Path $log) { Get-Content $log -Tail 3 }
$result = (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
if ($result -eq 0) { Write-Host "Ordinode agent installed. It reports every $IntervalMinutes minutes." -ForegroundColor Green }
else { Write-Warning "Installed, but the first check-in failed (result $result). See $log." }
