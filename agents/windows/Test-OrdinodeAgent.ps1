<#
.SYNOPSIS
  Self-check for the Ordinode Windows agent (no Pester needed). Run it on a test PC from an elevated
  Windows PowerShell 5.1 in the agent folder (or after installation) before deploying the agent.

.DESCRIPTION
  Read-only unless -KeyTest is given. It checks:
    1. every .ps1 next to it parses (PowerShell language parser);
    2. Windows PowerShell 5.1+, .NET Framework 4.7.2+, running as administrator;
    3. the CertEnroll COM classes the agent uses can be created;
    4. DPAPI (LocalMachine) protects and unprotects a value;
    5. remote lock prerequisites (local account cmdlets, WTS session API, session triggers) and the
       current lock state;
    6. the inventory collection returns a serial number, an OS version "10.0.<build>.<ubr>" and apps;
    7. if the agent is installed: settings, scheduled task, data folder owner/ACL (SYSTEM, no
       inheritance, not a reparse point), the server CA pin (rejects a certificate without serverAuth),
       and the client certificate in Cert:\LocalMachine\My with a private key that is NOT exportable.
  -KeyTest additionally creates a throwaway non-exportable key + CSR in the machine key store with the
  agent's own New-AgentCsr, checks the CSR, and deletes the pending request and its key again.
  Nothing is sent to Ordinode.

  Status: written without access to a Windows machine; this script is the first thing to run there.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Test-OrdinodeAgent.ps1 -KeyTest
#>
[CmdletBinding()]
param([switch]$KeyTest)

$ErrorActionPreference = 'Stop'
$failures = 0
function Report([string]$Name, [bool]$Ok, [string]$Detail = '') {
  if ($Ok) { Write-Host ("[ OK ] {0} {1}" -f $Name, $Detail) -ForegroundColor Green }
  else { Write-Host ("[FAIL] {0} {1}" -f $Name, $Detail) -ForegroundColor Red; $script:failures++ }
}
function Check([string]$Name, [scriptblock]$Test) {
  try { $detail = & $Test; Report $Name $true ([string]$detail) } catch { Report $Name $false $_.Exception.Message }
}

# 1. Syntax of every script in this folder.
foreach ($file in Get-ChildItem -Path $PSScriptRoot -Filter *.ps1) {
  $tokens = $null; $errors = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
  Report "parse $($file.Name)" (@($errors).Count -eq 0) ((@($errors) | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')
}

# 2. Runtime.
Check 'PowerShell 5.1+' { if ($PSVersionTable.PSVersion -lt [Version]'5.1') { throw "found $($PSVersionTable.PSVersion)" }; "$($PSVersionTable.PSVersion)" }
Check '.NET Framework 4.7.2+' {
  $release = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
  if ($release -lt 461808) { throw "release $release" }; "release $release"
}
Check 'running as administrator' {
  $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'not elevated' }
}

# Load the agent's functions without running it.
$agent = Join-Path $PSScriptRoot 'OrdinodeAgent.ps1'
if (-not (Test-Path $agent)) { $agent = Join-Path $env:ProgramFiles 'Ordinode\OrdinodeAgent.ps1' }
. $agent -NoRun

# 3. CertEnroll.
foreach ($class in 'X509Enrollment.CX509PrivateKey', 'X509Enrollment.CX509CertificateRequestPkcs10', 'X509Enrollment.CX500DistinguishedName', 'X509Enrollment.CObjectId', 'X509Enrollment.CX509Enrollment') {
  Check "COM $class" { [void](New-Object -ComObject $class) }
}

# 4. DPAPI.
Check 'DPAPI LocalMachine round trip' {
  $value = [Guid]::NewGuid().ToString()
  if ((Unprotect-AgentSecret (Protect-AgentSecret $value)) -ne $value) { throw 'mismatch' }
}

# 4b. Remote lock prerequisites (read-only: nothing is locked, created or changed).
Check 'local accounts cmdlets (remote lock break-glass)' {
  if (-not (Get-Command New-LocalUser -ErrorAction SilentlyContinue)) { throw 'Microsoft.PowerShell.LocalAccounts is missing (32-bit PowerShell?)' }
}
Check 'precompiled native helpers (shorter sign-out at sign-in)' {
  if (-not [IO.File]::Exists($NativeApiDllPath)) { throw "$NativeApiDllPath missing: re-run Install-OrdinodeAgent.ps1 (helpers are compiled at each sign-in meanwhile)" }
  $NativeApiDllPath
}
Check 'WTS session API (remote lock sign-out)' { $s = @(Get-InteractiveSessions); "$($s.Count) signed-in session(s): " + (($s | ForEach-Object { "$($_.Id) $($_.Domain)\$($_.User)" }) -join ', ') }
Check 'session state triggers (remote lock task)' {
  [void](Get-CimClass -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClassName 'MSFT_TaskSessionStateChangeTrigger' -ErrorAction Stop)
}
Check 'remote lock state' {
  $lock = Get-OrdinodeLockState
  $task = Test-LockEnforcerTask
  if ($task -and -not (Test-OrdinodeLocked $lock)) { throw "the 'Ordinode Lock' task exists but the computer is not locked (run the agent once to remove it)" }
  if ((Test-OrdinodeLocked $lock) -and -not $task) { throw "locked ($($lock.LockId)) but the 'Ordinode Lock' task is missing" }
  if ($lock) { "$($lock.Status) ($($lock.LockId)), break-glass $($lock.BreakGlass)" } else { 'not locked' }
}

# 5. Inventory.
Check 'inventory collection' {
  $inv = Get-OrdinodeInventory
  if (-not $inv.serial_number) { throw 'no serial number' }
  if ($inv.os.version -notmatch '^10\.0\.\d+\.\d+$') { throw "os.version '$($inv.os.version)'" }
  if (@($inv.software).Count -eq 0) { throw 'no apps' }
  foreach ($kb in @($inv.installed_kbs)) { if ($kb -notmatch '^KB\d+$') { throw "bad KB '$kb'" } }
  ([string]::Format('{0}, {1} {2}, {3} apps, {4} KBs', $inv.serial_number, $inv.os.name, $inv.os.version, @($inv.software).Count, @($inv.installed_kbs).Count))
}
Check 'inventory serializes to JSON' { $json = Get-OrdinodeInventory | ConvertTo-Json -Depth 6 -Compress; "$($json.Length) bytes" }

# 6. Installation state (only when installed).
if (Test-Path $SettingsPath) {
  $script:Settings = Read-AgentSettings
  Check 'settings: https server URL' { if ($script:Settings.server_url -notmatch '^https://' -and -not $script:Settings.allow_http) { throw $script:Settings.server_url }; $script:Settings.server_url }
  Check 'scheduled task' { $t = Get-ScheduledTask -TaskName 'Ordinode Agent'; if ($t.Principal.UserId -notin @('SYSTEM', 'S-1-5-18', 'NT AUTHORITY\SYSTEM')) { throw "runs as $($t.Principal.UserId)" } }
  Check 'data folder ACL (SYSTEM and Administrators only)' {
    $acl = Get-Acl $DataDirectory
    $others = $acl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18', 'S-1-5-32-544') }
    if ($others) { throw (($others | ForEach-Object { $_.IdentityReference }) -join ', ') }
    if (-not (Get-Acl $DataDirectory).AreAccessRulesProtected) { throw 'inherits permissions from C:\ProgramData' }
  }
  Check 'data folder owned by SYSTEM, not a reparse point' {
    if (Test-ReparsePoint $DataDirectory) { throw 'reparse point' }
    $owner = (Get-Acl $DataDirectory).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne 'S-1-5-18') { throw "owner $owner" }
  }
  if ($script:Settings.pin_server_ca) {
    Check 'server CA pin rejects a certificate without serverAuth' {
      Enable-ServerCAPinning
      $client = Get-AgentCertificate
      if (-not $client) { return 'skipped: no client certificate yet' }
      if ([OrdinodeTrust]::IsPinnedServerCertificate($client)) { throw 'the agent client certificate was accepted as a server certificate' }
      'client certificate rejected'
    }
  }
  if ($script:Settings.cert_thumbprint) {
    Check 'client certificate with private key' {
      $cert = Get-AgentCertificate
      if (-not $cert) { throw "thumbprint $($script:Settings.cert_thumbprint) not in LocalMachine\My with a key" }
      if ($cert.Subject -notlike 'CN=ordinode-agent:*') { throw $cert.Subject }
      "$($cert.Subject), expires $($cert.NotAfter.ToString('u'))"
    }
    Check 'private key is not exportable' {
      $cert = Get-AgentCertificate
      $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
      if ($rsa -is [Security.Cryptography.RSACng]) {
        if ($rsa.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { throw "export policy $($rsa.Key.ExportPolicy)" }
      } else { throw "unexpected key type $($rsa.GetType().FullName)" }
    }
  } else {
    Write-Host '[ -- ] not enrolled yet (no certificate thumbprint in settings)'
  }
} else {
  Write-Host '[ -- ] agent not installed on this computer; installation checks skipped'
}

if ($KeyTest) {
  Check 'CertEnroll key + CSR (machine store, not exportable)' {
    $identity = New-AgentCsr
    try {
      $der = [Convert]::FromBase64String($identity.Csr)
      if ($der.Length -lt 200 -or $der[0] -ne 0x30) { throw 'CSR is not DER' }
      $pending = Get-ChildItem Cert:\LocalMachine\REQUEST | Where-Object { $_.Subject -eq $CsrSubject }
      if (-not $pending) { throw 'no pending request in LocalMachine\REQUEST' }
      "CSR $($der.Length) bytes"
    } finally { Remove-AgentPendingRequests }
  }
}

if ($failures) { Write-Host "$failures check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All checks passed.' -ForegroundColor Green
