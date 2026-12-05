<#
.SYNOPSIS
  Ordinode Agent for Windows: reads device and app inventory and reports it to Ordinode.

.DESCRIPTION
  Read-only. Runs as SYSTEM from the "Ordinode Agent" scheduled task (see Install-OrdinodeAgent.ps1).

  Identity (no shared secrets): on first run the agent creates an RSA 2048 key inside the
  LocalMachine key store with CertEnroll (Software KSP, not exportable), sends the PKCS#10 CSR with
  the short-lived enrollment token (or the MDM install ticket "ticket:...") to POST /agent/v1/enroll,
  and installs the client certificate issued by Ordinode's CA on that key in Cert:\LocalMachine\My.
  Every other call (heartbeat, inventory) authenticates with that certificate (mutual TLS,
  Invoke-RestMethod -Certificate). The token is deleted once enrollment succeeded. The agent renews
  its certificate when the server asks.

  Each run sends a heartbeat and the inventory (OS version and build, installed apps, installed
  updates, BitLocker, signed-in user). It never installs, removes or changes anything on the device,
  with one exception: remote lock. When an administrator locks the computer in the console, the agent
  signs every session out, blocks interactive sign-in and shows the admin's message on the sign-in
  screen until the console (or the one-time break-glass code) unlocks it. See "Remote lock" below and
  docs/remote-lock-windows.md.

  Settings:  C:\ProgramData\Ordinode\agent.json   (server URL, agent ID, certificate thumbprint; no secrets)
  Secrets:   C:\ProgramData\Ordinode\secrets.bin  (enrollment token until first enrollment, DPAPI-encrypted)
  Key/cert:  Cert:\LocalMachine\My, subject CN=ordinode-agent:<agent id>, private key not exportable
  Log:       C:\ProgramData\Ordinode\agent.log
  Server CA: C:\ProgramData\Ordinode\server-ca.cer (optional pin, written ONLY by the installer)
  The folder is owned by SYSTEM, does not inherit permissions, and only SYSTEM and Administrators
  have access (Install-OrdinodeAgent.ps1 recreates it if anyone else owns it). The agent refuses to
  run if the folder is a reparse point or owned by anyone else.

  Server trust: by default the Windows certificate store validates the server. With the optional CA
  pin (installer -ServerCACertificate) the server certificate must chain to that CA, carry the
  serverAuth EKU and match the host of the configured server URL; the pin is never taken from the
  network and changing it requires reinstalling.

  STATUS: written for Windows PowerShell 5.1 (Windows 10 22H2 / Windows 11) but NOT yet run on a
  real Windows machine. Run Test-OrdinodeAgent.ps1 on a test PC before release.

.PARAMETER Inventory
  Print the inventory JSON and exit without contacting Ordinode (to check what would be sent).
#>
[CmdletBinding()]
param(
  [switch]$Inventory,
  # Popups mode (the "Ordinode Agent Popups" task, every 2 minutes): check for a remote lock or
  # unlock, show waiting popups from the console to the signed-in user and report their answers.
  [switch]$Popups,
  # Lock enforcement (the "Ordinode Lock" task, only registered while the computer is remote-locked;
  # runs as SYSTEM at every sign-in): signs the new session out, or unlocks after a break-glass
  # sign-in. Works offline.
  [switch]$EnforceLock,
  [switch]$NoRun
)

$ErrorActionPreference = 'Stop'
$AgentVersion = '2.3.0'
$DataDirectory = Join-Path $env:ProgramData 'Ordinode'
$SettingsPath = Join-Path $DataDirectory 'agent.json'
$SecretsPath = Join-Path $DataDirectory 'secrets.bin'
$LogPath = Join-Path $DataDirectory 'agent.log'
$CaPath = Join-Path $DataDirectory 'server-ca.cer'
$AgentApi = '/agent/v1'

$TrustedOwnerSids = @('S-1-5-18', 'S-1-5-32-544')   # SYSTEM, BUILTIN\Administrators

# True when $Path is a reparse point (junction, symbolic link, mount point). Reads the attributes of
# the link itself, never of its target.
function Test-ReparsePoint([string]$Path) {
  try { return ([int]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)) -ne 0 } catch { return $false }
}

# Deletes a reparse point itself (never its target, never recursively).
function Remove-ReparsePoint([string]$Path) {
  if (([int]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::Directory)) -ne 0) { [IO.Directory]::Delete($Path, $false) }
  else { [IO.File]::Delete($Path) }
}

# Log rotation and writes never follow a junction or symbolic link planted in place of agent.log
# or agent.log.old: such a link is deleted (the link only) before the file is touched.
function Write-AgentLog([string]$Message) {
  try {
    if (Test-ReparsePoint $DataDirectory) { throw 'data folder is a reparse point' }
    $old = "$LogPath.old"
    foreach ($path in $LogPath, $old) { if (Test-ReparsePoint $path) { Remove-ReparsePoint $path } }
    if ([IO.File]::Exists($LogPath) -and (New-Object IO.FileInfo $LogPath).Length -gt 1MB) {
      if ([IO.File]::Exists($old)) { [IO.File]::Delete($old) }
      [IO.File]::Move($LogPath, $old)
    }
    [IO.File]::AppendAllText($LogPath, ("{0}  {1}`r`n" -f (Get-Date).ToString('s'), $Message), (New-Object Text.UTF8Encoding $false))
  } catch { }
  Write-Verbose $Message
}

# Throws unless the data folder is a real directory (not a reparse point) owned by SYSTEM or
# Administrators. Install-OrdinodeAgent.ps1 creates it that way; a folder pre-created by a standard
# user is never trusted.
function Assert-AgentDataDirectory {
  if (-not [IO.Directory]::Exists($DataDirectory)) { throw "Ordinode Agent is not installed: $DataDirectory is missing. Run Install-OrdinodeAgent.ps1." }
  if (Test-ReparsePoint $DataDirectory) { throw "$DataDirectory is a reparse point. Reinstall the agent." }
  $owner = (Get-Acl -LiteralPath $DataDirectory).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin $TrustedOwnerSids) { throw "$DataDirectory is owned by $owner, not SYSTEM or Administrators. Reinstall the agent." }
}

# ---------- settings and secrets ----------

function Read-AgentSettings {
  if (-not (Test-Path $SettingsPath)) { throw "Ordinode Agent is not installed: $SettingsPath is missing. Run Install-OrdinodeAgent.ps1." }
  return Get-Content $SettingsPath -Raw | ConvertFrom-Json
}

function Save-AgentSettings($Settings) {
  $Settings | ConvertTo-Json -Depth 4 | Set-Content -Path $SettingsPath -Encoding UTF8
}

function Protect-AgentSecret([string]$Text) {
  Add-Type -AssemblyName System.Security
  $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
  return [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
}

function Unprotect-AgentSecret([byte[]]$Bytes) {
  Add-Type -AssemblyName System.Security
  $plain = [Security.Cryptography.ProtectedData]::Unprotect($Bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
  return [Text.Encoding]::UTF8.GetString($plain)
}

function Read-AgentSecrets {
  if (-not (Test-Path $SecretsPath)) { return [pscustomobject]@{ enrollment_token = $null } }
  return (Unprotect-AgentSecret ([IO.File]::ReadAllBytes($SecretsPath))) | ConvertFrom-Json
}

function Save-AgentSecrets($Secrets) {
  if (-not $Secrets.enrollment_token) { Remove-Item $SecretsPath -Force -ErrorAction SilentlyContinue; return }
  [IO.File]::WriteAllBytes($SecretsPath, (Protect-AgentSecret ($Secrets | ConvertTo-Json -Compress)))
}

# ---------- identity: key, CSR, client certificate ----------

# CertEnroll constants (certenroll.h).
$XcnContextMachine = 2            # X509CertificateEnrollmentContext.ContextMachine
$XcnExportNone = 0                # X509PrivateKeyExportFlags.XCN_NCRYPT_ALLOW_EXPORT_NONE
$XcnAllUsages = 0xffffff          # X509PrivateKeyUsageFlags.XCN_NCRYPT_ALLOW_ALL_USAGES
$XcnBase64 = 1                    # EncodingType.XCN_CRYPT_STRING_BASE64 (no header)
$XcnAllowUntrustedRoot = 4        # InstallResponseRestrictionFlags.AllowUntrustedRoot
$CsrSubject = 'CN=ordinode-agent-request'

# Removes CSRs this agent left pending in the machine REQUEST store (their keys too).
function Remove-AgentPendingRequests {
  Get-ChildItem Cert:\LocalMachine\REQUEST -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -eq $CsrSubject } |
    Remove-Item -DeleteKey -ErrorAction SilentlyContinue
}

# Creates an RSA 2048 key INSIDE the machine key store (Software KSP, export policy "none", ACL
# SYSTEM + Administrators) and a PKCS#10 request for it, with CertEnroll. The private key never
# exists outside the key store. Returns @{ Enrollment (COM object, kept for InstallResponse);
# Csr (base64 DER) }. The server ignores the subject and sets CN=ordinode-agent:<agent id>.
function New-AgentCsr {
  Remove-AgentPendingRequests
  $key = New-Object -ComObject X509Enrollment.CX509PrivateKey
  $key.ProviderName = 'Microsoft Software Key Storage Provider'
  $key.Length = 2048
  $key.MachineContext = $true
  $key.ExportPolicy = $XcnExportNone
  $key.KeyUsage = $XcnAllUsages
  $key.SecurityDescriptor = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)'
  $key.Create()

  $request = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
  $request.InitializeFromPrivateKey($XcnContextMachine, $key, '')
  $subject = New-Object -ComObject X509Enrollment.CX500DistinguishedName
  $subject.Encode($CsrSubject, 0)
  $request.Subject = $subject
  $hash = New-Object -ComObject X509Enrollment.CObjectId
  $hash.InitializeFromAlgorithmName(1, 0, 0, 'SHA256')   # XCN_CRYPT_HASH_ALG_OID_GROUP_ID
  $request.HashAlgorithm = $hash

  $enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
  $enrollment.InitializeFromRequest($request)
  $csr = $enrollment.CreateRequest($XcnBase64) -replace '\s', ''
  return @{ Enrollment = $enrollment; Csr = $csr }
}

# Installs the issued certificate (base64 DER) on the pending request created by New-AgentCsr: the
# certificate lands in Cert:\LocalMachine\My joined to the non-exportable key. Returns the thumbprint.
function Install-AgentCertificate([string]$CertificateBase64, $Identity) {
  $Identity.Enrollment.InstallResponse($XcnAllowUntrustedRoot, $CertificateBase64, $XcnBase64, '')
  $issued = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($CertificateBase64))
  $installed = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $issued.Thumbprint } | Select-Object -First 1
  if (-not $installed -or -not $installed.HasPrivateKey) { throw 'The agent certificate was not installed with its private key.' }
  return $installed.Thumbprint
}

function Remove-AgentCertificate([string]$Thumbprint) {
  if (-not $Thumbprint) { return }
  Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $Thumbprint } | Remove-Item -DeleteKey -ErrorAction SilentlyContinue
}

function Get-AgentCertificate {
  $thumb = $script:Settings.cert_thumbprint
  if (-not $thumb) { return $null }
  return Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $thumb -and $_.HasPrivateKey } | Select-Object -First 1
}

# Optional CA pin for a server certificate issued by Ordinode's own CA (MDM_TLS_AUTO), without adding
# that CA to the machine's root store. The CA file is written ONLY by Install-OrdinodeAgent.ps1
# (-ServerCACertificate, which also sets settings.pin_server_ca); it is never taken from a network
# response, and changing it requires reinstalling. When the pin is configured, a connection to the
# configured server is accepted only if:
#   - .NET reports no name mismatch (the certificate matches the host of the configured URL), and the
#     request really goes to that host (redirects to another host are not pinned and get the default
#     Windows validation);
#   - the leaf carries the serverAuth EKU (Ordinode device and agent certificates never do);
#   - the chain, built with the serverAuth application policy, ends at exactly the pinned CA.
# This applies even when Windows itself trusts the certificate (strict pin). A static C# callback is
# used because PowerShell script blocks cannot run on the .NET I/O threads that validate certificates.
function Enable-ServerCAPinning {
  if (-not $script:Settings.pin_server_ca) {
    if (Test-Path -LiteralPath $CaPath) { Write-AgentLog 'Ignoring server-ca.cer: CA pinning was not configured at install time' }
    return
  }
  if (-not (Test-Path -LiteralPath $CaPath) -or (Test-ReparsePoint $CaPath)) {
    throw 'Server CA pinning is configured but server-ca.cer is missing. Reinstall the agent with -ServerCACertificate.'
  }
  if (-not ('OrdinodeTrust' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class OrdinodeTrust {
  const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
  static X509Certificate2 ca;
  static string host;

  public static void Pin(string caPath, string serverHost) {
    if (String.IsNullOrEmpty(serverHost)) throw new ArgumentException("serverHost");
    ca = new X509Certificate2(caPath);
    host = serverHost;
    ServicePointManager.ServerCertificateValidationCallback = Validate;
  }

  public static bool Validate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
    HttpWebRequest request = sender as HttpWebRequest;
    bool pinnedHost = request != null && request.Address != null &&
      String.Equals(request.Address.Host, host, StringComparison.OrdinalIgnoreCase);
    // Anything else than the configured server: default Windows validation.
    if (!pinnedHost) return errors == SslPolicyErrors.None;
    if (cert == null) return false;
    // The host name check is .NET's own (SAN dNSName / IP, against request.Address.Host).
    if ((errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0) return false;
    return IsPinnedServerCertificate(new X509Certificate2(cert));
  }

  // serverAuth EKU + chain to exactly the pinned CA. Public for Test-OrdinodeAgent.ps1.
  public static bool IsPinnedServerCertificate(X509Certificate2 leaf) {
    if (ca == null || leaf == null || !HasServerAuth(leaf)) return false;
    X509Chain c = new X509Chain();
    c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    c.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
    c.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthOid));
    c.ChainPolicy.ExtraStore.Add(ca);
    if (!c.Build(leaf)) return false;
    if (c.ChainElements.Count < 2) return false;
    X509Certificate2 root = c.ChainElements[c.ChainElements.Count - 1].Certificate;
    return SameBytes(root.RawData, ca.RawData);
  }

  static bool HasServerAuth(X509Certificate2 leaf) {
    foreach (X509Extension ext in leaf.Extensions) {
      X509EnhancedKeyUsageExtension eku = ext as X509EnhancedKeyUsageExtension;
      if (eku == null) continue;
      foreach (Oid oid in eku.EnhancedKeyUsages) {
        if (oid.Value == ServerAuthOid) return true;
      }
      return false;
    }
    // No EKU extension at all: not an Ordinode server certificate.
    return false;
  }

  static bool SameBytes(byte[] a, byte[] b) {
    if (a == null || b == null || a.Length != b.Length) return false;
    for (int i = 0; i < a.Length; i++) { if (a[i] != b[i]) return false; }
    return true;
  }
}
'@
  }
  [OrdinodeTrust]::Pin($CaPath, ([Uri]$script:Settings.server_url).Host)
}

# ---------- inventory (read-only) ----------

function Get-InstalledApps {
  $paths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
  )
  # Per-user installs (e.g. some Chrome, Teams, Zoom) for every signed-in user profile.
  foreach ($hive in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
    $paths += "Registry::HKEY_USERS\$($hive.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
  }
  $seen = @{}
  $apps = New-Object System.Collections.Generic.List[object]
  foreach ($path in $paths) {
    foreach ($entry in (Get-ItemProperty -Path $path -ErrorAction SilentlyContinue)) {
      $name = [string]$entry.DisplayName
      if ([string]::IsNullOrWhiteSpace($name)) { continue }
      if ($entry.SystemComponent -eq 1 -or $entry.ParentKeyName -or $entry.ReleaseType -match 'Update|Hotfix') { continue }
      $version = [string]$entry.DisplayVersion
      $key = "$name|$version"
      if ($seen.ContainsKey($key)) { continue }
      $seen[$key] = $true
      $source = 'machine'
      if ($path -like 'Registry::HKEY_USERS*') { $source = 'user' }
      $apps.Add([ordered]@{
        name = $name.Trim()
        version = $version.Trim()
        publisher = ([string]$entry.Publisher).Trim()
        install_source = $source
        bundle_identifier = [string]$entry.PSChildName
      })
    }
  }
  return ,$apps.ToArray()
}

function Get-InstalledUpdates {
  try { return ,@(Get-HotFix -ErrorAction Stop | Where-Object { $_.HotFixID -match '^KB\d+$' } | ForEach-Object { $_.HotFixID.ToUpper() } | Sort-Object -Unique) }
  catch { return ,@() }
}

function Get-DiskEncrypted {
  try {
    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    return [bool]($volume.ProtectionStatus -eq 'On' -or [int]$volume.ProtectionStatus -eq 1)
  } catch { return $null }
}

function Get-SignedInUser {
  try {
    $user = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName
    if ($user) { return $user }
  } catch { }
  try { return (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI' -ErrorAction Stop).LastLoggedOnUser } catch { return '' }
}

function Get-RebootPending {
  return (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
         (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

# Security state (each value $null when it cannot be read).
function Get-SecurityState {
  $state = [ordered]@{ firewall = $null; secure_boot = $null; tpm = $null; antivirus = $null; signatures_age = $null; auto_login = $null }
  try {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
    if ($profiles.Count -gt 0) { $state.firewall = [bool](@($profiles | Where-Object { -not $_.Enabled }).Count -eq 0) }
  } catch { }
  try { $state.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }
  try {
    $tpm = Get-Tpm -ErrorAction Stop
    $state.tpm = [bool]($tpm.TpmPresent -and $tpm.TpmReady)
  } catch { }
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $state.antivirus = [bool]($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled)
    if ($null -ne $mp.AntivirusSignatureAge) { $state.signatures_age = [int]$mp.AntivirusSignatureAge }
  } catch { }
  try {
    $winlogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    $state.auto_login = [bool]([string]$winlogon.AutoAdminLogon -eq '1')
  } catch { }
  return $state
}

# Pending Windows updates (Windows Update Agent search; once a day because
# the search can take minutes). $null when not due or not available.
function Get-PendingUpdates {
  $stamp = Join-Path $DataDirectory 'updates-checked.txt'
  try {
    if (Test-Path $stamp) {
      $last = [datetime]::Parse((Get-Content $stamp -Raw).Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
      if (((Get-Date).ToUniversalTime() - $last).TotalHours -lt 24) { return $null }
    }
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($u in $result.Updates) {
      if ($list.Count -ge 100) { break }
      $security = $false
      foreach ($c in $u.Categories) { if ($c.Name -eq 'Security Updates' -or $c.Name -eq 'Critical Updates') { $security = $true } }
      $list.Add([ordered]@{ name = [string]$u.Title; version = ''; restart = [bool]($u.InstallationBehavior.RebootBehavior -ne 0); security = $security })
    }
    Set-Content -Path $stamp -Value ((Get-Date).ToUniversalTime().ToString('o')) -Encoding ASCII
    return ,$list.ToArray()
  } catch {
    Write-AgentLog "Pending updates: $($_.Exception.Message)"
    return $null
  }
}

function Get-OrdinodeInventory {
  $os = Get-CimInstance Win32_OperatingSystem
  $system = Get-CimInstance Win32_ComputerSystem
  $bios = Get-CimInstance Win32_BIOS
  $current = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $ubr = if ($current.UBR) { [int]$current.UBR } else { 0 }
  $build = [int]$os.BuildNumber
  $caption = if ($build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
  $lastBoot = $os.LastBootUpTime
  $architecture = switch ($env:PROCESSOR_ARCHITECTURE) { 'ARM64' { 'arm64' } 'AMD64' { 'x86_64' } default { $env:PROCESSOR_ARCHITECTURE } }
  return [ordered]@{
    captured_at = (Get-Date).ToUniversalTime().ToString('o')
    hostname = $env:COMPUTERNAME
    serial_number = ([string]$bios.SerialNumber).Trim()
    model = ("{0} {1}" -f $system.Manufacturer, $system.Model).Trim()
    manufacturer = ([string]$system.Manufacturer).Trim()
    architecture = $architecture
    os = [ordered]@{ name = $caption; version = "10.0.$build.$ubr"; build = "$build"; release = [string]$current.DisplayVersion; edition = [string]$os.Caption }
    assigned_user = Get-SignedInUser
    disk_encrypted = Get-DiskEncrypted
    uptime_seconds = [int]((Get-Date) - $lastBoot).TotalSeconds
    last_reboot_at = $lastBoot.ToUniversalTime().ToString('o')
    reboot_pending = [bool](Get-RebootPending)
    installed_kbs = Get-InstalledUpdates
    security = Get-SecurityState
    pending_updates = Get-PendingUpdates
    software = Get-InstalledApps
  }
}

# ---------- talking to Ordinode ----------

function Invoke-Ordinode([string]$Method, [string]$Path, $Body, $Certificate) {
  $uri = $script:Settings.server_url.TrimEnd('/') + $AgentApi + $Path
  $arguments = @{ Method = $Method; Uri = $uri; UseBasicParsing = $true; TimeoutSec = 60 }
  if ($Certificate) { $arguments.Certificate = $Certificate }
  if ($null -ne $Body) {
    $json = $Body | ConvertTo-Json -Depth 6 -Compress
    # UTF-8 bytes so app names like "Forcepoint(TM) Endpoint" arrive intact.
    $arguments.ContentType = 'application/json; charset=utf-8'
    $arguments.Body = [Text.Encoding]::UTF8.GetBytes($json)
  }
  return Invoke-RestMethod @arguments
}

function Get-StatusCode($ErrorRecord) {
  try { return [int]$ErrorRecord.Exception.Response.StatusCode } catch { return 0 }
}

# The error code of an Ordinode error response ({"error":{"code":...}}), '' when there is none.
function Get-ErrorReason($ErrorRecord) {
  try { return [string](([string]$ErrorRecord.ErrorDetails.Message | ConvertFrom-Json).error.code) } catch { return '' }
}

# The server's Date header of an error response (UTC), $null when missing. It came over the TLS
# connection to the validated (optionally pinned) server, unlike this computer's clock.
function Get-ResponseDate($ErrorRecord) {
  try {
    $response = $ErrorRecord.Exception.Response
    $value = $null
    if ($response -is [Net.HttpWebResponse]) { $value = $response.Headers['Date'] }      # Windows PowerShell 5.1
    elseif ($response.Headers.Date) { return $response.Headers.Date.UtcDateTime }        # PowerShell 7
    if (-not $value) { return $null }
    return [DateTime]::Parse($value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
  } catch { return $null }
}

# Enrolls with the stored enrollment token (or MDM install ticket "ticket:...").
# 409 means "the device has not confirmed the MDM install yet" (tickets only): retry for ~10 minutes,
# then keep the ticket for the next scheduled run.
function Register-OrdinodeAgent($Snapshot, $Secrets) {
  if (-not $Secrets.enrollment_token) { throw 'No enrollment token is stored. Reinstall with a new -EnrollmentToken from the Ordinode console (Computers > Agents).' }
  $identity = New-AgentCsr
  $body = [ordered]@{
    token = $Secrets.enrollment_token
    csr = $identity.Csr
    platform = 'windows'
    serial_number = $Snapshot.serial_number
    hostname = $Snapshot.hostname
    model = $Snapshot.model
    architecture = $Snapshot.architecture
    assigned_user = $Snapshot.assigned_user
    agent_version = $AgentVersion
  }
  $response = $null
  for ($attempt = 1; -not $response; $attempt++) {
    try {
      $response = Invoke-Ordinode 'Post' '/enroll' $body $null
    } catch {
      $status = Get-StatusCode $_
      if ($status -eq 409 -and $attempt -lt 20) {
        Write-AgentLog 'Enrollment: the MDM install is not confirmed yet; retrying in 30 seconds'
        Start-Sleep -Seconds 30
        continue
      }
      Remove-AgentPendingRequests
      throw
    }
  }
  $old = $script:Settings.cert_thumbprint
  $script:Settings.cert_thumbprint = Install-AgentCertificate $response.certificate $identity
  $script:Settings.agent_id = $response.agent.id
  $script:Settings.device_id = $response.device_id
  # $response.ca_certificates is deliberately ignored: the pinned CA is set only at install time.
  Save-AgentSettings $script:Settings
  if ($old -and $old -ne $script:Settings.cert_thumbprint) { Remove-AgentCertificate $old }
  # Enrollment tokens and tickets are single-use and short-lived: forget it once it worked.
  $Secrets.enrollment_token = $null
  Save-AgentSecrets $Secrets
  Write-AgentLog "Enrolled as agent $($response.agent.id) on device $($response.device_id)"
}

function Update-OrdinodeCertificate($Certificate) {
  $identity = New-AgentCsr
  try {
    $response = Invoke-Ordinode 'Post' '/renew' @{ csr = $identity.Csr } $Certificate
  } catch {
    Remove-AgentPendingRequests
    throw
  }
  $old = $script:Settings.cert_thumbprint
  $script:Settings.cert_thumbprint = Install-AgentCertificate $response.certificate $identity
  Save-AgentSettings $script:Settings
  if ($old -and $old -ne $script:Settings.cert_thumbprint) { Remove-AgentCertificate $old }
  Write-AgentLog 'Renewed the agent certificate'
}

# An expired (or nearly expired) certificate is renewed before anything else: the server accepts an
# expired agent certificate for renew (and the remote lock check), nowhere else.
function Update-ExpiringAgentCertificate($Certificate) {
  if (-not $Certificate -or $Certificate.NotAfter -gt (Get-Date).AddDays(1)) { return $Certificate }
  try {
    Update-OrdinodeCertificate $Certificate
    return (Get-AgentCertificate)
  } catch {
    Write-AgentLog ("Renewing the expired agent certificate failed: " + $_.Exception.Message)
    return $Certificate
  }
}

function Send-OrdinodeReport($Snapshot) {
  $certificate = Get-AgentCertificate
  if (-not $certificate) { throw 'The agent certificate is missing from Cert:\LocalMachine\My.' }
  $certificate = Update-ExpiringAgentCertificate $certificate
  $heartbeat = [ordered]@{
    seen_at = $Snapshot.captured_at
    hostname = $Snapshot.hostname
    model = $Snapshot.model
    architecture = $Snapshot.architecture
    assigned_user = $Snapshot.assigned_user
    disk_encrypted = $Snapshot.disk_encrypted
    uptime_seconds = $Snapshot.uptime_seconds
    last_reboot_at = $Snapshot.last_reboot_at
    reboot_pending = $Snapshot.reboot_pending
    installed_kbs = $Snapshot.installed_kbs
    installed_kbs_at = $Snapshot.captured_at
    agent_version = $AgentVersion
    online = $true
    security = $Snapshot.security
  }
  if ($null -ne $Snapshot.pending_updates) {
    $heartbeat.pending_updates = $Snapshot.pending_updates
    $heartbeat.updates_at = $Snapshot.captured_at
  }
  $result = Invoke-Ordinode 'Post' '/heartbeat' $heartbeat $certificate
  $inventory = [ordered]@{ captured_at = $Snapshot.captured_at; os = $Snapshot.os; software = $Snapshot.software }
  $uploaded = Invoke-Ordinode 'Post' '/inventory' $inventory $certificate
  Write-AgentLog ("Reported {0} apps, {1} updates" -f $uploaded.software_count, @($Snapshot.installed_kbs).Count)
  if ($result.renew_certificate) { Update-OrdinodeCertificate $certificate }
}

function Invoke-OrdinodeCycle {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Assert-AgentDataDirectory
  $script:Settings = Read-AgentSettings
  foreach ($name in 'agent_id', 'device_id', 'cert_thumbprint', 'unauthorized_at', 'force_enroll', 'pin_server_ca', 'allow_http') {
    if (-not ($script:Settings.PSObject.Properties.Name -contains $name)) { $script:Settings | Add-Member -NotePropertyName $name -NotePropertyValue $null }
  }
  if ($script:Settings.server_url -notmatch '^https://' -and $script:Settings.server_url -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)' -and -not $script:Settings.allow_http) {
    throw 'The server URL must use https.'
  }
  Enable-ServerCAPinning
  $secrets = Read-AgentSecrets
  # After a 401 without a token to enroll again with, back off for an hour (never loop).
  if ($script:Settings.unauthorized_at -and -not $secrets.enrollment_token) {
    $since = [DateTime]::Parse($script:Settings.unauthorized_at, [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime()
    if (((Get-Date).ToUniversalTime() - $since).TotalHours -lt 1) { Write-AgentLog 'Not accepted by Ordinode (401); waiting for an administrator'; return }
  }
  $snapshot = Get-OrdinodeInventory
  if ($script:Settings.force_enroll -or -not $script:Settings.cert_thumbprint -or -not (Get-AgentCertificate)) {
    Register-OrdinodeAgent $snapshot $secrets
    $script:Settings.force_enroll = $false
    Save-AgentSettings $script:Settings
  }
  try {
    Send-OrdinodeReport $snapshot
    if ($script:Settings.unauthorized_at) { $script:Settings.unauthorized_at = $null; Save-AgentSettings $script:Settings }
  } catch {
    $status = Get-StatusCode $_
    if ($status -ne 401) { throw }
    # 401: the agent was revoked or its device deleted. Enroll again only with a token we still
    # hold (an admin reinstall); never loop. Otherwise wait for an administrator.
    if ($secrets.enrollment_token) {
      Write-AgentLog 'Server returned 401; enrolling again with the stored enrollment token'
      Register-OrdinodeAgent $snapshot $secrets
      Send-OrdinodeReport $snapshot
    } else {
      $script:Settings.unauthorized_at = (Get-Date).ToUniversalTime().ToString('o')
      Save-AgentSettings $script:Settings
      throw 'Ordinode no longer accepts this agent (401). Reinstall it with a new enrollment token.'
    }
  }
  # Remote lock (also checked every 2 minutes by the popups task).
  try { Invoke-OrdinodeLockCheck (Get-AgentCertificate) } catch { Write-AgentLog ("Lock: " + $_.Exception.Message) }
}

# --- Remote lock (GitHub issue #19, docs/remote-lock-windows.md) --------------------------------
# Lock:   the console queues a lock; the agent sees it at its next check (the "Ordinode Agent Popups"
#         task, every 2 minutes, so a lock lands within about 2 minutes, not at the hourly inventory
#         run) and then:
#           1. records the lock in HKLM:\SOFTWARE\Ordinode\Lock (survives reboots) together with the
#              previous sign-in screen legal notice, BEFORE changing anything;
#           2. sets the sign-in screen legal notice (LegalNoticeCaption / LegalNoticeText) to the
#              admin's message;
#           3. registers the "Ordinode Lock" task (SYSTEM, at every sign-in, session unlock and
#              connect) that signs any new session out again;
#           4. creates the one-time break-glass account .\OrdinodeUnlock whose password is the unlock
#              code (only Windows' password hash is kept on the computer);
#           5. signs every interactive session out and reports "locked".
# Unlock: from the console, or by signing in as .\OrdinodeUnlock with the code (works offline). The
#         agent restores the previous legal notice, removes the task and the account, and reports.
# Never touched: accounts, logon rights, credential providers, Winlogon shell/userinit. Removing
# the "Ordinode Lock" task (any administrator, Safe Mode, uninstall) restores normal sign-in.
# Exempt: the built-in Administrator (RID 500) of this computer, IT's documented local break-glass.
$LockRegistryPath = 'HKLM:\SOFTWARE\Ordinode\Lock'
$LockTaskName = 'Ordinode Lock'
$LegalNoticePath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$SpecialAccountsPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
$UnlockAccountName = 'OrdinodeUnlock'
$UnlockAccountDescription = 'Ordinode break-glass unlock (one-time; removed when the computer is unlocked)'
$LockCaption = 'This computer is locked'
$DefaultLockMessage = 'This computer has been locked by your IT department. Please contact IT support.'
$LockIdPattern = '^[A-Za-z0-9_-]{1,100}$'
$UnlockCodePattern = '^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$'
$AgentProgramDirectory = Join-Path $env:ProgramFiles 'Ordinode'
$AgentScriptPath = Join-Path $AgentProgramDirectory 'OrdinodeAgent.ps1'
# Precompiled WTS/LSA helpers (written by the installer) so that the sign-in task does not compile C#
# at every sign-in (shorter desktop window). Compiled in memory when missing.
$NativeApiDllPath = Join-Path $AgentProgramDirectory ("OrdinodeNative-{0}.dll" -f $AgentVersion)
# One process at a time changes or enforces the lock (hourly task, 2-minute task, sign-in task,
# installer). Creating a Global\ object needs SeCreateGlobalPrivilege, so standard users cannot
# squat the name.
$LockMutexName = 'Global\OrdinodeRemoteLock'
$LockMutexTimeout = [TimeSpan]::FromMinutes(2)
# SIDs of break-glass accounts that could not be deleted yet (retried at every check).
$AgentRegistryPath = 'HKLM:\SOFTWARE\Ordinode'
# DEFAULT (pending Sebastian's decision, docs/remote-lock-windows.md): sessions of these RIDs of THIS
# computer's local accounts are never signed out. 500 = the built-in Administrator (LAPS).
$LockExemptRids = @(500)
# The break-glass account may only sign in at the console: network, Remote Desktop, batch and service
# logons are denied (best effort, removed again with the account).
$UnlockAccountDeniedRights = @('SeDenyNetworkLogonRight', 'SeDenyRemoteInteractiveLogonRight', 'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight')
# DEFAULT: a locked PC whose agent has been refused by the server (401: agent revoked, device record
# deleted after Forget) on every check for this many days releases the lock itself, so a lost-and-
# forgotten PC does not stay locked forever. The server's TLS certificate is validated (and pinned
# with -ServerCACertificate), so a 401 cannot simply be forged. 0 = never.
$LockRelease401Days = 30
$LockRelease401MinCount = 20
$script:LockChecked = $false

# ---- lock state (registry) ----

# Returns the lock state or $null. Status: locking | locked | unlocked (unlocked = waiting to report).
function Get-OrdinodeLockState {
  if (-not (Test-Path -LiteralPath $LockRegistryPath)) { return $null }
  $p = Get-ItemProperty -LiteralPath $LockRegistryPath -ErrorAction Stop
  if (-not $p.Status) { return $null }
  $state = [pscustomobject]@{
    LockId = [string]$p.LockId; Status = [string]$p.Status; Message = [string]$p.Message; LockedAt = [string]$p.LockedAt
    UnlockAccountSid = [string]$p.UnlockAccountSid; BreakGlass = [string]$p.BreakGlass; Restore = $null; PendingReport = $null
    Unauthorized401Since = [string]$p.Unauthorized401Since; Unauthorized401Count = [string]$p.Unauthorized401Count
  }
  if ($p.Restore) { $state.Restore = [string]$p.Restore | ConvertFrom-Json }
  if ($p.PendingReport) { $state.PendingReport = [string]$p.PendingReport | ConvertFrom-Json }
  return $state
}

function Save-OrdinodeLockState($State) {
  if (-not (Test-Path -LiteralPath $LockRegistryPath)) { New-Item -Path $LockRegistryPath -Force | Out-Null }
  foreach ($name in 'LockId', 'Status', 'Message', 'LockedAt', 'UnlockAccountSid', 'BreakGlass', 'Unauthorized401Since', 'Unauthorized401Count') {
    New-ItemProperty -LiteralPath $LockRegistryPath -Name $name -Value ([string]$State.$name) -PropertyType String -Force | Out-Null
  }
  foreach ($name in 'Restore', 'PendingReport') {
    $json = ''
    if ($null -ne $State.$name) { $json = $State.$name | ConvertTo-Json -Compress -Depth 5 }
    New-ItemProperty -LiteralPath $LockRegistryPath -Name $name -Value $json -PropertyType String -Force | Out-Null
  }
}

function Remove-OrdinodeLockState {
  if (Test-Path -LiteralPath $LockRegistryPath) { Remove-Item -LiteralPath $LockRegistryPath -Recurse -Force }
}

function Test-OrdinodeLocked($State) { return [bool]($State -and $State.Status -in @('locked', 'locking')) }

# Runs $Script holding the machine-wide lock mutex, so that two Ordinode processes never apply,
# undo or enforce a lock at the same time; everything that reads the lock state does so inside.
# After 2 minutes without the mutex it runs anyway (enforcing beats waiting forever).
# Without the mutex after 2 minutes the step is skipped (the next check retries), except with -Force
# (sign-in enforcement: signing out a locked session beats waiting).
function Use-LockMutex([scriptblock]$Script, [switch]$Force) {
  $mutex = $null
  $owned = $false
  try {
    $mutex = New-Object Threading.Mutex($false, $LockMutexName)
    try { $owned = $mutex.WaitOne($LockMutexTimeout) }
    catch [Threading.AbandonedMutexException] { $owned = $true }   # the previous owner died: state is re-read anyway
  } catch { Write-AgentLog ("Lock: mutex unavailable: " + $_.Exception.Message) }
  if (-not $owned -and -not $Force) {
    Write-AgentLog 'Lock: another Ordinode process kept the lock mutex for 2 minutes; skipped until the next check'
    if ($mutex) { $mutex.Dispose() }
    return
  }
  if (-not $owned) { Write-AgentLog 'Lock: running without the lock mutex (sign-in enforcement)' }
  try { & $Script }
  finally {
    if ($owned) { try { $mutex.ReleaseMutex() } catch { } }
    if ($mutex) { $mutex.Dispose() }
  }
}

# ---- break-glass accounts that still need deleting ----

function Get-PendingAccountCleanup {
  try { return @((Get-ItemProperty -LiteralPath $AgentRegistryPath -Name 'PendingAccountCleanup' -ErrorAction Stop).PendingAccountCleanup | Where-Object { $_ }) }
  catch { return @() }
}

function Set-PendingAccountCleanup([string[]]$Sids) {
  $Sids = @($Sids | Where-Object { $_ } | Select-Object -Unique)
  if (-not $Sids.Count) { Remove-ItemProperty -LiteralPath $AgentRegistryPath -Name 'PendingAccountCleanup' -ErrorAction SilentlyContinue; return }
  if (-not (Test-Path -LiteralPath $AgentRegistryPath)) { New-Item -Path $AgentRegistryPath -Force | Out-Null }
  New-ItemProperty -LiteralPath $AgentRegistryPath -Name 'PendingAccountCleanup' -Value ([string[]]$Sids) -PropertyType MultiString -Force | Out-Null
}

# Removes a break-glass account; when that fails it is disabled and its SID kept for the next check.
function Remove-UnlockAccountOrDefer([string]$Sid) {
  if (-not $Sid) { return $true }
  try { Remove-UnlockAccount $Sid; return $true }
  catch {
    Write-AgentLog ("Break-glass account {0} not deleted, will retry: {1}" -f $Sid, $_.Exception.Message)
    Set-PendingAccountCleanup (@(Get-PendingAccountCleanup) + $Sid)
    return $false
  }
}

function Invoke-PendingAccountCleanup {
  $left = @()
  foreach ($sid in @(Get-PendingAccountCleanup)) {
    try { Remove-UnlockAccount $sid; Write-AgentLog "Break-glass account $sid deleted (retry)" }
    catch { $left += $sid }
  }
  if (@(Get-PendingAccountCleanup).Count -ne $left.Count) { Set-PendingAccountCleanup $left }
}

# ---- sign-in screen legal notice ----

# A registry value as { exists, kind, value } so that it can be put back exactly as it was.
function Get-RegistryValueSnapshot([string]$Path, [string]$Name) {
  $snap = [pscustomobject]@{ exists = $false; kind = 'String'; value = '' }
  try {
    $key = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($key.GetValueNames() -contains $Name) {
      $snap.exists = $true
      $snap.kind = [string]$key.GetValueKind($Name)
      $snap.value = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
    }
  } catch { }
  return $snap
}

function Restore-RegistryValueSnapshot([string]$Path, [string]$Name, $Snapshot) {
  if ($Snapshot -and $Snapshot.exists) {
    $kind = [string]$Snapshot.kind
    if ($kind -notin @('String', 'ExpandString', 'MultiString')) { $kind = 'String' }
    $value = $Snapshot.value
    if ($kind -eq 'MultiString') { $value = [string[]]@($value) } else { $value = [string]$value }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $value -PropertyType $kind -Force | Out-Null
  } else {
    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
  }
}

function Get-LegalNotice {
  return [pscustomobject]@{
    caption = Get-RegistryValueSnapshot $LegalNoticePath 'legalnoticecaption'
    text = Get-RegistryValueSnapshot $LegalNoticePath 'legalnoticetext'
  }
}

function Set-LegalNotice([string]$Caption, [string]$Text) {
  if (-not (Test-Path -LiteralPath $LegalNoticePath)) { New-Item -Path $LegalNoticePath -Force | Out-Null }
  New-ItemProperty -LiteralPath $LegalNoticePath -Name 'legalnoticecaption' -Value $Caption -PropertyType String -Force | Out-Null
  New-ItemProperty -LiteralPath $LegalNoticePath -Name 'legalnoticetext' -Value $Text -PropertyType String -Force | Out-Null
}

function Restore-LegalNotice($Saved) {
  Restore-RegistryValueSnapshot $LegalNoticePath 'legalnoticecaption' $Saved.caption
  Restore-RegistryValueSnapshot $LegalNoticePath 'legalnoticetext' $Saved.text
}

# The admin's message as shown on the sign-in screen: printable, CRLF line breaks, at most 500
# characters (the server enforces the same), a default text when empty.
function ConvertTo-LockMessage($Text) {
  $t = [string]$Text
  $t = $t -replace "`r`n?", "`n"
  # Control characters and bidi overrides (U+202A-202E, U+2066-2069) are dropped.
  $t = -join ($t.ToCharArray() | Where-Object { $_ -eq "`n" -or $_ -eq "`t" -or ([int]$_ -ge 0x20 -and [int]$_ -ne 0x7f -and
      -not ([int]$_ -ge 0x202a -and [int]$_ -le 0x202e) -and -not ([int]$_ -ge 0x2066 -and [int]$_ -le 0x2069)) })
  $t = $t.Trim()
  if ($t.Length -gt 500) { $t = $t.Substring(0, 500).Trim() }
  if (-not $t) { $t = $DefaultLockMessage }
  return ($t -replace "`n", "`r`n")
}

# ---- the "Ordinode Lock" task ----

function Register-LockEnforcerTask {
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$AgentScriptPath`" -EnforceLock"
  $triggers = @(New-ScheduledTaskTrigger -AtLogOn)
  # Also when a session is unlocked or (re)connected (fast user switching, Remote Desktop).
  try {
    $class = Get-CimClass -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClassName 'MSFT_TaskSessionStateChangeTrigger' -ErrorAction Stop
    foreach ($change in 1, 3, 8) {   # ConsoleConnect, RemoteConnect, SessionUnlock
      $trigger = New-CimInstance -CimClass $class -ClientOnly
      $trigger.StateChange = $change
      $trigger.Enabled = $true
      $triggers += $trigger
    }
  } catch { Write-AgentLog ("Lock task: session state triggers unavailable: " + $_.Exception.Message) }
  $runAs = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances Queue
  Register-ScheduledTask -TaskName $LockTaskName -Action $action -Trigger $triggers -Principal $runAs -Settings $settings -Description 'Ordinode remote lock: signs sessions out while this computer is locked from the Ordinode console. Deleting this task restores normal sign-in.' -Force | Out-Null
}

function Unregister-LockEnforcerTask {
  Unregister-ScheduledTask -TaskName $LockTaskName -Confirm:$false -ErrorAction SilentlyContinue
}

function Test-LockEnforcerTask {
  return [bool](Get-ScheduledTask -TaskName $LockTaskName -ErrorAction SilentlyContinue)
}

# ---- break-glass account ----

# Creates the one-time local account .\OrdinodeUnlock with the unlock code as its password (Windows
# keeps only the password hash) and returns its SID. Hidden from the sign-in screen's user list:
# type .\OrdinodeUnlock under "Other user".
# The code arrives as a SecureString built character by character (ConvertFrom-UnlockCode): no cmdlet
# ever gets it as a plain parameter, so PowerShell module logging (event 4103) cannot record it.
function New-UnlockAccount([Security.SecureString]$Password) {
  Remove-StaleUnlockAccount
  $user = New-LocalUser -Name $UnlockAccountName -Password $Password -Description $UnlockAccountDescription -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -ErrorAction Stop
  try {
    # "Allow log on locally" includes Users; New-LocalUser does not add the account there.
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user.SID -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $SpecialAccountsPath)) { New-Item -Path $SpecialAccountsPath -Force | Out-Null }
    New-ItemProperty -LiteralPath $SpecialAccountsPath -Name $UnlockAccountName -Value 0 -PropertyType DWord -Force | Out-Null
  } catch {
    Remove-LocalUser -SID $user.SID -ErrorAction SilentlyContinue
    throw
  }
  try { Initialize-NativeApi; [OrdinodeNative]::AddRights($user.SID.Value, [string[]]$UnlockAccountDeniedRights) }
  catch { Write-AgentLog ("Break-glass account: denying network/RDP sign-in failed (console sign-in only is not enforced): " + $_.Exception.Message) }
  return $user.SID.Value
}

# Removes the account (by SID, never by name alone), its logon right entries and its profile. If the
# account cannot be deleted it is disabled (so the known code cannot sign in) and the error thrown.
function Remove-UnlockAccount([string]$Sid) {
  if ($Sid) {
    if (Get-LocalUser -SID $Sid -ErrorAction SilentlyContinue) {
      try { Remove-LocalUser -SID $Sid -ErrorAction Stop }
      catch {
        $problem = $_.Exception.Message
        # Still there: disable it. Its deny-logon rights stay as long as it may still be enabled.
        try { Disable-LocalUser -SID $Sid -ErrorAction Stop } catch { throw "not deleted ($problem) and not disabled ($($_.Exception.Message))" }
        throw "not deleted, disabled: $problem"
      }
    }
    # Gone: drop its rights from the LSA policy (no orphaned SID left there).
    try { Initialize-NativeApi; [OrdinodeNative]::RemoveAllRights($Sid) } catch { Write-AgentLog ("Break-glass account: removing its logon rights failed: " + $_.Exception.Message) }
    try { Get-CimInstance Win32_UserProfile -Filter ("SID = '{0}'" -f ($Sid -replace "'", '')) -ErrorAction Stop | Remove-CimInstance -ErrorAction Stop }
    catch { Write-AgentLog ("Break-glass profile not removed (still loaded?): " + $_.Exception.Message) }
  }
  Remove-ItemProperty -LiteralPath $SpecialAccountsPath -Name $UnlockAccountName -ErrorAction SilentlyContinue
}

# An OrdinodeUnlock account left behind by an interrupted lock (recognised by its description).
function Remove-StaleUnlockAccount {
  $old = Get-LocalUser -Name $UnlockAccountName -ErrorAction SilentlyContinue
  if ($old -and $old.Description -eq $UnlockAccountDescription) { Remove-UnlockAccount $old.SID.Value }
  elseif ($old) { throw "A local account named $UnlockAccountName exists and was not created by Ordinode." }
}

# ---- sessions (WTS API) ----

$NativeApiSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class OrdinodeSessions {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct WTS_SESSION_INFO { public int SessionId; public IntPtr WinStationName; public int State; }
  [DllImport("wtsapi32.dll", SetLastError = true, EntryPoint = "WTSEnumerateSessionsW")]
  static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);
  [DllImport("wtsapi32.dll", SetLastError = true, EntryPoint = "WTSQuerySessionInformationW")]
  static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);
  [DllImport("wtsapi32.dll")]
  static extern void WTSFreeMemory(IntPtr memory);
  [DllImport("wtsapi32.dll", SetLastError = true)]
  static extern bool WTSLogoffSession(IntPtr server, int sessionId, bool wait);
  [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSSendMessageW")]
  static extern bool WTSSendMessage(IntPtr server, int sessionId, string title, int titleBytes, string message, int messageBytes, int style, int timeout, out int response, bool wait);

  public class Session { public int Id; public string User; public string Domain; public int State; }

  static string Query(int id, int infoClass) {
    IntPtr buffer; int bytes;
    if (!WTSQuerySessionInformation(IntPtr.Zero, id, infoClass, out buffer, out bytes)) return "";
    try { return Marshal.PtrToStringUni(buffer) ?? ""; } finally { WTSFreeMemory(buffer); }
  }

  // Every session with a signed-in user (session 0 excluded).
  public static Session[] List() {
    IntPtr info; int count;
    var list = new List<Session>();
    if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out info, out count)) return list.ToArray();
    try {
      int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
      for (int i = 0; i < count; i++) {
        var s = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + i * size), typeof(WTS_SESSION_INFO));
        if (s.SessionId == 0) continue;
        string user = Query(s.SessionId, 5);   // WTSUserName
        if (String.IsNullOrEmpty(user)) continue;
        list.Add(new Session { Id = s.SessionId, User = user, Domain = Query(s.SessionId, 7), State = s.State });   // WTSDomainName
      }
    } finally { WTSFreeMemory(info); }
    return list.ToArray();
  }

  public static bool Logoff(int id) { return WTSLogoffSession(IntPtr.Zero, id, false); }

  // MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST; does not wait.
  public static void Message(int id, string title, string text, int timeoutSeconds) {
    int response;
    WTSSendMessage(IntPtr.Zero, id, title, title.Length * 2, text, text.Length * 2, 0x00000030 | 0x00010000 | 0x00040000, timeoutSeconds, out response, false);
  }
}

// Logon rights of the break-glass account (LSA policy).
public static class OrdinodeNative {
  [StructLayout(LayoutKind.Sequential)]
  struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [StructLayout(LayoutKind.Sequential)]
  struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public int Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
  [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attributes, int access, out IntPtr policy);
  [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, LSA_UNICODE_STRING[] rights, int count);
  [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, bool allRights, LSA_UNICODE_STRING[] rights, int count);
  [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
  [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
  const int PolicyAccess = 0x00000800 | 0x00000010 | 0x00000001;   // LOOKUP_NAMES | CREATE_ACCOUNT | VIEW_LOCAL_INFORMATION
  const uint StatusObjectNameNotFound = 0xC0000034;

  static IntPtr Open() {
    var attributes = new LSA_OBJECT_ATTRIBUTES();
    IntPtr policy;
    uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, PolicyAccess, out policy);
    if (status != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status));
    return policy;
  }

  static byte[] Sid(string sid) {
    var s = new SecurityIdentifier(sid);
    var bytes = new byte[s.BinaryLength];
    s.GetBinaryForm(bytes, 0);
    return bytes;
  }

  public static void AddRights(string sid, string[] rights) {
    var list = new LSA_UNICODE_STRING[rights.Length];
    for (int i = 0; i < rights.Length; i++) {
      list[i].Buffer = Marshal.StringToHGlobalUni(rights[i]);
      list[i].Length = (ushort)(rights[i].Length * 2);
      list[i].MaximumLength = (ushort)(rights[i].Length * 2 + 2);
    }
    IntPtr policy = Open();
    try {
      uint status = LsaAddAccountRights(policy, Sid(sid), list, list.Length);
      if (status != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status));
    } finally {
      LsaClose(policy);
      foreach (var r in list) Marshal.FreeHGlobal(r.Buffer);
    }
  }

  // Removes every right of the account and its LSA account object (no orphaned SID left in policy).
  public static void RemoveAllRights(string sid) {
    IntPtr policy = Open();
    try {
      uint status = LsaRemoveAccountRights(policy, Sid(sid), true, null, 0);
      if (status != 0 && status != StatusObjectNameNotFound) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status));
    } finally { LsaClose(policy); }
  }
}
'@

function Initialize-NativeApi {
  if ('OrdinodeNative' -as [type]) { return }
  if ([IO.File]::Exists($NativeApiDllPath) -and -not (Test-ReparsePoint $NativeApiDllPath)) {
    # Loaded from bytes: the file is not locked, so the installer can replace it at any time.
    try { [void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes($NativeApiDllPath)); if ('OrdinodeNative' -as [type]) { return } }
    catch { Write-AgentLog ("Native helpers: precompiled DLL not loaded, compiling: " + $_.Exception.Message) }
  }
  Add-Type -TypeDefinition $NativeApiSource
}

# Writes the precompiled helpers next to the agent (installer, elevated).
function Install-NativeApi {
  Get-ChildItem -LiteralPath $AgentProgramDirectory -Filter 'OrdinodeNative-*.dll' -ErrorAction SilentlyContinue | Remove-Item -Force
  Add-Type -TypeDefinition $NativeApiSource -OutputAssembly $NativeApiDllPath -OutputType Library
}

# Signed-in sessions as { Id, User, Domain, Sid } (Sid $null when it cannot be resolved).
function Get-InteractiveSessions {
  Initialize-NativeApi
  foreach ($s in [OrdinodeSessions]::List()) {
    $sid = $null
    try { $sid = (New-Object Security.Principal.NTAccount($s.Domain, $s.User)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
    [pscustomobject]@{ Id = [int]$s.Id; User = [string]$s.User; Domain = [string]$s.Domain; Sid = $sid }
  }
}

function Invoke-SessionLogoff([int]$Id) {
  Initialize-NativeApi
  if (-not [OrdinodeSessions]::Logoff($Id)) { Write-AgentLog "Lock: signing out session $Id failed" }
}

function Send-SessionMessage([int]$Id, [string]$Title, [string]$Text) {
  Initialize-NativeApi
  try { [OrdinodeSessions]::Message($Id, $Title, $Text, 30) } catch { }
}

function Wait-SessionsEnded([int[]]$Ids, [int]$Seconds) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $deadline) {
    $left = @(Get-InteractiveSessions | Where-Object { $_.Id -in $Ids })
    if (-not $left.Count) { return }
    Start-Sleep -Seconds 2
  }
}

# Sessions of $LockExemptRids (default: the built-in Administrator, RID 500) of THIS computer are never
# signed out: disabled by default and, where enabled (LAPS), IT's documented on-site break-glass.
# Domain / Entra accounts are never exempt (the domain must be this computer's name).
function Test-LockExemptSession($Session) {
  if (-not $Session.Sid -or $Session.Domain -ine $env:COMPUTERNAME) { return $false }
  if ($Session.Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-(\d+)$') { return $false }
  return [bool](@($LockExemptRids | ForEach-Object { [string]$_ }) -contains $Matches[1])
}

# ---- lock / unlock / enforce ----

function New-LockReport([string]$Id, [string]$Status) {
  return [pscustomobject]@{ id = $Id; status = $Status; unlocked_via = ''; break_glass = ''; error = ''; at = (Get-Date).ToUniversalTime().ToString('o') }
}

# Applies lock $Id. The previous legal notice is recorded before anything changes; when a lock
# replaces another one the ORIGINAL values are kept. A failure rolls everything back (reported
# "failed"); a break-glass failure does not stop the lock (reported break_glass "unavailable").
# Callers hold the lock mutex (Use-LockMutex).
function Enable-OrdinodeLock([string]$Id, [string]$Message, [Security.SecureString]$UnlockSecret) {
  $previous = Get-OrdinodeLockState
  $oldAccountSid = ''
  if ((Test-OrdinodeLocked $previous) -and $previous.Restore) {
    $restore = $previous.Restore
    $oldAccountSid = $previous.UnlockAccountSid
  } else {
    $restore = Get-LegalNotice
  }
  $state = [pscustomobject]@{ LockId = $Id; Status = 'locking'; Message = $Message; LockedAt = (Get-Date).ToUniversalTime().ToString('o')
    UnlockAccountSid = $oldAccountSid; BreakGlass = ''; Restore = $restore; PendingReport = $null }
  Save-OrdinodeLockState $state
  try {
    Set-LegalNotice $LockCaption $Message
    Register-LockEnforcerTask
  } catch {
    $problem = $_.Exception.Message
    Write-AgentLog "Lock $Id failed, rolling back: $problem"
    Disable-OrdinodeLock -Via '' -Status 'failed' -ErrorText $problem
    return
  }
  $problem = ''
  if ($oldAccountSid) {
    [void](Remove-UnlockAccountOrDefer $oldAccountSid)
    $state.UnlockAccountSid = ''
  }
  if ($UnlockSecret -and $UnlockSecret.Length -gt 0) {
    try { $state.UnlockAccountSid = New-UnlockAccount $UnlockSecret; $state.BreakGlass = 'ready' }
    catch { $state.BreakGlass = 'unavailable'; $problem = 'break-glass account: ' + $_.Exception.Message }
  } else {
    $state.BreakGlass = 'unavailable'; $problem = 'break-glass account: no unlock code received'
  }
  $state.Status = 'locked'
  $report = New-LockReport $Id 'locked'
  $report.break_glass = $state.BreakGlass
  $report.error = $problem
  $state.PendingReport = $report
  Save-OrdinodeLockState $state
  Write-AgentLog ("Locked ({0}); break-glass {1}" -f $Id, $state.BreakGlass)
  Invoke-LockEnforcement
}

# Restores normal sign-in: legal notice, break-glass account, then the task (last, so that a
# break-glass unlock running inside that task finishes first). -NoReport (uninstall, reinstall)
# forgets the lock; otherwise the result waits in the state until the server has it. An account that
# cannot be deleted is disabled and retried at the next checks. Callers hold the lock mutex.
function Disable-OrdinodeLock([string]$Via, [string]$Status = 'unlocked', [string]$ErrorText = '', [switch]$NoReport) {
  $state = Get-OrdinodeLockState
  $problems = @()
  if ($ErrorText) { $problems += $ErrorText }
  if ($state -and $state.Restore) {
    try { Restore-LegalNotice $state.Restore } catch { $problems += 'legal notice: ' + $_.Exception.Message }
  }
  if ($state -and $state.UnlockAccountSid) {
    if (-not (Remove-UnlockAccountOrDefer $state.UnlockAccountSid)) { $problems += 'break-glass account not deleted yet (disabled, retried)' }
  }
  if ($state) {
    if ($NoReport) {
      Remove-OrdinodeLockState
    } else {
      $report = New-LockReport $state.LockId $Status
      if ($Status -eq 'unlocked') { $report.unlocked_via = $Via }
      $report.error = ($problems -join '; ')
      $state.Status = 'unlocked'; $state.Restore = $null; $state.UnlockAccountSid = ''; $state.PendingReport = $report
      Save-OrdinodeLockState $state
    }
    Write-AgentLog ("Unlocked ({0}, {1}){2}" -f $state.LockId, $(if ($Via) { $Via } else { $Status }), $(if ($problems) { ': ' + ($problems -join '; ') } else { '' }))
  }
  try { Unregister-LockEnforcerTask } catch { Write-AgentLog ("Unlock: removing the lock task failed: " + $_.Exception.Message) }
}

# Signs out every session while locked; a sign-in with the break-glass account unlocks instead.
# Runs at sign-in (task "Ordinode Lock") and at every agent check, also offline. Callers hold the
# lock mutex, so the state read here is current (an unlock that just finished is seen).
function Invoke-LockEnforcement {
  $state = Get-OrdinodeLockState
  if (-not (Test-OrdinodeLocked $state)) {
    if (Test-LockEnforcerTask) { Unregister-LockEnforcerTask }   # left behind: never block sign-in without a lock
    return
  }
  $sessions = @(Get-InteractiveSessions)
  if ($state.UnlockAccountSid) {
    $glass = @($sessions | Where-Object { $_.Sid -and $_.Sid -eq $state.UnlockAccountSid })
    if ($glass.Count) {
      Write-AgentLog "Break-glass sign-in: unlocking ($($state.LockId))"
      foreach ($s in $glass) { Invoke-SessionLogoff $s.Id }
      Wait-SessionsEnded @($glass | ForEach-Object { $_.Id }) 30
      Disable-OrdinodeLock -Via 'break_glass'
      return
    }
  }
  # Group Policy may rewrite the legal notice, and an administrator may have deleted the task.
  try {
    $now = Get-LegalNotice
    if ([string]$now.text.value -ne $state.Message -or [string]$now.caption.value -ne $LockCaption) { Set-LegalNotice $LockCaption $state.Message }
  } catch { Write-AgentLog ("Lock: legal notice: " + $_.Exception.Message) }
  try { if (-not (Test-LockEnforcerTask)) { Register-LockEnforcerTask } } catch { Write-AgentLog ("Lock: task: " + $_.Exception.Message) }
  $targets = @($sessions | Where-Object { -not (Test-LockExemptSession $_) })
  if (-not $targets.Count) { return }
  foreach ($s in $targets) { Send-SessionMessage $s.Id $LockCaption $state.Message }
  Start-Sleep -Seconds 3
  foreach ($s in $targets) {
    Invoke-SessionLogoff $s.Id
    Write-AgentLog ("Lock: signed out session {0} ({1}\{2})" -f $s.Id, $s.Domain, $s.User)
  }
}

# Applies one instruction from GET /agent/v1/lock. Returns a report to send right away (an unlock
# of a lock this computer does not apply), or $null; lasting results go to the state. The unlock
# code comes separately as a SecureString (ConvertFrom-UnlockCode). Callers hold the lock mutex.
function Invoke-LockInstruction($Instruction, [Security.SecureString]$UnlockSecret) {
  $action = [string]$Instruction.action
  $id = [string]$Instruction.id
  $state = Get-OrdinodeLockState
  if ($action -notin @('lock', 'unlock')) {
    if (Test-OrdinodeLocked $state) { Invoke-LockEnforcement }
    return $null
  }
  if ($id -notmatch $LockIdPattern) { throw "malformed lock id from the server" }
  if ($action -eq 'lock') {
    if ($state -and $state.LockId -eq $id) {
      if ($state.Status -eq 'locked') { Invoke-LockEnforcement; return $null }
      # Unlocked locally (break-glass) and not reported yet: a lock is never applied twice.
      if ($state.Status -eq 'unlocked') { return $null }
    }
    Enable-OrdinodeLock $id (ConvertTo-LockMessage $Instruction.message) $UnlockSecret
    return $null
  }
  if ((Test-OrdinodeLocked $state) -and $state.LockId -eq $id) {
    Disable-OrdinodeLock -Via 'console'
    return $null
  }
  if ($state -and $state.LockId -eq $id -and $state.PendingReport) { return $null }   # reported soon
  $report = New-LockReport $id 'unlocked'
  $report.unlocked_via = 'console'
  return $report
}

function Send-LockResult($Report, $Certificate) {
  $body = [ordered]@{ status = [string]$Report.status; at = [string]$Report.at }
  if ($Report.unlocked_via) { $body.unlocked_via = [string]$Report.unlocked_via }
  if ($Report.break_glass) { $body.break_glass = [string]$Report.break_glass }
  if ($Report.error) { $body.error = [string]$Report.error }
  [void](Invoke-Ordinode 'Post' ("/lock/{0}/result" -f $Report.id) $body $Certificate)
}

# Sends the stored result, if any; forgets an unlocked state once the server has it. A result the
# server refuses (4xx other than 401/429) is dropped instead of retried forever. The request runs
# without the mutex; the state is only cleared if it still holds the same report afterwards.
function Send-PendingLockReport($Certificate) {
  $report = Use-LockMutex { $st = Get-OrdinodeLockState; if ($st -and $st.PendingReport) { $st.PendingReport } }
  if (-not $report) { return }
  try {
    Send-LockResult $report $Certificate
  } catch {
    $code = Get-StatusCode $_
    if ($code -lt 400 -or $code -ge 500 -or $code -in @(401, 429)) {
      Write-AgentLog ("Lock: reporting failed, will retry: " + $_.Exception.Message)
      return
    }
    Write-AgentLog "Lock: the server refused the report ($code); dropping it"
  }
  Use-LockMutex {
    $state = Get-OrdinodeLockState
    if (-not $state -or -not $state.PendingReport) { return }
    $p = $state.PendingReport
    if ($p.id -ne $report.id -or $p.status -ne $report.status -or $p.at -ne $report.at) { return }   # changed meanwhile: send that next
    $state.PendingReport = $null
    if ($state.Status -eq 'unlocked') { Remove-OrdinodeLockState } else { Save-OrdinodeLockState $state }
  }
}

function Set-LockStateField($State, [string]$Name, $Value) {
  $State | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
}

# A stored time ("o" format string, or a DateTime after a JSON round trip) as UTC; $null if unusable.
function ConvertTo-UtcDate($Value) {
  if ($Value -is [DateTime]) {
    if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
    return $Value.ToUniversalTime()
  }
  if (-not $Value) { return $null }
  try { return [DateTime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return $null }
}

# Counts a 401 from the server while locked; after $LockRelease401Days of nothing but such 401s (at
# least $LockRelease401MinCount of them) the lock is released locally: the agent was revoked or its
# device deleted, so no console unlock can ever arrive. A 401 counts only when
#   - the server says why and it is final: "agent_revoked" or "agent_unknown" (the server accepts an
#     expired agent certificate on the lock routes, so an old certificate never causes these);
#   - it carries the server's Date header: elapsed time is measured with the server's clock, never
#     with this computer's (moving the local clock forward does not speed the release up);
#   - this agent's certificate was not expired at that server time.
# Callers hold the lock mutex.
function Register-LockUnauthorized([string]$Reason, $ServerDate, $CertificateNotAfter) {
  $state = Get-OrdinodeLockState
  if (-not (Test-OrdinodeLocked $state) -or $LockRelease401Days -le 0) { return }
  if ($Reason -notin @('agent_revoked', 'agent_unknown')) { Write-AgentLog "Lock: 401 ($Reason) not counted toward self-release"; return }
  if (-not $ServerDate) { Write-AgentLog 'Lock: 401 without a server date not counted toward self-release'; return }
  $now = ([DateTime]$ServerDate).ToUniversalTime()
  if ($CertificateNotAfter -and ([DateTime]$CertificateNotAfter).ToUniversalTime() -lt $now) {
    Write-AgentLog 'Lock: 401 with an expired agent certificate not counted toward self-release'
    return
  }
  $since = ConvertTo-UtcDate $state.Unauthorized401Since
  $count = 0
  [void][int]::TryParse([string]$state.Unauthorized401Count, [ref]$count)
  if (-not $since -or $since -gt $now) { $since = $now; $count = 0 }
  $count++
  if (($now - $since).TotalDays -ge $LockRelease401Days -and $count -ge $LockRelease401MinCount) {
    Write-AgentLog ("Lock {0}: refused by the server ({1}) for {2:N0} days by the server's clock ({3} checks): releasing the lock on this computer" -f $state.LockId, $Reason, ($now - $since).TotalDays, $count)
    Disable-OrdinodeLock -Via 'local' -NoReport
    return
  }
  Set-LockStateField $state 'Unauthorized401Since' $since.ToString('o')
  Set-LockStateField $state 'Unauthorized401Count' ([string]$count)
  Save-OrdinodeLockState $state
}

# Any answer from the server ends a 401 streak. Callers hold the lock mutex.
function Clear-LockUnauthorized {
  $state = Get-OrdinodeLockState
  if (-not $state -or -not $state.PSObject.Properties['Unauthorized401Since'] -or -not $state.Unauthorized401Since) { return }
  Set-LockStateField $state 'Unauthorized401Since' ''
  Set-LockStateField $state 'Unauthorized401Count' ''
  Save-OrdinodeLockState $state
}

# The unlock code as a SecureString, built character by character: no cmdlet ever receives the code
# as a parameter (module logging, event 4103, records cmdlet parameters). Removes it from the
# instruction object. $null when absent or malformed.
function ConvertFrom-UnlockCode($Instruction) {
  if (-not $Instruction -or -not $Instruction.PSObject.Properties['unlock_code']) { return $null }
  $plain = [string]$Instruction.unlock_code
  $Instruction.PSObject.Properties.Remove('unlock_code')
  if ($plain -cnotmatch $UnlockCodePattern) { return $null }
  $secret = New-Object Security.SecureString
  foreach ($ch in $plain.ToCharArray()) { $secret.AppendChar($ch) }
  $plain = $null
  $secret.MakeReadOnly()
  return $secret
}

# One lock check: report, ask, apply, report. Offline or on errors the current lock is still enforced.
function Invoke-OrdinodeLockCheck($Certificate) {
  $script:LockChecked = $true
  Send-PendingLockReport $Certificate
  $state = Get-OrdinodeLockState
  $applied = ''
  if (Test-OrdinodeLocked $state) { $applied = $state.LockId }
  try {
    $instruction = Invoke-Ordinode 'Get' ('/lock?applied=' + [uri]::EscapeDataString($applied)) $null $Certificate
  } catch {
    $code = Get-StatusCode $_
    $reason = Get-ErrorReason $_
    $serverDate = Get-ResponseDate $_
    if ($code -notin @(404, 501)) { Write-AgentLog ("Lock check failed: " + $_.Exception.Message) }
    $notAfter = $null
    if ($Certificate -and $Certificate.PSObject.Properties['NotAfter']) { $notAfter = $Certificate.NotAfter }
    Use-LockMutex {
      Invoke-PendingAccountCleanup
      if ($code -eq 401) { Register-LockUnauthorized $reason $serverDate $notAfter }
      Invoke-LockEnforcement
    }
    return
  }
  Use-LockMutex { Clear-LockUnauthorized }
  $secret = ConvertFrom-UnlockCode $instruction
  $now = @(Use-LockMutex { Invoke-PendingAccountCleanup; Invoke-LockInstruction $instruction $secret }) |
    Where-Object { $_ -and $_.PSObject.Properties['status'] } | Select-Object -Last 1
  if ($now) {
    try { Send-LockResult $now $Certificate } catch { Write-AgentLog ("Lock: reporting failed: " + $_.Exception.Message) }
  }
  Send-PendingLockReport $Certificate
}

# --- Popups -------------------------------------------------------------------------------------
# A popup is shown by a one-time scheduled task "Ordinode Popup <id>" for the Users group (it runs in
# the signed-in user's session, as the user) that starts Show-OrdinodePopup.ps1 from Program Files.
# The message goes in the task's arguments (Base64 JSON) and the answer comes back as the task's
# exit code, so the agent never shares a file with the user.
$PopupTaskPrefix = 'Ordinode Popup '
$PopupScript = Join-Path (Join-Path $env:ProgramFiles 'Ordinode') 'Show-OrdinodePopup.ps1'

function Test-UserSignedIn {
  try { return [bool](Get-CimInstance Win32_ComputerSystem).UserName } catch { return $false }
}

function Send-PopupAnswer([string]$Id, [string]$Action, $Certificate) {
  $body = [ordered]@{ action_id = [guid]::NewGuid().ToString(); action = $Action }
  try { [void](Invoke-Ordinode 'Post' "/notifications/$Id/actions" $body $Certificate) }
  catch { Write-AgentLog ("Popup {0}: reporting the answer failed: {1}" -f $Id, $_.Exception.Message) }
}

# Reports finished popups (exit code 10/11/12) and removes their tasks.
function Complete-OrdinodePopups($Certificate) {
  foreach ($task in @(Get-ScheduledTask -TaskName ($PopupTaskPrefix + '*') -ErrorAction SilentlyContinue)) {
    $id = $task.TaskName.Substring($PopupTaskPrefix.Length)
    $info = Get-ScheduledTaskInfo -TaskName $task.TaskName
    $created = $null
    try { $created = [DateTime]::Parse($task.Description.Split('|')[1], [Globalization.CultureInfo]::InvariantCulture).ToUniversalTime() } catch { }
    $old = $created -and ((Get-Date).ToUniversalTime() - $created).TotalHours -gt 3
    if ($task.State -eq 'Running' -and -not $old) { continue }
    $result = [int]$info.LastTaskResult
    if (-not $info.LastRunTime -or $info.LastRunTime.Year -lt 2000) {
      if (-not $old) { continue }  # not started yet (nobody signed in): wait
    }
    $action = switch ($result) { 10 { $task.Description.Split('|')[0] } default { 'defer' } }
    if ($action -notin @('dismiss', 'details', 'restart')) { $action = 'defer' }
    Write-AgentLog ("Popup {0}: result {1} -> {2}" -f $id, $result, $action)
    if ($id -match '^[A-Za-z0-9_-]{1,100}$') { Send-PopupAnswer $id $action $Certificate }
    Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false -ErrorAction SilentlyContinue
  }
}

function Invoke-OrdinodePopups {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Assert-AgentDataDirectory
  $script:Settings = Read-AgentSettings
  foreach ($name in 'cert_thumbprint', 'pin_server_ca', 'allow_http') {
    if (-not ($script:Settings.PSObject.Properties.Name -contains $name)) { $script:Settings | Add-Member -NotePropertyName $name -NotePropertyValue $null }
  }
  Enable-ServerCAPinning
  $certificate = Get-AgentCertificate
  if (-not $certificate) { return }  # not enrolled yet
  $certificate = Update-ExpiringAgentCertificate $certificate
  try { Invoke-OrdinodeLockCheck $certificate } catch { Write-AgentLog ("Lock: " + $_.Exception.Message) }
  Complete-OrdinodePopups $certificate
  if (-not (Test-Path -LiteralPath $PopupScript)) { return }
  if (-not (Test-UserSignedIn)) { return }  # popups stay queued until someone signs in
  $list = Invoke-Ordinode 'Get' '/notifications' $null $certificate
  foreach ($n in @($list.items)) {
    $id = [string]$n.id
    if ($id -notmatch '^[A-Za-z0-9_-]{1,100}$') { continue }
    try { [void](Invoke-Ordinode 'Post' "/notifications/$id/ack" @{} $certificate) }
    catch { Write-AgentLog ("Popup {0}: ack failed: {1}" -f $id, $_.Exception.Message); continue }
    $appearance = $n.appearance
    $primaryAction = if ($n.primary_action) { [string]$n.primary_action } else { 'ok' }
    $data = [ordered]@{
      title = [string]$n.title; body = [string]$n.body; action = $primaryAction; url = [string]$n.url
      button = if ($n.button) { [string]$n.button } elseif ($appearance.primary_label) { [string]$appearance.primary_label } else { 'OK' }
      later = if ($appearance.secondary_label) { [string]$appearance.secondary_label } else { 'Later' }
      app = [string]$appearance.app_name; accent = [string]$appearance.accent_color; wait = 3600
      position = [string]$n.position
    }
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Compress)))
    $recorded = switch ($primaryAction) { 'url' { 'details' } 'restart' { 'restart' } default { 'dismiss' } }
    $taskAction = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PopupScript`" -Data $b64"
    $users = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew
    $description = $recorded + '|' + (Get-Date).ToUniversalTime().ToString('o')
    Register-ScheduledTask -TaskName ($PopupTaskPrefix + $id) -Action $taskAction -Principal $users -Settings $settings -Description $description -Force | Out-Null
    Start-ScheduledTask -TaskName ($PopupTaskPrefix + $id)
    Write-AgentLog ("Popup {0} shown: {1}" -f $id, $data.title)
  }
}

if ($NoRun) { return }
if ($EnforceLock) {
  try { Use-LockMutex -Force { Invoke-LockEnforcement } } catch { Write-AgentLog ("Lock enforcement: " + $_.Exception.Message); exit 1 }
  return
}
if ($Popups) {
  $failed = $false
  try { Invoke-OrdinodePopups } catch { Write-AgentLog ("Popups: " + $_.Exception.Message); $failed = $true }
  # Not enrolled, settings unreadable, ...: a lock is still enforced.
  if (-not $script:LockChecked) { try { Use-LockMutex { Invoke-LockEnforcement } } catch { Write-AgentLog ("Lock enforcement: " + $_.Exception.Message) } }
  if ($failed) { exit 1 }
  return
}
if ($Inventory) { Get-OrdinodeInventory | ConvertTo-Json -Depth 6; return }
try {
  Invoke-OrdinodeCycle
} catch {
  Write-AgentLog ("Error: " + $_.Exception.Message)
  if (-not $script:LockChecked) { try { Use-LockMutex { Invoke-LockEnforcement } } catch { Write-AgentLog ("Lock enforcement: " + $_.Exception.Message) } }
  exit 1
}
