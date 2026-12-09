<#
.SYNOPSIS
  Ordinode Agent for Windows: reports device and app inventory to Ordinode and installs catalog app
  updates (patch jobs) that Ordinode asks for.

.DESCRIPTION
  Runs as SYSTEM from the "Ordinode Agent" scheduled task (see Install-OrdinodeAgent.ps1).

  Identity (no shared secrets): on first run the agent creates an RSA 2048 key inside the
  LocalMachine key store with CertEnroll (Software KSP, not exportable), sends the PKCS#10 CSR with
  the short-lived enrollment token (or the MDM install ticket "ticket:...") to POST /agent/v1/enroll,
  and installs the client certificate issued by Ordinode's CA on that key in Cert:\LocalMachine\My.
  Every other call (heartbeat, inventory) authenticates with that certificate (mutual TLS,
  Invoke-RestMethod -Certificate). The token is deleted once enrollment succeeded. The agent renews
  its certificate when the server asks.

  Each run sends a heartbeat and the inventory (OS version and build, installed apps, installed
  updates, BitLocker, signed-in user). Then it works through its app patch jobs, if the server has
  app patching on (MDM_APP_PATCHING): it updates an already-installed catalog app (Chrome, Firefox,
  Zoom...) with the vendor's signed installer, downloaded over HTTPS from a host built into this
  script, after checking the Authenticode signer (and the SHA-256 when the vendor publishes one). See
  "App patching" below. Apart from that it never installs, removes or changes anything.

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
  # Popups mode (the "Ordinode Agent Popups" task, every 2 minutes): show waiting popups from the
  # console to the signed-in user and report their answers. Nothing else.
  [switch]$Popups,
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

function Send-OrdinodeReport($Snapshot) {
  $certificate = Get-AgentCertificate
  if (-not $certificate) { throw 'The agent certificate is missing from Cert:\LocalMachine\My.' }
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
  foreach ($name in 'agent_id', 'device_id', 'cert_thumbprint', 'unauthorized_at', 'force_enroll', 'pin_server_ca', 'allow_http', 'patching_disabled') {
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
  # App patch jobs (after the report, so the server has fresh inventory). A failure here never
  # fails the run.
  try {
    $certificate = Get-AgentCertificate
    if ($certificate -and (Invoke-OrdinodePatches $certificate)) {
      $fresh = Get-OrdinodeInventory
      [void](Invoke-Ordinode 'Post' '/inventory' ([ordered]@{ captured_at = $fresh.captured_at; os = $fresh.os; software = $fresh.software }) $certificate)
      Write-AgentLog 'Sent the inventory after app updates'
    }
  } catch { Write-AgentLog ("Patch jobs: " + $_.Exception.Message) }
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
  foreach ($name in 'cert_thumbprint', 'pin_server_ca', 'allow_http', 'patching_disabled') {
    if (-not ($script:Settings.PSObject.Properties.Name -contains $name)) { $script:Settings | Add-Member -NotePropertyName $name -NotePropertyValue $null }
  }
  Enable-ServerCAPinning
  $certificate = Get-AgentCertificate
  if (-not $certificate) { return }  # not enrolled yet
  Complete-OrdinodePopups $certificate
  Start-PatchRunIfWaiting $certificate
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

# --- App patching ----------------------------------------------------------------------------------
# Ordinode patch jobs update one catalog app (Chrome, Firefox, Zoom...) to the vendor's latest version.
# The server says which app (its catalog ID) and version; this agent decides everything else from its
# own $PatchRules (below): installer, arguments, signer, detection, download URL pattern and hosts.
#   - it downloads only over HTTPS from the hosts in $PatchAllowedHosts (built into this script, so a
#     server cannot point it anywhere else; every redirect is checked too), at most max_bytes, into
#     C:\ProgramData\Ordinode\patches\<job> (SYSTEM and Administrators only);
#   - it checks the SHA-256 when the vendor publishes one, and ALWAYS the Authenticode signature: it
#     must be Valid (trusted chain, WinVerifyTrust) and the signer's name must be one the catalog names;
#   - it runs only msiexec /i <file> /qn /norestart (+ MSI properties like ALLUSERS=1) or the signed
#     .exe with silent switches like /VERYSILENT: nothing else, no scripts, no paths, no shell;
#   - it patches only a machine-wide copy that is already installed and older than the target, and
#     checks the installed version afterwards.
# When the app is running and the catalog says it must close, the signed-in user is asked first (the
# popup runs as the user and closes the app politely when they agree); in policy mode they can postpone
# a few times until the deadline. Turn app patching off on a PC: settings.patching_disabled = true
# (Install-OrdinodeAgent.ps1 -DisablePatching).
$PatchAllowedHosts = @(
  'cdn.zoom.us', 'dl.google.com', 'download-installer.cdn.mozilla.net', 'downloads.slack-edge.com',
  'github.com', 'msedge.sf.dl.delivery.mp.microsoft.com', 'objects.githubusercontent.com',
  'release-assets.githubusercontent.com', 'the.earth.li', 'vscode.download.prss.microsoft.com', 'zoom.us'
)
# This agent's own rules per catalog app (a copy of the safety fields of the server's catalog.json;
# agents/patch_test.go keeps them equal). The installer type and arguments, the signer names, the
# detection patterns, the download URL pattern and hosts and whether a SHA-256 is required come from
# HERE, never from the server: a server (compromised or not) can only choose one of these apps and a
# version newer than the installed one. An app that is not listed is refused (bad_job): new catalog
# apps need an agent update. "url" is an anchored regex; {version} stands for the target version.
$PatchRulesJson = @'
{
  "google-chrome-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Google LLC"],"display_name":"^Google Chrome$","publisher":"^Google LLC$","arch":["x64"],"processes":["chrome"],"close":"never","url":"^https://dl\\.google\\.com/dl/chrome/install/googlechromestandaloneenterprise64\\.msi$","hosts":["dl.google.com"],"sha256":false,"max_mb":1024},
  "microsoft-edge-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Microsoft Corporation"],"display_name":"^Microsoft Edge$","publisher":"^Microsoft Corporation$","arch":["x64"],"processes":["msedge"],"close":"never","msi_version":"chromium_build","url":"^https://msedge\\.sf\\.dl\\.delivery\\.mp\\.microsoft\\.com/filestreamingservice/files/[A-Za-z0-9-]+/MicrosoftEdgeEnterpriseX64\\.msi$","hosts":["msedge.sf.dl.delivery.mp.microsoft.com"],"sha256":true,"max_mb":1024},
  "mozilla-firefox-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Mozilla Corporation"],"display_name":"^Mozilla Firefox( \\(.*\\))?$","publisher":"^Mozilla$","arch":["x64"],"processes":["firefox"],"close":"prompt","url":"^https://download-installer\\.cdn\\.mozilla\\.net/pub/firefox/releases/{version}/win64/en-US/Firefox%20Setup%20{version}\\.msi$","hosts":["download-installer.cdn.mozilla.net"],"sha256":false,"max_mb":1024},
  "mozilla-firefox-esr-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Mozilla Corporation"],"display_name":"^Mozilla Firefox ESR( \\(.*\\))?$","publisher":"^Mozilla$","arch":["x64"],"processes":["firefox"],"close":"prompt","url":"^https://download-installer\\.cdn\\.mozilla\\.net/pub/firefox/releases/{version}esr/win64/en-US/Firefox%20Setup%20{version}esr\\.msi$","hosts":["download-installer.cdn.mozilla.net"],"sha256":false,"max_mb":1024},
  "zoom-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Zoom Video Communications, Inc."],"display_name":"^Zoom( Workplace)?( ?\\(64-?bit\\))?$","publisher":"^Zoom Video Communications, Inc\\.$","arch":["x64"],"processes":["Zoom"],"close":"prompt","url":"^https://zoom\\.us/client/latest/ZoomInstallerFull\\.msi\\?archType=x64$","hosts":["zoom.us","cdn.zoom.us"],"sha256":false,"max_mb":1024},
  "vscode-win": {"installer":"exe","args":["/VERYSILENT","/NORESTART","/SUPPRESSMSGBOXES","/SP-"],"msi_properties":[],"success_codes":[],"signers":["Microsoft Corporation"],"display_name":"^Microsoft Visual Studio Code$","publisher":"^Microsoft Corporation$","arch":["x64"],"processes":["Code"],"close":"prompt","url":"^https://vscode\\.download\\.prss\\.microsoft\\.com/dbazure/download/stable/[0-9a-f]{40}/VSCodeSetup-x64-{version}\\.exe$","hosts":["vscode.download.prss.microsoft.com"],"sha256":true,"max_mb":1024},
  "git-win": {"installer":"exe","args":["/VERYSILENT","/NORESTART","/NOCANCEL","/SP-","/SUPPRESSMSGBOXES"],"msi_properties":[],"success_codes":[],"signers":["Johannes Schindelin"],"display_name":"^Git( version [0-9.]+)?$","publisher":"^The Git Development Community$","arch":["x64"],"processes":["git-bash","git-gui"],"close":"never","url":"^https://github\\.com/git-for-windows/git/releases/download/v{version}\\.windows\\.[0-9]+/Git-{version}(\\.[0-9]+)?-64-bit\\.exe$","hosts":["github.com","objects.githubusercontent.com","release-assets.githubusercontent.com"],"sha256":true,"max_mb":1024},
  "putty-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Simon Tatham"],"display_name":"^PuTTY release [0-9.]+ \\(64-bit\\)$","publisher":"^Simon Tatham$","arch":["x64"],"processes":["putty","pageant"],"close":"prompt","url":"^https://the\\.earth\\.li/~sgtatham/putty/{version}/w64/putty-64bit-{version}-installer\\.msi$","hosts":["the.earth.li"],"sha256":false,"max_mb":1024},
  "temurin-21-win": {"installer":"msi","args":[],"msi_properties":[],"success_codes":[],"signers":["Eclipse.org Foundation, Inc."],"display_name":"^Eclipse Temurin JDK with Hotspot 21\\.","publisher":"^Eclipse Adoptium$","arch":["x64"],"processes":[],"close":"never","url":"^https://github\\.com/adoptium/temurin21-binaries/releases/download/jdk-21\\.[0-9.]+%2B[0-9]+/OpenJDK21U-jdk_x64_windows_hotspot_21\\.[0-9._]+\\.msi$","hosts":["github.com","objects.githubusercontent.com","release-assets.githubusercontent.com"],"sha256":true,"max_mb":1024}
}
'@
$PatchRules = $PatchRulesJson | ConvertFrom-Json
$PatchDirectory = Join-Path $DataDirectory 'patches'
$PatchPromptPrefix = 'Ordinode Patch Prompt '
$PatchMaxJobsPerRun = 5
$PatchInstallTimeoutMinutes = 30
$PatchIdPattern = '^[A-Za-z0-9_-]{1,100}\z'
$PatchArgPattern = '^[/-][A-Za-z][A-Za-z0-9_-]{0,40}(=[A-Za-z0-9_.,-]{1,60})?$'
$PatchMsiPropPattern = '^[A-Z][A-Z0-9_]{1,40}=[A-Za-z0-9_.-]{0,60}$'
$PatchVersionPattern = '^[0-9][0-9A-Za-z.+_-]{0,63}\z'
$PatchProcessPattern = '^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,60}$'

# A patch failure with a code for the server (download_failed, signature_invalid, ...).
function Stop-Patch([string]$Code, [string]$Message) {
  $e = New-Object System.Exception($Message)
  $e.Data['patch_code'] = $Code
  throw $e
}

function Get-PatchErrorCode($ErrorRecord) {
  $code = $ErrorRecord.Exception.Data['patch_code']
  if ($code) { return [string]$code }
  return 'agent_error'
}

# Compares dotted versions numerically ("131.0.6778.140" vs "131.0.6778.85"): -1, 0, 1.
function Compare-PatchVersion([string]$A, [string]$B) {
  $x = @($A -split '[^0-9]+' | Where-Object { $_ -ne '' })
  $y = @($B -split '[^0-9]+' | Where-Object { $_ -ne '' })
  $n = [Math]::Max($x.Count, $y.Count)
  for ($i = 0; $i -lt $n; $i++) {
    $p = [decimal]0; $q = [decimal]0
    if ($i -lt $x.Count) { $p = [decimal]$x[$i] }
    if ($i -lt $y.Count) { $q = [decimal]$y[$i] }
    if ($p -lt $q) { return -1 }
    if ($p -gt $q) { return 1 }
  }
  return 0
}

# Checks a job against this agent's own rules ($PatchRules) and replaces every field that decides
# what runs (installer, arguments, signer, detection, processes, download hosts) with the rule's
# value. Throws bad_job.
function Assert-PatchJob($Job) {
  $appId = [string]$Job.app_id
  if ($appId -cnotmatch '^[a-z0-9][a-z0-9-]{1,62}\z' -or -not $PatchRules.PSObject.Properties[$appId]) {
    Stop-Patch 'bad_job' "This agent has no rules for the app '$appId' (a newer agent may be needed)"
  }
  $rule = $PatchRules.PSObject.Properties[$appId].Value
  $problems = New-Object System.Collections.Generic.List[string]
  if ([string]$Job.id -notmatch $PatchIdPattern) { $problems.Add('id') }
  if ([string]$Job.target_version -notmatch $PatchVersionPattern) { $problems.Add('target_version') }
  if ($Job.sha256 -and [string]$Job.sha256 -notmatch '^[0-9a-f]{64}\z') { $problems.Add('sha256') }
  if ($rule.sha256 -and -not $Job.sha256) { $problems.Add('sha256 (the vendor hash is required for this app)') }
  $limit = [long]$rule.max_mb * 1MB
  if (-not ($Job.max_bytes -as [long]) -or [long]$Job.max_bytes -le 0 -or [long]$Job.max_bytes -gt $limit) { $problems.Add('max_bytes') }
  if (-not (Test-PatchUrl ([string]$Job.download_url) $rule ([string]$Job.target_version))) { $problems.Add('download_url (not this app''s download)') }
  if ([string]$Job.installer.type -ne [string]$rule.installer -or [string]$Job.close -ne [string]$rule.close) {
    Write-AgentLog ("Patch {0}: the server's installer / close fields differ from this agent's rules for {1}; using the agent's" -f $Job.id, $appId)
  }
  # The agent's rules decide what runs, whatever the job says.
  $fields = [ordered]@{
    installer = [pscustomobject]@{ type = [string]$rule.installer; args = @($rule.args); msi_properties = @($rule.msi_properties); success_codes = @($rule.success_codes) }
    signer_subjects = @($rule.signers); display_name = [string]$rule.display_name; publisher = [string]$rule.publisher
    arch = @($rule.arch); processes = @($rule.processes); close = [string]$rule.close; download_hosts = @($rule.hosts)
    version_check = (Test-PatchUrlNeedsVersionCheck $rule); msi_version = [string]$rule.msi_version
  }
  foreach ($k in $fields.Keys) { $Job | Add-Member -NotePropertyName $k -NotePropertyValue $fields[$k] -Force }
  # The rules themselves are checked too (defence in depth: a bad edit of this file).
  if ($Job.installer.type -notin @('msi', 'exe')) { $problems.Add('installer type') }
  foreach ($a in @($Job.installer.args)) { if ($null -ne $a -and [string]$a -cnotmatch $PatchArgPattern) { $problems.Add("argument $a") } }
  foreach ($p in @($Job.installer.msi_properties)) { if ($null -ne $p -and [string]$p -cnotmatch $PatchMsiPropPattern) { $problems.Add("msi property $p") } }
  if ($Job.installer.type -eq 'exe' -and @($Job.installer.args | Where-Object { $_ }).Count -eq 0) { $problems.Add('silent arguments') }
  if (@($Job.signer_subjects | Where-Object { $_ }).Count -eq 0) { $problems.Add('signer') }
  if (-not $Job.display_name) { $problems.Add('display_name') }
  foreach ($p in @($Job.processes)) { if ($null -ne $p -and [string]$p -notmatch $PatchProcessPattern) { $problems.Add("process $p") } }
  if ($problems.Count -gt 0) { Stop-Patch 'bad_job' ('The job breaks the agent rules: ' + ($problems -join ', ')) }
}

# Whether $Url is a download of the rule's app for $Version: the rule's anchored pattern (with the
# version in it where the vendor puts it in the URL, so no older build) and one of its hosts.
function Test-PatchUrl([string]$Url, $Rule, [string]$Version) {
  if ($Url -match '\s' -or $Version -notmatch $PatchVersionPattern) { return $false }
  $pattern = ([string]$Rule.url).Replace('{version}', [regex]::Escape($Version))
  if ($Url -cnotmatch $pattern) { return $false }
  try { $uri = [Uri]$Url } catch { return $false }
  return (Test-PatchHost $uri @($Rule.hosts))
}

# https, default port, no user info, a host built into this agent (and, when given, one of $Hosts).
function Test-PatchHost([Uri]$Uri, [string[]]$Hosts) {
  if (-not ($Uri.IsAbsoluteUri -and $Uri.Scheme -eq 'https' -and $Uri.IsDefaultPort -and -not $Uri.UserInfo)) { return $false }
  $h = $Uri.Host.ToLowerInvariant()
  if ($PatchAllowedHosts -notcontains $h) { return $false }
  return (-not $Hosts -or $Hosts.Count -eq 0 -or $Hosts -contains $h)
}

# Whether the rule's URL pattern lets the server pick one of several files WITHOUT the version in
# the URL (Edge's per-build folder, Temurin's release path): then the installer's own version must be
# read and checked before it runs (Assert-PatchInstallerVersion). A fixed URL (the vendor's single
# "latest" file: Chrome, Zoom) or a URL with {version} in it cannot be pointed at an older build.
function Test-PatchUrlNeedsVersionCheck($Rule) {
  $u = [string]$Rule.url
  if ($u.Contains('{version}')) { return $false }
  $plain = ($u -replace '\\.', '').TrimStart('^').TrimEnd('$')
  return [bool]($plain -match '[\[\(\*\+\?\|]|\{[0-9]')
}

# The version inside the verified installer: an MSI's ProductVersion (Windows Installer database,
# opened read-only) or an exe's product / file version. '' when it cannot be read.
function Get-PatchInstallerVersion($Job, [string]$Path) {
  if ($Job.installer.type -eq 'msi') {
    $wi = $null; $db = $null; $view = $null; $rec = $null
    try {
      $wi = New-Object -ComObject WindowsInstaller.Installer
      $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($Path, 0))  # 0 = msiOpenDatabaseModeReadOnly
      $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='ProductVersion'"))
      [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
      $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
      if ($null -eq $rec) { return '' }
      return ([string]$rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(1))).Trim()
    } catch {
      Write-AgentLog ("Patch {0}: could not read the MSI ProductVersion: {1}" -f $Job.id, $_.Exception.Message)
      return ''
    } finally {
      if ($view) { try { [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) } catch { } }
      foreach ($o in @($rec, $view, $db, $wi)) { if ($o) { try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($o) } catch { } } }
    }
  }
  try {
    $info = (Get-Item -LiteralPath $Path).VersionInfo
    $v = [string]$info.ProductVersion
    if ($v -notmatch '^[0-9]') { $v = [string]$info.FileVersion }
    return (($v -replace '[^0-9.].*$', '').Trim('.'))
  } catch { return '' }
}

# Edge's MSI ProductVersion is not the browser version: MSI limits its fields, so the MSI carries
# the Chromium build and patch ("2903.112.0" for 131.0.2903.112). Build numbers grow across majors,
# so for such rules (msi_version = chromium_build) a 3-part ProductVersion "B.P.0" becomes
# "M.0.B.P" with the target's major M only when B.P is not older than the target's build.patch,
# otherwise "0.0.B.P" (older than any target). A full 4-part version is used as is. '' = unusable.
function ConvertFrom-PatchMsiVersion($Job, [string]$Version) {
  if ([string]$Job.msi_version -ne 'chromium_build' -or $Job.installer.type -ne 'msi') { return $Version }
  $p = @($Version -split '\.')
  if ($p.Count -eq 4) { return $Version }
  if ($p.Count -ne 3 -or ($p | Where-Object { $_ -notmatch '^[0-9]{1,9}$' })) { return '' }
  $t = @([string]$Job.target_version -split '\.')
  if ($t.Count -ne 4) { return '' }
  $bp = '{0}.{1}' -f $p[0], $p[1]
  if ((Compare-PatchVersion $bp ('{0}.{1}' -f $t[2], $t[3])) -lt 0) { return "0.0.$bp" }
  return ('{0}.0.{1}' -f $t[0], $bp)
}

# Downgrade guard (Shield): before anything runs, the installer's own version must be at least the
# target and newer than the installed copy. Required when the URL does not pin the version
# (version_check); otherwise the version is only logged (some vendors' MSI ProductVersion is not the
# app version, e.g. Chrome's).
function Assert-PatchInstallerVersion($Job, [string]$Path, [string]$Before) {
  $v = Get-PatchInstallerVersion $Job $Path
  if (-not $Job.version_check) {
    if ($v) { Write-AgentLog ("Patch {0}: installer version {1}" -f $Job.id, $v) }
    return $v
  }
  if (-not $v -or $v -notmatch '^[0-9]') { Stop-Patch 'version_downgrade_refused' 'The installer''s version cannot be read, and this app''s download URL does not pin the version' }
  $v = ConvertFrom-PatchMsiVersion $Job $v
  if (-not $v) { Stop-Patch 'version_downgrade_refused' 'The installer''s version is not in the form this app''s rules expect' }
  if ((Compare-PatchVersion $v $Job.target_version) -lt 0) { Stop-Patch 'version_downgrade_refused' "The installer is version $v, older than the job's $($Job.target_version)" }
  if ($Before -and (Compare-PatchVersion $v $Before) -le 0) { Stop-Patch 'version_downgrade_refused' "The installer is version $v, not newer than the installed $Before" }
  return $v
}

# The console session (where the signed-in user sees the prompt): -1 when none.
function Get-PatchConsoleSession {
  try {
    if (-not ('Ordinode.Wts' -as [type])) {
      Add-Type -Namespace Ordinode -Name Wts -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();'
    }
    $id = [Ordinode.Wts]::WTSGetActiveConsoleSessionId()
    if ($id -eq [uint32]::MaxValue) { return -1 }
    return [int]$id
  } catch { return -1 }
}

# Splits the app's processes into those of the prompted session and all others.
function Split-PatchSessions($Processes, [int]$Session) {
  $all = @($Processes | Where-Object { $_ })
  return [pscustomobject]@{
    Mine = @($all | Where-Object { [int]$_.SessionId -eq $Session })
    Others = @($all | Where-Object { [int]$_.SessionId -ne $Session })
  }
}

# The app is open in a session that never saw the prompt (another user on an RDS host, fast user
# switching, a disconnected session): it is never closed there. Postpones the job when it can wait
# (returns $true); past the deadline / for "Patch now" the job fails busy_other_sessions so the admin
# sees it.
function Skip-PatchBusySessions($Job, $Others, $Certificate) {
  $ids = (@($Others | ForEach-Object { [int]$_.SessionId }) | Sort-Object -Unique) -join ', '
  $why = "the app is open in another session ($ids); it is only closed where the user was asked"
  if ([bool]$Job.can_defer) {
    try {
      [void](Send-PatchReport $Job ([ordered]@{ status = 'deferred'; message = "busy_other_sessions: $why" }) $Certificate)
      Write-AgentLog ("Patch {0}: postponed, {1}" -f $Job.id, $why)
      return $true
    } catch { if ((Get-StatusCode $_) -ne 409) { throw } }
  }
  Stop-Patch 'busy_other_sessions' $why
}

# Installed copies of the app: @{ version; scope = machine | user }.
function Get-PatchInstalled($Job) {
  $timeout = [TimeSpan]::FromSeconds(1)
  $nameRe = New-Object System.Text.RegularExpressions.Regex([string]$Job.display_name, 'IgnoreCase', $timeout)
  $pubRe = $null
  if ($Job.publisher) { $pubRe = New-Object System.Text.RegularExpressions.Regex([string]$Job.publisher, 'IgnoreCase', $timeout) }
  $paths = @(
    @{ path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'; scope = 'machine' },
    @{ path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; scope = 'machine' }
  )
  foreach ($hive in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
    $paths += @{ path = "Registry::HKEY_USERS\$($hive.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"; scope = 'user' }
  }
  $found = New-Object System.Collections.Generic.List[object]
  foreach ($p in $paths) {
    foreach ($entry in (Get-ItemProperty -Path $p.path -ErrorAction SilentlyContinue)) {
      $name = ([string]$entry.DisplayName).Trim()
      $version = ([string]$entry.DisplayVersion).Trim()
      if (-not $name -or -not $version -or -not $nameRe.IsMatch($name)) { continue }
      $publisher = ([string]$entry.Publisher).Trim()
      if ($pubRe -and $publisher -and -not $pubRe.IsMatch($publisher)) { continue }
      $found.Add([pscustomobject]@{ name = $name; version = $version; scope = $p.scope })
    }
  }
  return ,$found.ToArray()
}

function Get-PatchHighest($Copies) {
  $best = $null
  foreach ($c in @($Copies)) { if (-not $best -or (Compare-PatchVersion $c.version $best) -gt 0) { $best = $c.version } }
  return $best
}

# A fresh, private folder for the job's download (never a reparse point).
function New-PatchFolder([string]$Id) {
  if (Test-ReparsePoint $PatchDirectory) { Remove-ReparsePoint $PatchDirectory }
  if (-not [IO.Directory]::Exists($PatchDirectory)) { [void][IO.Directory]::CreateDirectory($PatchDirectory) }
  # Leftovers of earlier jobs (the agent deletes each folder when the job ends).
  foreach ($old in @(Get-ChildItem -LiteralPath $PatchDirectory -Force -ErrorAction SilentlyContinue)) {
    if (Test-ReparsePoint $old.FullName) { Remove-ReparsePoint $old.FullName } else { Remove-Item -LiteralPath $old.FullName -Recurse -Force -ErrorAction SilentlyContinue }
  }
  $folder = Join-Path $PatchDirectory $Id
  [void][IO.Directory]::CreateDirectory($folder)
  return $folder
}

# Downloads the installer: every hop (redirects included) must be an allowed HTTPS host; at most
# max_bytes; returns the SHA-256 (lower-case hex) of what was written.
function Get-PatchDownload($Job, [string]$Path, $Certificate) {
  $uri = [Uri][string]$Job.download_url
  $max = [long]$Job.max_bytes
  for ($hop = 0; $hop -le 5; $hop++) {
    # Every hop: a host of this app's rule (set by Assert-PatchJob), never just any allowed host.
    $hosts = @($Job.download_hosts | Where-Object { $_ })
    if ($hosts.Count -eq 0 -or -not (Test-PatchHost $uri $hosts)) { Stop-Patch 'host_not_allowed' "Refusing to download from $($uri.Scheme)://$($uri.Host)" }
    $request = [Net.HttpWebRequest]::Create($uri)
    $request.AllowAutoRedirect = $false
    $request.UserAgent = "Ordinode-Agent/$AgentVersion"
    $request.Timeout = 60000
    $request.ReadWriteTimeout = 300000
    $response = $null
    try { $response = $request.GetResponse() }
    catch {
      # PowerShell wraps the WebException; an HTTP error status still has a response.
      $ex = $_.Exception
      while ($ex -and -not ($ex -is [Net.WebException])) { $ex = $ex.InnerException }
      if ($ex -and $ex.Response) { $response = $ex.Response } else { Stop-Patch 'download_failed' $_.Exception.Message }
    }
    try {
      $status = [int]$response.StatusCode
      if ($status -in @(301, 302, 303, 307, 308)) {
        $location = $response.Headers['Location']
        if (-not $location) { Stop-Patch 'download_failed' "HTTP $status without a Location" }
        $uri = New-Object Uri($uri, $location)
        continue
      }
      if ($status -ne 200) { Stop-Patch 'download_failed' "HTTP $status from $($uri.Host)" }
      if ($response.ContentLength -gt $max) { Stop-Patch 'too_large' "The download is $($response.ContentLength) bytes (limit $max)" }
      $sha = [Security.Cryptography.SHA256]::Create()
      $in = $response.GetResponseStream()
      $out = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
      try {
        $buffer = New-Object byte[] 1048576
        $total = [long]0
        $lastReport = Get-Date
        while (($n = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
          $total += $n
          if ($total -gt $max) { Stop-Patch 'too_large' "The download is larger than $max bytes" }
          $out.Write($buffer, 0, $n)
          [void]$sha.TransformBlock($buffer, 0, $n, $null, 0)
          if ($response.ContentLength -gt 0 -and ((Get-Date) - $lastReport).TotalSeconds -ge 15) {
            $lastReport = Get-Date
            Send-PatchProgress $Job 'downloading' ([int](80 * $total / $response.ContentLength)) $Certificate
          }
        }
        [void]$sha.TransformFinalBlock($buffer, 0, 0)
      } finally { $out.Dispose(); $in.Dispose() }
      return ([BitConverter]::ToString($sha.Hash) -replace '-', '').ToLowerInvariant()
    } finally { $response.Close() }
  }
  Stop-Patch 'download_failed' 'Too many redirects'
}

# Authenticode: Valid (trusted chain) and signed by one of the catalog's names.
function Assert-PatchSignature($Job, [string]$Path) {
  $sig = Get-AuthenticodeSignature -LiteralPath $Path
  if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { Stop-Patch 'signature_invalid' "Authenticode signature: $($sig.Status) $($sig.StatusMessage)" }
  $name = $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
  $ok = $false
  foreach ($s in @($Job.signer_subjects)) { if ([string]$s -ieq $name) { $ok = $true } }
  if (-not $ok) { Stop-Patch 'signer_mismatch' ("Signed by '{0}', expected {1}" -f $name, (@($Job.signer_subjects) -join ' / ')) }
  return $name
}

function Send-PatchReport($Job, $Body, $Certificate) {
  return Invoke-Ordinode 'Post' "/patch-jobs/$($Job.id)/report" $Body $Certificate
}

function Send-PatchProgress($Job, [string]$Phase, [int]$Progress, $Certificate) {
  try { [void](Send-PatchReport $Job ([ordered]@{ status = 'running'; phase = $Phase; progress = $Progress }) $Certificate) }
  catch {
    if ((Get-StatusCode $_) -in @(404, 409)) { Stop-Patch 'canceled' 'The job was canceled or finished on the server' }
    Write-AgentLog ("Patch {0}: progress report failed: {1}" -f $Job.id, $_.Exception.Message)
  }
}

function Get-PatchRunning($Job) {
  $names = @($Job.processes | Where-Object { $_ })
  if ($names.Count -eq 0) { return @() }
  return @(Get-Process -Name $names -ErrorAction SilentlyContinue)
}

# Asks the signed-in user (popup as the user, like console popups). The popup closes the app
# politely (CloseMainWindow, in the user's session) when the user agrees or the time is up and
# the job cannot wait. Returns 'install' or 'defer'.
function Request-PatchConsent($Job) {
  $canDefer = [bool]$Job.can_defer
  $wait = 900
  if (-not $canDefer) { $wait = 300 }
  $later = 'Later'
  if (-not $canDefer) { $later = 'In 5 minutes' }
  $data = [ordered]@{
    title = [string]$Job.prompt_title; body = [string]$Job.prompt_body; action = 'ok'; url = ''
    button = 'Update now'; later = $later; app = 'Ordinode'; accent = ''; wait = $wait; position = 'center'
    close_processes = @($Job.processes | Where-Object { $_ }); close_on_timeout = (-not $canDefer); close_on_later = (-not $canDefer)
  }
  if (-not (Test-Path -LiteralPath $PopupScript) -or -not (Test-UserSignedIn)) { return 'install' }
  $name = $PatchPromptPrefix + [string]$Job.id
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Compress)))
  $taskAction = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PopupScript`" -Data $b64"
  $users = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $name -Action $taskAction -Principal $users -Settings $settings -Description 'Ordinode app update prompt' -Force | Out-Null
  try {
    Start-ScheduledTask -TaskName $name
    $deadline = (Get-Date).AddSeconds($wait + 120)
    $result = 12
    do {
      Start-Sleep -Seconds 5
      $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
      $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
      if ($task -and $task.State -ne 'Running' -and $info -and $info.LastRunTime -and $info.LastRunTime.Year -ge 2000) { $result = [int]$info.LastTaskResult; break }
    } while ((Get-Date) -lt $deadline)
  } finally { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue }
  Write-AgentLog ("Patch {0}: prompt answered {1}" -f $Job.id, $result)
  if ($result -eq 10) { return 'install' }
  if ($canDefer) { return 'defer' }
  return 'install'
}

# Waits up to $Seconds for the app to exit in session $Session; with -Force, ends what is left THERE
# (only for jobs that cannot wait: "Patch now" or past the deadline, after the user was told). Other
# sessions are never touched.
function Wait-PatchAppsClosed($Job, [int]$Seconds, [int]$Session, [switch]$Force) {
  $mine = { @((Split-PatchSessions (Get-PatchRunning $Job) $Session).Mine) }
  $until = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $until) {
    if ((& $mine).Count -eq 0) { return $true }
    Start-Sleep -Seconds 3
  }
  if (-not $Force) { return ((& $mine).Count -eq 0) }
  foreach ($p in (& $mine)) { try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { } }
  Start-Sleep -Seconds 2
  return ((& $mine).Count -eq 0)
}

# Runs the verified installer. Returns @{ code; reboot }.
function Invoke-PatchInstaller($Job, [string]$Path, [string]$Folder) {
  $ok = @(0) + @($Job.installer.success_codes | Where-Object { $null -ne $_ } | ForEach-Object { [long]$_ })
  if ($Job.installer.type -eq 'msi') {
    $log = Join-Path $Folder 'msi.log'
    $arguments = @('/i', "`"$Path`"", '/qn', '/norestart', '/l*v', "`"$log`"") + @($Job.installer.msi_properties | Where-Object { $_ })
    $exe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $ok += @(3010, 1641)
  } else {
    $arguments = @($Job.installer.args | Where-Object { $_ })
    $exe = $Path
  }
  $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden
  if (-not $process.WaitForExit($PatchInstallTimeoutMinutes * 60 * 1000)) {
    try { $process.Kill() } catch { }
    Stop-Patch 'installer_timeout' "The installer did not finish in $PatchInstallTimeoutMinutes minutes"
  }
  $code = [long]$process.ExitCode
  if ($ok -notcontains $code) { Stop-Patch 'installer_failed' ("The installer exited with {0} (0x{1:X8})" -f $code, ([int64]$code -band 0xFFFFFFFF)) }
  return @{ code = $code; reboot = ($code -eq 3010 -or $code -eq 1641) }
}

# Runs one job end to end. Returns $true when the app was updated.
function Invoke-PatchJob($Job, $Certificate) {
  $folder = $null
  try {
    Assert-PatchJob $Job
    Send-PatchProgress $Job 'checking' 0 $Certificate
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } default { 'x86' } }
    $archs = @($Job.arch | Where-Object { $_ })
    if ($archs.Count -gt 0 -and ($arch -notin $archs)) { Stop-Patch 'unsupported_architecture' "This PC is $arch; the installer is for $($archs -join ', ')" }
    $copies = Get-PatchInstalled $Job
    $machine = @($copies | Where-Object { $_.scope -eq 'machine' })
    if ($machine.Count -eq 0) {
      if (@($copies).Count -gt 0) { Stop-Patch 'per_user_install' 'Only a per-user copy is installed (in a user profile); it is not patched by the machine installer' }
      Stop-Patch 'not_installed' 'The app is not installed on this PC'
    }
    $before = Get-PatchHighest $machine
    if ((Compare-PatchVersion $before $Job.target_version) -ge 0) {
      [void](Send-PatchReport $Job ([ordered]@{ status = 'succeeded'; installed_version = $before; message = 'already up to date' }) $Certificate)
      return $false
    }
    $folder = New-PatchFolder ([string]$Job.id)
    $file = Join-Path $folder ("installer." + $Job.installer.type)
    Send-PatchProgress $Job 'downloading' 0 $Certificate
    $hash = Get-PatchDownload $Job $file $Certificate
    Send-PatchProgress $Job 'verifying' 85 $Certificate
    if ($Job.sha256 -and $hash -ne [string]$Job.sha256) { Stop-Patch 'hash_mismatch' "SHA-256 $hash does not match the vendor's $($Job.sha256)" }
    $signer = Assert-PatchSignature $Job $file
    Write-AgentLog ("Patch {0}: {1} {2} downloaded, SHA-256 {3}, signed by {4}" -f $Job.id, $Job.name, $Job.target_version, $hash, $signer)
    [void](Assert-PatchInstallerVersion $Job $file $before)

    if ($Job.close -eq 'prompt' -and @(Get-PatchRunning $Job).Count -gt 0) {
      # Only the console session sees the prompt, so only there is the app closed.
      $session = Get-PatchConsoleSession
      $split = Split-PatchSessions (Get-PatchRunning $Job) $session
      if ($split.Others.Count -gt 0) { if (Skip-PatchBusySessions $Job $split.Others $Certificate) { return $false } }
      Send-PatchProgress $Job 'waiting_for_user' 88 $Certificate
      $answer = 'install'
      if (Test-UserSignedIn) { $answer = Request-PatchConsent $Job }
      if ($answer -eq 'defer') {
        try {
          [void](Send-PatchReport $Job ([ordered]@{ status = 'deferred' }) $Certificate)
          Write-AgentLog ("Patch {0}: postponed by the user" -f $Job.id)
          return $false
        } catch {
          if ((Get-StatusCode $_) -ne 409) { throw }
          # No postponement left: install now.
        }
      }
      Send-PatchProgress $Job 'closing_app' 90 $Certificate
      $mustGo = -not [bool]$Job.can_defer
      if (-not (Wait-PatchAppsClosed $Job 120 $session -Force:$mustGo)) {
        if ([bool]$Job.can_defer) {
          try { [void](Send-PatchReport $Job ([ordered]@{ status = 'deferred'; message = 'the app is still open' }) $Certificate); return $false }
          catch { if ((Get-StatusCode $_) -ne 409) { throw } }
          [void](Wait-PatchAppsClosed $Job 5 $session -Force)
        } else {
          Stop-Patch 'app_running' 'The app could not be closed'
        }
      }
      # Opened in another session meanwhile?
      $split = Split-PatchSessions (Get-PatchRunning $Job) $session
      if ($split.Others.Count -gt 0) { if (Skip-PatchBusySessions $Job $split.Others $Certificate) { return $false } }
    }
    Send-PatchProgress $Job 'installing' 92 $Certificate
    $run = Invoke-PatchInstaller $Job $file $folder
    Send-PatchProgress $Job 'checking' 98 $Certificate
    $after = Get-PatchHighest @(Get-PatchInstalled $Job | Where-Object { $_.scope -eq 'machine' })
    if (-not $after) { Stop-Patch 'version_check_failed' 'The app is no longer listed after the install' }
    if ((Compare-PatchVersion $after $before) -lt 0) { Stop-Patch 'version_downgraded' "The install left $after, older than $before" }
    [void](Send-PatchReport $Job ([ordered]@{ status = 'succeeded'; installed_version = $after; reboot_required = [bool]$run.reboot; message = "exit code $($run.code)" }) $Certificate)
    Write-AgentLog ("Patch {0}: {1} {2} -> {3} (exit {4})" -f $Job.id, $Job.name, $before, $after, $run.code)
    return $true
  } catch {
    $code = Get-PatchErrorCode $_
    $message = $_.Exception.Message
    Write-AgentLog ("Patch {0}: {1}: {2}" -f $Job.id, $code, $message)
    if ($code -ne 'canceled' -and [string]$Job.id -match $PatchIdPattern) {
      try { [void](Send-PatchReport $Job ([ordered]@{ status = 'failed'; error_code = $code; message = $message }) $Certificate) }
      catch { Write-AgentLog ("Patch {0}: reporting the failure failed: {1}" -f $Job.id, $_.Exception.Message) }
    }
    return $false
  } finally {
    if ($folder -and [IO.Directory]::Exists($folder) -and -not (Test-ReparsePoint $folder)) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

# Works through the agent's patch jobs (one at a time, at most $PatchMaxJobsPerRun per run). Returns
# $true when an app was updated (the caller sends a fresh inventory).
function Invoke-OrdinodePatches($Certificate) {
  if ($script:Settings.patching_disabled) { return $false }
  $changed = $false
  $seen = @{}
  for ($i = 0; $i -lt $PatchMaxJobsPerRun; $i++) {
    $job = $null
    try { $job = Invoke-Ordinode 'Get' '/patch-jobs/next' $null $Certificate }
    catch {
      $status = Get-StatusCode $_
      if ($status -ne 501) { Write-AgentLog ("Patch jobs: {0}" -f $_.Exception.Message) }
      break
    }
    if (-not $job -or -not $job.id) { break }
    if ($seen.ContainsKey([string]$job.id)) { break }  # deferred or unchanged: try again next run
    $seen[[string]$job.id] = $true
    Write-AgentLog ("Patch {0}: {1} to {2} ({3})" -f $job.id, $job.name, $job.target_version, $job.mode)
    if (Invoke-PatchJob $job $Certificate) { $changed = $true }
  }
  return $changed
}

# Popups mode helper: start the agent task when a patch job waits, so "Patch now" does not wait for
# the hourly run.
function Start-PatchRunIfWaiting($Certificate) {
  if ($script:Settings.patching_disabled) { return }
  try {
    $job = Invoke-Ordinode 'Get' '/patch-jobs/next' $null $Certificate
    if ($job -and $job.id) {
      $task = Get-ScheduledTask -TaskName 'Ordinode Agent' -ErrorAction SilentlyContinue
      if ($task -and $task.State -ne 'Running') { Start-ScheduledTask -TaskName 'Ordinode Agent'; Write-AgentLog "Patch job $($job.id) waiting: started the agent run" }
    }
  } catch { }
}

if ($NoRun) { return }
if ($Popups) {
  try { Invoke-OrdinodePopups } catch { Write-AgentLog ("Popups: " + $_.Exception.Message); exit 1 }
  return
}
if ($Inventory) { Get-OrdinodeInventory | ConvertTo-Json -Depth 6; return }
try {
  Invoke-OrdinodeCycle
} catch {
  Write-AgentLog ("Error: " + $_.Exception.Message)
  exit 1
}
