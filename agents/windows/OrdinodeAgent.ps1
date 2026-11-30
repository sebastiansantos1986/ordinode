<#
.SYNOPSIS
  Ordinode Agent for Windows: reads device and app inventory and reports it to Ordinode.

.DESCRIPTION
  Read-only. Runs as SYSTEM from the "Ordinode Agent" scheduled task (see Install-OrdinodeAgent.ps1).

  Identity (no shared secrets): on first run the agent creates an RSA 2048 key in the
  LocalMachine certificate store, sends a PKCS#10 CSR with the short-lived enrollment token to
  POST /agent/v1/enroll, and receives a client certificate issued by Ordinode's CA. Every other call
  (heartbeat, inventory, policy) authenticates with that certificate (mutual TLS). The enrollment
  token is deleted once enrollment succeeded. The agent renews its certificate when the server asks.

  Each run sends a heartbeat and the inventory (OS version and build, installed apps, installed
  updates, BitLocker, signed-in user). It never installs, removes or changes anything on the device.

  Settings:  C:\ProgramData\Ordinode\agent.json   (server URL, agent ID, certificate thumbprint; no secrets)
  Secrets:   C:\ProgramData\Ordinode\secrets.bin  (enrollment token until first enrollment, DPAPI-encrypted)
  Key/cert:  Cert:\LocalMachine\My, subject CN=ordinode-agent:<agent id>, private key not exportable
  Log:       C:\ProgramData\Ordinode\agent.log
  The folder is readable only by SYSTEM and Administrators.

  STATUS: skeleton port for the PatchOps -> Ordinode merge. Module M4 must validate it on
  Windows 10 22H2 / Windows 11 (Windows PowerShell 5.1, .NET Framework 4.7.2+) before release.

.PARAMETER Inventory
  Print the inventory JSON and exit without contacting Ordinode (to check what would be sent).
#>
[CmdletBinding()]
param(
  [switch]$Inventory,
  [switch]$NoRun
)

$ErrorActionPreference = 'Stop'
$AgentVersion = '2.0.0'
$DataDirectory = Join-Path $env:ProgramData 'Ordinode'
$SettingsPath = Join-Path $DataDirectory 'agent.json'
$SecretsPath = Join-Path $DataDirectory 'secrets.bin'
$LogPath = Join-Path $DataDirectory 'agent.log'
$AgentApi = '/agent/v1'

function Write-AgentLog([string]$Message) {
  try {
    if ((Test-Path $LogPath) -and (Get-Item $LogPath).Length -gt 1MB) { Move-Item $LogPath "$LogPath.old" -Force }
    Add-Content -Path $LogPath -Value ("{0}  {1}" -f (Get-Date).ToString('s'), $Message)
  } catch { }
  Write-Verbose $Message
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

# Creates a fresh RSA 2048 key and returns @{ Key; Csr (DER bytes) }. The subject is ignored by the
# server (it sets CN=ordinode-agent:<agent id>); requested extensions are never copied.
function New-AgentCsr {
  $rsa = [Security.Cryptography.RSA]::Create(2048)
  $request = New-Object Security.Cryptography.X509Certificates.CertificateRequest(
    'CN=ordinode-agent-request', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1)
  return @{ Key = $rsa; Csr = $request.CreateSigningRequest() }
}

# Joins the issued certificate with its key and stores it in LocalMachine\My with a
# non-exportable, persisted machine key. Returns the thumbprint.
function Install-AgentCertificate([byte[]]$CertificateDer, $Key) {
  $issued = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,$CertificateDer)
  $withKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued, $Key)
  # Round trip through a PFX (random password) so the key is persisted in the machine key store.
  $bytes = New-Object byte[] 32
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $password = [Convert]::ToBase64String($bytes)
  $pfx = $withKey.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password)
  $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet'
  $persisted = New-Object Security.Cryptography.X509Certificates.X509Certificate2($pfx, $password, $flags)
  $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
  $store.Open('ReadWrite')
  try { $store.Add($persisted) } finally { $store.Close() }
  return $persisted.Thumbprint
}

function Remove-AgentCertificate([string]$Thumbprint) {
  if (-not $Thumbprint) { return }
  Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $Thumbprint } | Remove-Item -DeleteKey -ErrorAction SilentlyContinue
}

function Get-AgentCertificate {
  $thumb = $script:Settings.cert_thumbprint
  if (-not $thumb) { return $null }
  return Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1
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

function Register-OrdinodeAgent($Snapshot, $Secrets) {
  if (-not $Secrets.enrollment_token) { throw 'No enrollment token is stored. Reinstall with a new -EnrollmentToken from the Ordinode console (Computers > Agents).' }
  $identity = New-AgentCsr
  $body = [ordered]@{
    token = $Secrets.enrollment_token
    csr = [Convert]::ToBase64String($identity.Csr)
    platform = 'windows'
    serial_number = $Snapshot.serial_number
    hostname = $Snapshot.hostname
    model = $Snapshot.model
    architecture = $Snapshot.architecture
    assigned_user = $Snapshot.assigned_user
    agent_version = $AgentVersion
  }
  $response = Invoke-Ordinode 'Post' '/enroll' $body $null
  $old = $script:Settings.cert_thumbprint
  $script:Settings.cert_thumbprint = Install-AgentCertificate ([Convert]::FromBase64String($response.certificate)) $identity.Key
  $script:Settings.agent_id = $response.agent.id
  $script:Settings.device_id = $response.device_id
  Save-AgentSettings $script:Settings
  Remove-AgentCertificate $old
  # Enrollment tokens are single-purpose and short-lived: forget it once it worked.
  $Secrets.enrollment_token = $null
  Save-AgentSecrets $Secrets
  Write-AgentLog "Enrolled as agent $($response.agent.id) on device $($response.device_id)"
}

function Update-OrdinodeCertificate($Certificate) {
  $identity = New-AgentCsr
  $response = Invoke-Ordinode 'Post' '/renew' @{ csr = [Convert]::ToBase64String($identity.Csr) } $Certificate
  $old = $script:Settings.cert_thumbprint
  $script:Settings.cert_thumbprint = Install-AgentCertificate ([Convert]::FromBase64String($response.certificate)) $identity.Key
  Save-AgentSettings $script:Settings
  Remove-AgentCertificate $old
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
  }
  $result = Invoke-Ordinode 'Post' '/heartbeat' $heartbeat $certificate
  $inventory = [ordered]@{ captured_at = $Snapshot.captured_at; os = $Snapshot.os; software = $Snapshot.software }
  $uploaded = Invoke-Ordinode 'Post' '/inventory' $inventory $certificate
  Write-AgentLog ("Reported {0} apps, {1} updates" -f $uploaded.software_count, @($Snapshot.installed_kbs).Count)
  if ($result.renew_certificate) { Update-OrdinodeCertificate $certificate }
}

function Invoke-OrdinodeCycle {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $script:Settings = Read-AgentSettings
  foreach ($name in 'agent_id', 'device_id', 'cert_thumbprint', 'unauthorized_at', 'force_enroll') {
    if (-not ($script:Settings.PSObject.Properties.Name -contains $name)) { $script:Settings | Add-Member -NotePropertyName $name -NotePropertyValue $null }
  }
  $secrets = Read-AgentSecrets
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
}

if ($NoRun) { return }
if ($Inventory) { Get-OrdinodeInventory | ConvertTo-Json -Depth 6; return }
try {
  Invoke-OrdinodeCycle
} catch {
  Write-AgentLog ("Error: " + $_.Exception.Message)
  exit 1
}
