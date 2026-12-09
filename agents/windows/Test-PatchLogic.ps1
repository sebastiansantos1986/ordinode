<#
.SYNOPSIS
  Unit checks of the Windows agent's app patching rules that run anywhere PowerShell 7 runs (the
  Go test agents/patch_test.go runs it with pwsh on Linux). Not part of the agent kit.
  Covers: version comparison, the download host allow-list, the job validation (installer types,
  argument / MSI property vocabulary, signer, SHA-256, sizes), error codes, and that a download from
  a host that is not allowed is refused before any connection.
#>
$ErrorActionPreference = 'Stop'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('ordinode-patch-test-' + [guid]::NewGuid())
[void](New-Item -ItemType Directory -Path $tmp)
$env:ProgramData = $tmp
$env:ProgramFiles = $tmp
. (Join-Path $PSScriptRoot 'OrdinodeAgent.ps1') -NoRun

$failures = 0
function Check([bool]$Condition, [string]$What) {
  if (-not $Condition) { Write-Host "FAIL: $What"; $script:failures++ }
}
function Get-Code([scriptblock]$Block) {
  try { & $Block; return '' } catch { return (Get-PatchErrorCode $_) }
}

# Versions.
Check ((Compare-PatchVersion '131.0.6778.140' '131.0.6778.85') -eq 1) 'numeric, not text, comparison'
Check ((Compare-PatchVersion '2.47.1' '2.47.1.2') -eq -1) 'longer version is newer'
Check ((Compare-PatchVersion '6.3.1 (53046)' '6.3.1.53046') -eq 0) 'Zoom style'
Check ((Compare-PatchVersion '0.82' '0.81') -eq 1) 'PuTTY'

# Hosts.
Check (Test-PatchHost ([Uri]'https://dl.google.com/x.msi')) 'allowed host'
Check (Test-PatchHost ([Uri]'https://DL.GOOGLE.COM/x.msi')) 'host case'
Check (-not (Test-PatchHost ([Uri]'http://dl.google.com/x.msi'))) 'http refused'
Check (-not (Test-PatchHost ([Uri]'https://dl.google.com:8443/x.msi'))) 'port refused'
Check (-not (Test-PatchHost ([Uri]'https://user:pw@dl.google.com/x.msi'))) 'user info refused'
Check (-not (Test-PatchHost ([Uri]'https://dl.google.com.evil.example/x.msi'))) 'suffix trick refused'
Check (-not (Test-PatchHost ([Uri]'https://evil.example/x.msi'))) 'unknown host refused'

function New-Job {
  return [pscustomobject]@{
    id = '0b8a3d47-1c6e-4a3c-9a52-5a8b7d0e2f10'; name = 'Google Chrome'; target_version = '131.0.6778.140'
    download_url = 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'
    sha256 = ''; max_bytes = 1073741824
    installer = [pscustomobject]@{ type = 'msi'; args = @(); msi_properties = @('ALLUSERS=1'); success_codes = @() }
    signer_subjects = @('Google LLC'); display_name = '^Google Chrome$'; publisher = '^Google LLC$'
    arch = @('x64'); processes = @('chrome'); close = 'never'; can_defer = $false
  }
}
Check ((Get-Code { Assert-PatchJob (New-Job) }) -eq '') 'a good msi job passes'
$exe = New-Job; $exe.installer = [pscustomobject]@{ type = 'exe'; args = @('/VERYSILENT', '/NORESTART', '/SP-', '/LOG=install.log'); msi_properties = @(); success_codes = @(3010) }
Check ((Get-Code { Assert-PatchJob $exe }) -eq '') 'a good exe job passes'

$bad = @{
  'script installer'      = { $j = New-Job; $j.installer.type = 'ps1'; $j }
  'shell in args'         = { $j = New-Job; $j.installer = [pscustomobject]@{ type = 'exe'; args = @('/S', '&', 'calc.exe') }; $j }
  'path in args'          = { $j = New-Job; $j.installer = [pscustomobject]@{ type = 'exe'; args = @('/LOG=C:\Windows\x.txt') }; $j }
  'quote in args'         = { $j = New-Job; $j.installer = [pscustomobject]@{ type = 'exe'; args = @('/D="C:\x"') }; $j }
  'exe without args'      = { $j = New-Job; $j.installer = [pscustomobject]@{ type = 'exe'; args = @() }; $j }
  'msi transform'         = { $j = New-Job; $j.installer.msi_properties = @('TRANSFORMS=\\evil\x.mst'); $j }
  'lower-case msi prop'   = { $j = New-Job; $j.installer.msi_properties = @('transforms=x'); $j }
  'no signer'             = { $j = New-Job; $j.signer_subjects = @(); $j }
  'bad sha'               = { $j = New-Job; $j.sha256 = 'abc'; $j }
  'evil host'             = { $j = New-Job; $j.download_url = 'https://evil.example/chrome.msi'; $j }
  'http url'              = { $j = New-Job; $j.download_url = 'http://dl.google.com/chrome.msi'; $j }
  'bad id'                = { $j = New-Job; $j.id = '..\..\Windows'; $j }
  'bad version'           = { $j = New-Job; $j.target_version = '1.0;calc'; $j }
  'huge download'         = { $j = New-Job; $j.max_bytes = 10TB; $j }
  'process with path'     = { $j = New-Job; $j.processes = @('C:\x\chrome.exe'); $j }
  'no detection'          = { $j = New-Job; $j.display_name = ''; $j }
}
foreach ($name in $bad.Keys) {
  $job = & $bad[$name]
  Check ((Get-Code { Assert-PatchJob $job }) -eq 'bad_job') "rejects: $name"
}

# Jobs as the server sends them (JSON; empty lists are left out).
$fromServer = '{"id":"j-1","app_id":"git-win","name":"Git for Windows","mode":"now","target_version":"2.47.1","download_url":"https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe","sha256":"c0ffee0000000000000000000000000000000000000000000000000000c0ffee","max_bytes":1073741824,"installer":{"type":"exe","args":["/VERYSILENT","/NORESTART","/NOCANCEL","/SP-","/SUPPRESSMSGBOXES"]},"signer_subjects":["Johannes Schindelin"],"display_name":"^Git( version [0-9.]+)?$","publisher":"^The Git Development Community$","arch":["x64"],"processes":["git-bash","git-gui"],"close":"never","can_defer":false,"deferrals_left":0,"prompt_title":"Update Git for Windows","prompt_body":"..."}' | ConvertFrom-Json
Check ((Get-Code { Assert-PatchJob $fromServer }) -eq '') 'a server job (JSON) passes'
$noArgs = '{"id":"j-2","name":"x","target_version":"1.0","download_url":"https://dl.google.com/x.exe","max_bytes":1000,"installer":{"type":"exe"},"signer_subjects":["Google LLC"],"display_name":"^x$","close":"never"}' | ConvertFrom-Json
Check ((Get-Code { Assert-PatchJob $noArgs }) -eq 'bad_job') 'an exe job without args (field left out) is refused'
$noArch = '{"id":"j-3","name":"x","target_version":"1.0","download_url":"https://dl.google.com/x.msi","max_bytes":1000,"installer":{"type":"msi"},"signer_subjects":["Google LLC"],"display_name":"^x$","close":"never"}' | ConvertFrom-Json
Check ((Get-Code { Assert-PatchJob $noArch }) -eq '') 'an msi job without arch / properties (fields left out) passes'

# A download from a host that is not allowed is refused before connecting.
$j = New-Job; $j.download_url = 'https://evil.example/chrome.msi'
Check ((Get-Code { Get-PatchDownload $j (Join-Path $tmp 'x.msi') $null }) -eq 'host_not_allowed') 'download refuses an unknown host'
Check (-not (Test-Path (Join-Path $tmp 'x.msi'))) 'nothing written'

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'Patch logic OK'
