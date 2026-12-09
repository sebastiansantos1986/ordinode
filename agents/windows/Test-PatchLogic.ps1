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
Check (-not (Test-PatchHost ([Uri]'https://dl.google.com/x.msi') @('the.earth.li'))) 'host of another app refused'
Check (Test-PatchHost ([Uri]'https://DL.GOOGLE.COM/x.msi')) 'host case'
Check (-not (Test-PatchHost ([Uri]'http://dl.google.com/x.msi'))) 'http refused'
Check (-not (Test-PatchHost ([Uri]'https://dl.google.com:8443/x.msi'))) 'port refused'
Check (-not (Test-PatchHost ([Uri]'https://user:pw@dl.google.com/x.msi'))) 'user info refused'
Check (-not (Test-PatchHost ([Uri]'https://dl.google.com.evil.example/x.msi'))) 'suffix trick refused'
Check (-not (Test-PatchHost ([Uri]'https://evil.example/x.msi'))) 'unknown host refused'

function New-Job {
  return [pscustomobject]@{
    id = '0b8a3d47-1c6e-4a3c-9a52-5a8b7d0e2f10'; app_id = 'google-chrome-win'; name = 'Google Chrome'; target_version = '131.0.6778.140'
    download_url = 'https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'
    sha256 = ''; max_bytes = 1073741824
    installer = [pscustomobject]@{ type = 'msi'; args = @(); msi_properties = @(); success_codes = @() }
    signer_subjects = @('Google LLC'); display_name = '^Google Chrome$'; publisher = '^Google LLC$'
    arch = @('x64'); processes = @('chrome'); close = 'never'; can_defer = $false
  }
}
Check ((Get-Code { Assert-PatchJob (New-Job) }) -eq '') 'a good msi job passes'

# The agent's own rules replace what decides what runs, whatever the server sent (Shield).
$evil = New-Job
$evil.installer = [pscustomobject]@{ type = 'exe'; args = @('/S', '&', 'calc.exe'); msi_properties = @('TRANSFORMS=\\evil\x.mst'); success_codes = @(1) }
$evil.signer_subjects = @('Evil Corp'); $evil.display_name = '.*'; $evil.publisher = ''; $evil.processes = @('explorer'); $evil.close = 'prompt'; $evil.arch = @()
Check ((Get-Code { Assert-PatchJob $evil }) -eq '') 'a job with hostile installer fields is taken with the agent''s fields'
Check ($evil.installer.type -eq 'msi' -and @($evil.installer.args).Count -eq 0 -and @($evil.installer.msi_properties).Count -eq 0 -and @($evil.installer.success_codes).Count -eq 0) 'installer comes from the agent''s rules'
Check ((@($evil.signer_subjects) -join '|') -eq 'Google LLC') 'signer comes from the agent''s rules'
Check ($evil.display_name -eq '^Google Chrome$' -and $evil.publisher -eq '^Google LLC$') 'detection comes from the agent''s rules'
Check ((@($evil.processes) -join '|') -eq 'chrome' -and $evil.close -eq 'never' -and (@($evil.arch) -join '|') -eq 'x64') 'processes, close and arch come from the agent''s rules'
Check ((@($evil.download_hosts) -join '|') -eq 'dl.google.com') 'download hosts come from the agent''s rules'

$bad = @{
  'unknown app'                = { $j = New-Job; $j.app_id = 'evil-app'; $j }
  'no app id'                  = { $j = New-Job; $j.app_id = $null; $j }
  'other file on an allowed host' = { $j = New-Job; $j.download_url = 'https://dl.google.com/dl/earth/client/GE7/release_7_3_6/googleearthpro-x64.msi'; $j }
  'another app''s host'        = { $j = New-Job; $j.download_url = 'https://the.earth.li/~sgtatham/putty/0.82/w64/putty-64bit-0.82-installer.msi'; $j }
  'older firefox build'        = { $j = New-Job; $j.app_id = 'mozilla-firefox-win'; $j.target_version = '133.0.3'; $j.download_url = 'https://download-installer.cdn.mozilla.net/pub/firefox/releases/115.0/win64/en-US/Firefox%20Setup%20115.0.msi'; $j }
  'git from another repo'      = { $j = New-Job; $j.app_id = 'git-win'; $j.target_version = '2.47.1'; $j.sha256 = 'c0ffee0000000000000000000000000000000000000000000000000000c0ffee'; $j.download_url = 'https://github.com/evil/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe'; $j }
  'git without the hash'       = { $j = New-Job; $j.app_id = 'git-win'; $j.target_version = '2.47.1'; $j.download_url = 'https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe'; $j }
  'url with a newline'         = { $j = New-Job; $j.download_url = "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi`n"; $j }
  'bad sha'                    = { $j = New-Job; $j.sha256 = 'abc'; $j }
  'evil host'                  = { $j = New-Job; $j.download_url = 'https://evil.example/chrome.msi'; $j }
  'http url'                   = { $j = New-Job; $j.download_url = 'http://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi'; $j }
  'bad id'                     = { $j = New-Job; $j.id = '..\..\Windows'; $j }
  'id with a newline'          = { $j = New-Job; $j.id = "abc`n"; $j }
  'bad version'                = { $j = New-Job; $j.target_version = '1.0;calc'; $j }
  'huge download'              = { $j = New-Job; $j.max_bytes = 10TB; $j }
}
foreach ($name in $bad.Keys) {
  $job = & $bad[$name]
  Check ((Get-Code { Assert-PatchJob $job }) -eq 'bad_job') "rejects: $name"
}

# URL patterns: the version is part of the URL where the vendor puts it there.
$ff = $PatchRules.'mozilla-firefox-win'
Check (Test-PatchUrl 'https://download-installer.cdn.mozilla.net/pub/firefox/releases/133.0.3/win64/en-US/Firefox%20Setup%20133.0.3.msi' $ff '133.0.3') 'firefox URL of the target version'
Check (-not (Test-PatchUrl 'https://download-installer.cdn.mozilla.net/pub/firefox/releases/133.0.3/win64/en-US/Firefox%20Setup%20133.0.3.msi' $ff '133.0')) 'version must match exactly (no 133.0 vs 133.0.3)'
Check (-not (Test-PatchUrl 'https://download-installer.cdn.mozilla.net/pub/firefox/releases/133x0x3/win64/en-US/Firefox%20Setup%20133x0x3.msi' $ff '133.0.3')) 'dots in the version are literal'
$tem = $PatchRules.'temurin-21-win'
Check (Test-PatchUrl 'https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.5%2B11/OpenJDK21U-jdk_x64_windows_hotspot_21.0.5_11.msi' $tem '21.0.5.11') 'temurin URL'

# Jobs as the server sends them (JSON; empty lists are left out).
$fromServer = '{"id":"j-1","app_id":"git-win","name":"Git for Windows","mode":"now","target_version":"2.47.1","download_url":"https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe","sha256":"c0ffee0000000000000000000000000000000000000000000000000000c0ffee","max_bytes":1073741824,"installer":{"type":"exe","args":["/VERYSILENT","/NORESTART","/NOCANCEL","/SP-","/SUPPRESSMSGBOXES"]},"signer_subjects":["Johannes Schindelin"],"display_name":"^Git( version [0-9.]+)?$","publisher":"^The Git Development Community$","arch":["x64"],"processes":["git-bash","git-gui"],"close":"never","can_defer":false,"deferrals_left":0,"prompt_title":"Update Git for Windows","prompt_body":"..."}' | ConvertFrom-Json
Check ((Get-Code { Assert-PatchJob $fromServer }) -eq '') 'a server job (JSON) passes'
Check ((@($fromServer.installer.args) -join ' ') -eq '/VERYSILENT /NORESTART /NOCANCEL /SP- /SUPPRESSMSGBOXES') 'exe args from the rules'
$noFields = '{"id":"j-3","app_id":"putty-win","name":"PuTTY","target_version":"0.82","download_url":"https://the.earth.li/~sgtatham/putty/0.82/w64/putty-64bit-0.82-installer.msi","max_bytes":1000}' | ConvertFrom-Json
Check ((Get-Code { Assert-PatchJob $noFields }) -eq '') 'a job without installer / signer fields takes them from the rules'
Check ($noFields.installer.type -eq 'msi' -and (@($noFields.signer_subjects) -join '') -eq 'Simon Tatham') 'putty rules applied'

# A download from a host that is not allowed is refused before connecting.
$j = New-Job; $j.download_url = 'https://evil.example/chrome.msi'
Check ((Get-Code { Get-PatchDownload $j (Join-Path $tmp 'x.msi') $null }) -eq 'host_not_allowed') 'download refuses an unknown host'
Check (-not (Test-Path (Join-Path $tmp 'x.msi'))) 'nothing written'

Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'Patch logic OK'
