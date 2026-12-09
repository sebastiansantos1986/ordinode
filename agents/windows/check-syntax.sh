#!/bin/sh
# Parses every PowerShell script of the Windows agent with PowerShell's own parser when pwsh
# (PowerShell 7) is installed. It checks syntax only: the agent targets Windows PowerShell 5.1 and
# uses Windows-only APIs (CertEnroll, DPAPI, CIM), so run Test-OrdinodeAgent.ps1 on Windows too.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
if ! command -v pwsh >/dev/null 2>&1; then
  echo "pwsh not found: PowerShell syntax check skipped (run Test-OrdinodeAgent.ps1 on Windows)."
  exit 0
fi
# The folder goes in an environment variable: extra words after -Command would become part of the
# command (before, $args[0] was empty and nothing was parsed).
ORDINODE_PS_DIR="$dir" pwsh -NoProfile -NonInteractive -Command '
  $failed = 0
  $files = @(Get-ChildItem -Path $env:ORDINODE_PS_DIR -Filter *.ps1)
  if ($files.Count -eq 0) { Write-Host "no scripts found"; exit 1 }
  foreach ($f in $files) {
    $t = $null; $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$e)
    foreach ($x in @($e)) { Write-Host ("{0}:{1}: {2}" -f $f.Name, $x.Extent.StartLineNumber, $x.Message); $failed++ }
  }
  if ($failed) { exit 1 } else { Write-Host ("PowerShell syntax OK ({0} scripts)" -f $files.Count) }
'
