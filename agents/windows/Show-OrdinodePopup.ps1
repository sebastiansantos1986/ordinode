<#
.SYNOPSIS
  Shows one Ordinode popup to the signed-in user (runs in the user's session, as the user).
.DESCRIPTION
  Started by the Ordinode Agent through a one-time scheduled task for the Users group, so it appears
  on the desktop of whoever is signed in. The message arrives as Base64 JSON in -Data (no files are
  shared between the agent and the user). The user's choice is the exit code, which the agent reads
  from the scheduled task's last result:
    10 primary button   11 secondary button / closed   12 no answer in time
  When the user clicks the primary button it does what that button says, as the user:
    url      opens the link (https, jamfselfservice, companyportal)
    restart  a normal Windows restart in 60 seconds (apps can still ask to save)
#>
param([Parameter(Mandatory = $true)][string]$Data)
$ErrorActionPreference = 'Stop'
try {
  $n = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json
} catch { exit 11 }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$accent = [System.Drawing.Color]::FromArgb(37, 99, 235)
try { if ($n.accent -match '^#[0-9A-Fa-f]{6}$') { $accent = [System.Drawing.ColorTranslator]::FromHtml($n.accent) } } catch { }

$form = New-Object System.Windows.Forms.Form
$form.Text = if ($n.app) { [string]$n.app } else { 'Ordinode' }
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.TopMost = $true
$form.ShowInTaskbar = $true
$form.ClientSize = New-Object System.Drawing.Size(460, 230)
$form.Font = New-Object System.Drawing.Font('Segoe UI', 10)
$form.BackColor = [System.Drawing.Color]::White

$bar = New-Object System.Windows.Forms.Panel
$bar.Dock = 'Top'; $bar.Height = 6; $bar.BackColor = $accent
$form.Controls.Add($bar)

$title = New-Object System.Windows.Forms.Label
$title.Text = [string]$n.title
$title.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 13)
$title.Location = New-Object System.Drawing.Point(20, 20)
$title.Size = New-Object System.Drawing.Size(420, 30)
$form.Controls.Add($title)

$body = New-Object System.Windows.Forms.Label
$body.Text = [string]$n.body
$body.Location = New-Object System.Drawing.Point(20, 56)
$body.Size = New-Object System.Drawing.Size(420, 110)
$form.Controls.Add($body)

$script:choice = 11
$primary = New-Object System.Windows.Forms.Button
$primary.Text = if ($n.button) { [string]$n.button } else { 'OK' }
$primary.Size = New-Object System.Drawing.Size(140, 34)
$primary.Location = New-Object System.Drawing.Point(300, 180)
$primary.BackColor = $accent; $primary.ForeColor = [System.Drawing.Color]::White; $primary.FlatStyle = 'Flat'
$primary.Add_Click({ $script:choice = 10; $form.Close() })
$form.Controls.Add($primary)
$form.AcceptButton = $primary

$later = New-Object System.Windows.Forms.Button
$later.Text = if ($n.later) { [string]$n.later } else { 'Later' }
$later.Size = New-Object System.Drawing.Size(140, 34)
$later.Location = New-Object System.Drawing.Point(150, 180)
$later.FlatStyle = 'Flat'
$later.Add_Click({ $script:choice = 11; $form.Close() })
$form.Controls.Add($later)
$form.CancelButton = $later

$seconds = 3600
if ($n.wait -as [int]) { $seconds = [int]$n.wait }
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [Math]::Max(1000, $seconds * 1000)
$timer.Add_Tick({ $script:choice = 12; $timer.Stop(); $form.Close() })
$timer.Start()
$form.Add_Shown({ $form.Activate() })
[void]$form.ShowDialog()
$timer.Dispose()

if ($script:choice -eq 10) {
  switch ([string]$n.action) {
    'url' {
      $u = [string]$n.url
      if ($u -match '^(https?|jamfselfservice|companyportal):') { try { Start-Process $u } catch { } }
    }
    'restart' {
      & "$env:SystemRoot\System32\shutdown.exe" /r /t 60 /c 'Restarting in 1 minute, as you asked. Save your work.' | Out-Null
    }
  }
}
exit $script:choice
