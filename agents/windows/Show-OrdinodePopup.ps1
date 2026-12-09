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
  App update prompts (patch jobs) also carry close_processes: the app's process names. When the user
  clicks "Update now" (or, for an update that cannot wait, when they click "In 5 minutes" and the 5
  minutes are over, or nobody answers), the popup asks those apps to close the normal way
  (CloseMainWindow: the app can still ask to save), in the user's own session. It never kills them.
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
$form.StartPosition = 'Manual'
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

# Markdown to plain text: **bold** / *italic* / `code` lose their markers,
# [text](url) becomes "text (url)", "- " bullets become "•", "# " headings
# plain lines.
function ConvertFrom-Markdown([string]$Text) {
  $lines = ($Text -replace '\\n', "`n") -split "`r?`n"
  $out = foreach ($line in $lines) {
    $t = $line -replace '^\s*#{1,6}\s+', ''
    $t = $t -replace '^\s*[-*]\s+', ([char]0x2022 + '  ')
    $t = $t -replace '\[([^\]]+)\]\(([^)\s]+)\)', '$1 ($2)'
    $t = $t -replace '\*\*([^*]+)\*\*', '$1' -replace '__([^_]+)__', '$1'
    $t = $t -replace '(?<![\w*])\*([^*\s][^*]*)\*', '$1' -replace '`([^`]+)`', '$1'
    $t
  }
  return ($out -join "`r`n")
}

$body = New-Object System.Windows.Forms.Label
$body.Text = ConvertFrom-Markdown ([string]$n.body)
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
$shownAt = Get-Date
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = [Math]::Max(1000, $seconds * 1000)
$timer.Add_Tick({ $script:choice = 12; $timer.Stop(); $form.Close() })
$timer.Start()
# Grow the window to fit the message (up to 400 px of text).
$textHeight = [Math]::Min(400, $body.GetPreferredSize((New-Object System.Drawing.Size(420, 0))).Height)
$body.Size = New-Object System.Drawing.Size(420, [Math]::Max(40, $textHeight))
$buttonTop = $body.Bottom + 16
$primary.Top = $buttonTop
$later.Top = $buttonTop
$form.ClientSize = New-Object System.Drawing.Size(460, ($buttonTop + 50))

# Position on the screen under the mouse pointer (multiple monitors).
$screen = [System.Windows.Forms.Screen]::FromPoint([System.Windows.Forms.Cursor]::Position).WorkingArea
$pad = 20
$w = $form.Width; $h = $form.Height
$x = $screen.Left + [int](($screen.Width - $w) / 2); $y = $screen.Top + [int](($screen.Height - $h) / 2)
switch ([string]$n.position) {
  'top_left'     { $x = $screen.Left + $pad; $y = $screen.Top + $pad }
  'top'          { $y = $screen.Top + $pad }
  'top_right'    { $x = $screen.Right - $w - $pad; $y = $screen.Top + $pad }
  'left'         { $x = $screen.Left + $pad }
  'right'        { $x = $screen.Right - $w - $pad }
  'bottom_left'  { $x = $screen.Left + $pad; $y = $screen.Bottom - $h - $pad }
  'bottom'       { $y = $screen.Bottom - $h - $pad }
  'bottom_right' { $x = $screen.Right - $w - $pad; $y = $screen.Bottom - $h - $pad }
}
$form.Location = New-Object System.Drawing.Point($x, $y)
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
# App update prompt: close the app politely in this (the user's) session.
$close = @($n.close_processes | Where-Object { [string]$_ -match '^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,60}$' })
if ($close.Count -gt 0) {
  $go = ($script:choice -eq 10) -or ($script:choice -eq 12 -and $n.close_on_timeout -eq $true) -or ($script:choice -eq 11 -and $n.close_on_later -eq $true)
  if ($script:choice -eq 11 -and $go) {
    # "In 5 minutes": wait out the rest of the announced time first.
    $left = $seconds - [int]((Get-Date) - $shownAt).TotalSeconds
    if ($left -gt 0) { Start-Sleep -Seconds ([Math]::Min($left, 3600)) }
  }
  if ($go) {
    $session = (Get-Process -Id $PID).SessionId
    foreach ($p in @(Get-Process -Name $close -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })) {
      try { [void]$p.CloseMainWindow() } catch { }
    }
  }
}
exit $script:choice
