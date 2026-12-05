<#
  Unit tests of the remote lock logic of OrdinodeAgent.ps1 (docs/remote-lock-windows.md).
  Pester 4.10+ or 5. Everything Windows-only is mocked (registry state, legal notice, scheduled
  tasks, local accounts, WTS sessions, the server), so this also runs with pwsh on Linux/macOS:

    pwsh -NoProfile -Command "Invoke-Pester -Path agents/windows/tests"

  What is tested is the decision logic: state handling, ordering (restore data saved before any
  change), idempotency, rollback, break-glass, exemptions and reporting. The real Windows effects
  are covered by the manual VM checklist in docs/remote-lock-windows.md.
#>

Describe 'Ordinode remote lock' {
  BeforeAll {
    foreach ($name in 'ProgramData', 'ProgramFiles', 'SystemRoot') {
      if (-not [Environment]::GetEnvironmentVariable($name)) { [Environment]::SetEnvironmentVariable($name, [IO.Path]::GetTempPath()) }
    }
    $agent = Join-Path (Split-Path -Parent $PSScriptRoot) 'OrdinodeAgent.ps1'
    . $agent -NoRun
    $ErrorActionPreference = 'Stop'
    # The real function, for the tests of its own logic (it is mocked everywhere else).
    $global:RealRemoveUnlockAccount = ${function:Remove-UnlockAccount}
    $global:RealSaveAgentSettings = ${function:Save-AgentSettings}
    $global:LockTest = @{}
    $global:LockCode = 'ABCD-EFGH-JK23-4567'
    $global:OriginalNotice = [pscustomobject]@{
      caption = [pscustomobject]@{ exists = $true; kind = 'String'; value = 'Company notice' }
      text = [pscustomobject]@{ exists = $false; kind = 'String'; value = '' }
    }
    function global:New-TestSession([int]$Id, [string]$User, [string]$Domain, [string]$Sid) {
      [pscustomobject]@{ Id = $Id; User = $User; Domain = $Domain; Sid = $Sid }
    }
    # What Invoke-OrdinodeLockCheck does with an instruction: the code becomes a SecureString first.
    function Invoke-TestInstruction($Instruction) {
      $secret = ConvertFrom-UnlockCode $Instruction
      Invoke-LockInstruction $Instruction $secret
    }
    function global:ConvertFrom-TestSecret([Security.SecureString]$Secret) { [Net.NetworkCredential]::new('', $Secret).Password }
  }

  BeforeEach {
    $global:LockTest = @{ reg = $null; notice = $global:OriginalNotice; task = $false; accounts = @{}; sessions = @(); log = @(); events = @(); saves = @(); cleanup = @() }
    $script:LockExemptRids = @(500)
    # Registry state, as a JSON round trip (like the real registry values).
    Mock Get-OrdinodeLockState { if ($global:LockTest.reg) { $global:LockTest.reg | ConvertTo-Json -Depth 8 | ConvertFrom-Json } }
    Mock Save-OrdinodeLockState {
      $copy = $State | ConvertTo-Json -Depth 8 | ConvertFrom-Json
      $global:LockTest.reg = $copy
      $global:LockTest.saves += $copy
      $global:LockTest.events += "save:$($copy.Status)"
    }
    Mock Remove-OrdinodeLockState { $global:LockTest.reg = $null; $global:LockTest.events += 'remove-state' }
    Mock Get-LegalNotice { $global:LockTest.notice | ConvertTo-Json -Depth 5 | ConvertFrom-Json }
    Mock Set-LegalNotice {
      $global:LockTest.notice = [pscustomobject]@{ caption = [pscustomobject]@{ exists = $true; kind = 'String'; value = $Caption }; text = [pscustomobject]@{ exists = $true; kind = 'String'; value = $Text } }
      $global:LockTest.events += 'set-notice'
    }
    Mock Restore-LegalNotice { $global:LockTest.notice = $Saved; $global:LockTest.events += 'restore-notice' }
    Mock Register-LockEnforcerTask { $global:LockTest.task = $true; $global:LockTest.events += 'register-task' }
    Mock Unregister-LockEnforcerTask { $global:LockTest.task = $false; $global:LockTest.events += 'unregister-task' }
    Mock Test-LockEnforcerTask { $global:LockTest.task }
    Mock New-UnlockAccount { $sid = 'S-1-5-21-1-2-3-1050'; $global:LockTest.accounts[$sid] = (ConvertFrom-TestSecret $Password); $global:LockTest.events += 'new-account'; $sid }
    Mock Get-PendingAccountCleanup { @($global:LockTest.cleanup) }
    Mock Set-PendingAccountCleanup { $global:LockTest.cleanup = @($Sids) }
    Mock Remove-UnlockAccount { $global:LockTest.accounts.Remove($Sid); $global:LockTest.events += "remove-account:$Sid" }
    Mock Get-InteractiveSessions { $global:LockTest.sessions }
    Mock Invoke-SessionLogoff { $global:LockTest.events += "logoff:$Id"; $global:LockTest.sessions = @($global:LockTest.sessions | Where-Object { $_.Id -ne $Id }) }
    Mock Send-SessionMessage { }
    Mock Wait-SessionsEnded { }
    Mock Start-Sleep { }
    Mock Write-AgentLog { $global:LockTest.log += $Message }
    Mock Invoke-Ordinode { throw 'no server in this test' }
  }

  Context 'lock' {
    It 'records the previous legal notice before changing anything, then locks and signs sessions out' {
      $env:COMPUTERNAME = 'PC-LAB-1'
      $global:LockTest.sessions = @(
        (New-TestSession 2 'alice' 'AzureAD' $null),
        (New-TestSession 3 'Administrator' 'PC-LAB-1' 'S-1-5-21-10-20-30-500'),
        (New-TestSession 4 'bob' 'CONTOSO' 'S-1-5-21-7-8-9-1104')
      )
      $r = Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = "Call IT`nnow"; unlock_code = $global:LockCode })
      $r | Should -BeNullOrEmpty

      # The restore data is durable before the first change.
      $global:LockTest.events[0] | Should -Be 'save:locking'
      $global:LockTest.saves[0].Restore.caption.value | Should -Be 'Company notice'
      $global:LockTest.saves[0].Restore.text.exists | Should -Be $false
      ([array]::IndexOf($global:LockTest.events, 'set-notice')) | Should -BeGreaterThan 0

      $s = $global:LockTest.reg
      $s.Status | Should -Be 'locked'
      $s.LockId | Should -Be 'L1'
      $s.Message | Should -Be "Call IT`r`nnow"
      $s.BreakGlass | Should -Be 'ready'
      $s.UnlockAccountSid | Should -Be 'S-1-5-21-1-2-3-1050'
      $s.PendingReport.status | Should -Be 'locked'
      $s.PendingReport.break_glass | Should -Be 'ready'
      $global:LockTest.notice.text.value | Should -Be "Call IT`r`nnow"
      $global:LockTest.notice.caption.value | Should -Be $LockCaption
      $global:LockTest.task | Should -Be $true
      $global:LockTest.accounts['S-1-5-21-1-2-3-1050'] | Should -Be $global:LockCode

      # Everyone signed out except the computer's own built-in Administrator.
      $global:LockTest.events | Should -Contain 'logoff:2'
      $global:LockTest.events | Should -Contain 'logoff:4'
      $global:LockTest.events | Should -Not -Contain 'logoff:3'
      # The code is never logged.
      ($global:LockTest.log -join "`n") | Should -Not -Match 'ABCD-EFGH'
    }

    It 'is idempotent: the same lock again only enforces' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.sessions = @(New-TestSession 5 'carol' 'AzureAD' $null)
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm' }) | Out-Null
      Assert-MockCalled New-UnlockAccount -Times 1 -Exactly -Scope It
      $global:LockTest.events | Should -Contain 'logoff:5'
      $global:LockTest.reg.Status | Should -Be 'locked'
      $global:LockTest.reg.UnlockAccountSid | Should -Be 'S-1-5-21-1-2-3-1050'
    }

    It 'keeps the ORIGINAL legal notice when a new lock replaces an older one' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'first'; unlock_code = $global:LockCode }) | Out-Null
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L2'; message = 'second'; unlock_code = 'WXYZ-2345-ABCD-6789' }) | Out-Null
      $global:LockTest.reg.LockId | Should -Be 'L2'
      $global:LockTest.reg.Restore.caption.value | Should -Be 'Company notice'
      $global:LockTest.events | Should -Contain 'remove-account:S-1-5-21-1-2-3-1050'
      $global:LockTest.notice.text.value | Should -Be 'second'
    }

    It 'rolls everything back and reports failed when the lock task cannot be registered' {
      Mock Register-LockEnforcerTask { throw 'Access is denied' }
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.notice.caption.value | Should -Be 'Company notice'
      $global:LockTest.notice.text.exists | Should -Be $false
      $global:LockTest.reg.Status | Should -Be 'unlocked'
      $global:LockTest.reg.PendingReport.status | Should -Be 'failed'
      $global:LockTest.reg.PendingReport.error | Should -Match 'Access is denied'
      Assert-MockCalled New-UnlockAccount -Times 0 -Exactly -Scope It
      Assert-MockCalled Invoke-SessionLogoff -Times 0 -Exactly -Scope It
    }

    It 'still locks when the break-glass account cannot be created, and says so' {
      Mock New-UnlockAccount { throw 'The password does not meet the password policy requirements.' }
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.reg.Status | Should -Be 'locked'
      $global:LockTest.reg.BreakGlass | Should -Be 'unavailable'
      $global:LockTest.reg.PendingReport.break_glass | Should -Be 'unavailable'
      $global:LockTest.reg.PendingReport.error | Should -Match 'password policy'
      $global:LockTest.reg.PendingReport.error | Should -Not -Match 'ABCD'
    }

    It 'ignores a malformed unlock code (no account) and refuses a malformed lock id' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = 'abc; Remove-Item C:\' }) | Out-Null
      Assert-MockCalled New-UnlockAccount -Times 0 -Exactly -Scope It
      $global:LockTest.reg.BreakGlass | Should -Be 'unavailable'
      { Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = '..\..\x'; message = 'm' }) } | Should -Throw
    }
  }

  Context 'unlock' {
    BeforeEach {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.events = @()
    }

    It 'restores the legal notice, removes the account and then the task, and reports' {
      $r = Invoke-TestInstruction ([pscustomobject]@{ action = 'unlock'; id = 'L1' })
      $r | Should -BeNullOrEmpty
      $global:LockTest.notice.caption.value | Should -Be 'Company notice'
      $global:LockTest.notice.text.exists | Should -Be $false
      $global:LockTest.accounts.Count | Should -Be 0
      $global:LockTest.task | Should -Be $false
      $global:LockTest.events[-1] | Should -Be 'unregister-task'
      $global:LockTest.reg.Status | Should -Be 'unlocked'
      $global:LockTest.reg.PendingReport.status | Should -Be 'unlocked'
      $global:LockTest.reg.PendingReport.unlocked_via | Should -Be 'console'
      # Repeated unlock: the pending report covers it.
      Invoke-TestInstruction ([pscustomobject]@{ action = 'unlock'; id = 'L1' }) | Should -BeNullOrEmpty
    }

    It 'answers an unlock of a lock it does not apply with an immediate report and changes nothing' {
      $r = Invoke-TestInstruction ([pscustomobject]@{ action = 'unlock'; id = 'OTHER' })
      $r.id | Should -Be 'OTHER'
      $r.status | Should -Be 'unlocked'
      $global:LockTest.reg.Status | Should -Be 'locked'
      $global:LockTest.reg.LockId | Should -Be 'L1'
    }

    It 'unlocks on a break-glass sign-in, signs only that session out and never re-applies the lock' {
      $global:LockTest.sessions = @((New-TestSession 7 'OrdinodeUnlock' 'PC-LAB-1' 'S-1-5-21-1-2-3-1050'), (New-TestSession 8 'eve' 'AzureAD' $null))
      Invoke-LockEnforcement
      $global:LockTest.events | Should -Contain 'logoff:7'
      $global:LockTest.events | Should -Not -Contain 'logoff:8'
      $global:LockTest.reg.Status | Should -Be 'unlocked'
      $global:LockTest.reg.PendingReport.unlocked_via | Should -Be 'break_glass'
      $global:LockTest.task | Should -Be $false
      $global:LockTest.accounts.Count | Should -Be 0
      # The server has not heard of it yet and still says lock L1 (with the code): ignored.
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.reg.Status | Should -Be 'unlocked'
      Assert-MockCalled New-UnlockAccount -Times 1 -Exactly -Scope It
    }

    It 'does not treat a domain account named OrdinodeUnlock as the break-glass account' {
      $global:LockTest.sessions = @(New-TestSession 9 'OrdinodeUnlock' 'CONTOSO' 'S-1-5-21-5-5-5-2222')
      Invoke-LockEnforcement
      $global:LockTest.events | Should -Contain 'logoff:9'
      $global:LockTest.reg.Status | Should -Be 'locked'
    }

    It 'uninstall/upgrade (-NoReport) forgets the lock after restoring everything' {
      Disable-OrdinodeLock -Via 'local' -NoReport
      $global:LockTest.reg | Should -BeNullOrEmpty
      $global:LockTest.task | Should -Be $false
      $global:LockTest.notice.caption.value | Should -Be 'Company notice'
    }
  }

  Context 'enforcement' {
    It 'removes a left-over lock task when there is no lock, and signs nobody out' {
      $global:LockTest.task = $true
      $global:LockTest.sessions = @(New-TestSession 2 'alice' 'AzureAD' $null)
      Invoke-LockEnforcement
      $global:LockTest.task | Should -Be $false
      Assert-MockCalled Invoke-SessionLogoff -Times 0 -Exactly -Scope It
    }

    It 're-creates a deleted lock task and re-sets an overwritten legal notice while locked' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'locked!'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.task = $false
      $global:LockTest.notice = $global:OriginalNotice   # Group Policy rewrote it
      Invoke-LockEnforcement
      $global:LockTest.task | Should -Be $true
      $global:LockTest.notice.text.value | Should -Be 'locked!'
    }

    It 'exempts only the RID-500 account of this computer' {
      $env:COMPUTERNAME = 'PC-LAB-1'
      Test-LockExemptSession (New-TestSession 1 'Administrator' 'PC-LAB-1' 'S-1-5-21-1-2-3-500') | Should -Be $true
      Test-LockExemptSession (New-TestSession 1 'Administrator' 'CONTOSO' 'S-1-5-21-4-5-6-500') | Should -Be $false
      Test-LockExemptSession (New-TestSession 1 'admin2' 'PC-LAB-1' 'S-1-5-21-1-2-3-1001') | Should -Be $false
      Test-LockExemptSession (New-TestSession 1 'x' 'PC-LAB-1' $null) | Should -Be $false
      # The rule is one setting ($LockExemptRids), a default pending the owner's decision.
      $script:LockExemptRids = @(500, 1001)
      Test-LockExemptSession (New-TestSession 1 'admin2' 'PC-LAB-1' 'S-1-5-21-1-2-3-1001') | Should -Be $true
      $script:LockExemptRids = @()
      Test-LockExemptSession (New-TestSession 1 'Administrator' 'PC-LAB-1' 'S-1-5-21-1-2-3-500') | Should -Be $false
    }
  }

  Context 'messages' {
    It 'cleans the sign-in screen message' {
      ConvertTo-LockMessage "  Hello`r`nworld`0`a  " | Should -Be "Hello`r`nworld"
      ConvertTo-LockMessage '' | Should -Be $DefaultLockMessage
      ConvertTo-LockMessage $null | Should -Be $DefaultLockMessage
      (ConvertTo-LockMessage ('x' * 900)).Length | Should -Be 500
      ConvertTo-LockMessage ("Call " + [char]0x202e + "TI" + [char]0x202c + " now" + [char]0x2066 + "!" + [char]0x2069) | Should -Be 'Call TI now!'
    }

    It 'turns the unlock code into a SecureString and removes it from the instruction' {
      $i = [pscustomobject]@{ action = 'lock'; id = 'L1'; unlock_code = $global:LockCode }
      $secret = ConvertFrom-UnlockCode $i
      $secret | Should -BeOfType ([Security.SecureString])
      ConvertFrom-TestSecret $secret | Should -Be $global:LockCode
      $i.PSObject.Properties['unlock_code'] | Should -BeNullOrEmpty
      ConvertFrom-UnlockCode ([pscustomobject]@{ unlock_code = $global:LockCode.ToLower() }) | Should -BeNullOrEmpty
      ConvertFrom-UnlockCode ([pscustomobject]@{ unlock_code = 'x; calc' }) | Should -BeNullOrEmpty
      ConvertFrom-UnlockCode ([pscustomobject]@{ action = 'none' }) | Should -BeNullOrEmpty
    }
  }

  Context 'talking to the server' {
    It 'asks with the applied lock id, enforces offline, and keeps the report for later' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.sessions = @(New-TestSession 2 'alice' 'AzureAD' $null)
      Mock Get-StatusCode { 0 }
      Invoke-OrdinodeLockCheck 'cert'
      Assert-MockCalled Invoke-Ordinode -ParameterFilter { $Method -eq 'Get' -and $Path -eq '/lock?applied=L1' } -Times 1 -Scope It
      $global:LockTest.events | Should -Contain 'logoff:2'
      $global:LockTest.reg.PendingReport.status | Should -Be 'locked'
    }

    It 'sends the pending report, then forgets an unlocked state' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      Invoke-TestInstruction ([pscustomobject]@{ action = 'unlock'; id = 'L1' }) | Out-Null
      $global:LockTest.posts = @()
      Mock Invoke-Ordinode {
        if ($Method -eq 'Post') { $global:LockTest.posts += [pscustomobject]@{ Path = $Path; Body = $Body }; return $null }
        return [pscustomobject]@{ action = 'none' }
      }
      Invoke-OrdinodeLockCheck 'cert'
      $global:LockTest.posts[0].Path | Should -Be '/lock/L1/result'
      $global:LockTest.posts[0].Body.status | Should -Be 'unlocked'
      $global:LockTest.posts[0].Body.unlocked_via | Should -Be 'console'
      $global:LockTest.reg | Should -BeNullOrEmpty
      Assert-MockCalled Invoke-Ordinode -ParameterFilter { $Method -eq 'Get' -and $Path -eq '/lock?applied=' } -Times 1 -Scope It
    }

    It 'retries a report after a server error and drops one the server refuses' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      Mock Get-StatusCode { 503 }
      Send-PendingLockReport 'cert'
      $global:LockTest.reg.PendingReport.status | Should -Be 'locked'
      Mock Get-StatusCode { 400 }
      Send-PendingLockReport 'cert'
      $global:LockTest.reg.PendingReport | Should -BeNullOrEmpty
      $global:LockTest.reg.Status | Should -Be 'locked'
    }

    It 'applies a lock from the server end to end' {
      $global:LockTest.posts = @()
      Mock Invoke-Ordinode {
        if ($Method -eq 'Post') { $global:LockTest.posts += [pscustomobject]@{ Path = $Path; Body = $Body }; return $null }
        return [pscustomobject]@{ action = 'lock'; id = 'L9'; message = 'Stolen?'; unlock_code = $global:LockCode }
      }
      Invoke-OrdinodeLockCheck 'cert'
      $global:LockTest.reg.LockId | Should -Be 'L9'
      $global:LockTest.posts.Count | Should -Be 1
      $global:LockTest.posts[0].Body.status | Should -Be 'locked'
      $global:LockTest.posts[0].Body.break_glass | Should -Be 'ready'
      $global:LockTest.reg.PendingReport | Should -BeNullOrEmpty
    }
  }

  Context 'concurrency (one process at a time, state re-read inside the mutex)' {
    It 'an enforcer that waited for the mutex while an unlock ran does not re-apply the lock' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'locked!'; unlock_code = $global:LockCode }) | Out-Null
      $global:LockTest.sessions = @(New-TestSession 2 'alice' 'AzureAD' $null)
      $global:LockTest.events = @()
      $global:LockTest.raced = $false
      # The other process (a console unlock) holds the mutex first and finishes; then we run.
      Mock Use-LockMutex {
        if (-not $global:LockTest.raced) { $global:LockTest.raced = $true; Invoke-TestInstruction ([pscustomobject]@{ action = 'unlock'; id = 'L1' }) | Out-Null }
        & $Script
      }
      Use-LockMutex { Invoke-LockEnforcement }
      $global:LockTest.notice.caption.value | Should -Be 'Company notice'
      $global:LockTest.notice.text.exists | Should -Be $false
      $global:LockTest.task | Should -Be $false
      $global:LockTest.events | Should -Not -Contain 'set-notice'
      $global:LockTest.events | Should -Not -Contain 'logoff:2'
    }

    It 'two processes applying the same lock create one account and keep the original notice' {
      $instruction = { [pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'locked!'; unlock_code = $global:LockCode } }
      $global:LockTest.raced = $false
      Mock Use-LockMutex {
        if (-not $global:LockTest.raced) { $global:LockTest.raced = $true; Invoke-TestInstruction (& $instruction) | Out-Null }
        & $Script
      }
      $secret = ConvertFrom-UnlockCode (& $instruction)
      Use-LockMutex { Invoke-LockInstruction (& $instruction) $secret } | Out-Null
      Assert-MockCalled New-UnlockAccount -Times 1 -Exactly -Scope It
      Assert-MockCalled Remove-UnlockAccount -Times 0 -Exactly -Scope It
      $global:LockTest.reg.Restore.caption.value | Should -Be 'Company notice'
      $global:LockTest.reg.Restore.text.exists | Should -Be $false
    }

    It 'keeps a report that changed while the previous one was being sent' {
      Mock Use-LockMutex { & $Script }
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      Mock Invoke-Ordinode {
        # While "locked" is being reported, a break-glass unlock happens in another process.
        $global:LockTest.sessions = @(New-TestSession 7 'OrdinodeUnlock' 'PC-LAB-1' 'S-1-5-21-1-2-3-1050')
        Invoke-LockEnforcement
        $null
      }
      Send-PendingLockReport 'cert'
      $global:LockTest.reg.PendingReport.status | Should -Be 'unlocked'
      $global:LockTest.reg.PendingReport.unlocked_via | Should -Be 'break_glass'
    }
  }

  Context 'the real mutex' {
    It 'runs the script block, returns its output and is re-entrant' {
      (Use-LockMutex { 40 + 2 }) | Should -Be 42
      (Use-LockMutex { Use-LockMutex { 'inner' } }) | Should -Be 'inner'
    }
  }

  Context 'break-glass account cleanup' {
    It 'keeps the SID of an account that could not be deleted and retries later' {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      Mock Remove-UnlockAccount { throw 'The user is logged on' }
      Invoke-TestInstruction ([pscustomobject]@{ action = 'unlock'; id = 'L1' }) | Out-Null
      $global:LockTest.reg.Status | Should -Be 'unlocked'
      $global:LockTest.reg.PendingReport.error | Should -Match 'not deleted yet'
      $global:LockTest.cleanup | Should -Contain 'S-1-5-21-1-2-3-1050'
      Mock Remove-UnlockAccount { $global:LockTest.events += "remove-account:$Sid" }
      Invoke-PendingAccountCleanup
      $global:LockTest.cleanup.Count | Should -Be 0
      $global:LockTest.events | Should -Contain 'remove-account:S-1-5-21-1-2-3-1050'
    }
  }

  Context 'a 401 never releases the lock' {
    BeforeEach {
      Invoke-TestInstruction ([pscustomobject]@{ action = 'lock'; id = 'L1'; message = 'm'; unlock_code = $global:LockCode }) | Out-Null
      Mock Get-StatusCode { 401 }
      Mock Update-OrdinodeCertificate { $global:LockTest.events += 'renew' }
      $global:LockTest.sessions = @(New-TestSession 2 'alice' 'AzureAD' $null)
    }

    It 'stays locked and keeps enforcing whatever the reason, however long, whatever the clock' {
      Mock Get-Date { [DateTime]::new(2031, 1, 1, 0, 0, 0, [DateTimeKind]::Utc) }
      foreach ($reason in 'agent_revoked', 'agent_unknown', 'unauthorized', '') {
        Mock Get-ErrorReason { $reason }.GetNewClosure()
        for ($i = 0; $i -lt 10; $i++) { Invoke-OrdinodeLockCheck ([pscustomobject]@{ NotAfter = [DateTime]::MaxValue }) }
      }
      $global:LockTest.reg.Status | Should -Be 'locked'
      $global:LockTest.task | Should -Be $true
      $global:LockTest.events | Should -Contain 'logoff:2'
      $global:LockTest.events | Should -Not -Contain 'renew'
    }

    It 'renews after a lost renewal response (cert_superseded) and stays locked' {
      Mock Get-ErrorReason { 'cert_superseded' }
      Invoke-OrdinodeLockCheck ([pscustomobject]@{ NotAfter = [DateTime]::MaxValue })
      $global:LockTest.events | Should -Contain 'renew'
      $global:LockTest.reg.Status | Should -Be 'locked'
    }
  }

  Context 'error parsing' {
    It 'reads the reason code from the error body' {
      $err = [pscustomobject]@{ ErrorDetails = [pscustomobject]@{ Message = '{"error":{"code":"agent_revoked","message":"unauthorized"}}' } }
      Get-ErrorReason $err | Should -Be 'agent_revoked'
      Get-ErrorReason ([pscustomobject]@{ ErrorDetails = [pscustomobject]@{ Message = 'not json' } }) | Should -Be ''
      Get-ErrorReason ([pscustomobject]@{}) | Should -Be ''
    }
  }

  Context 'deleting the break-glass account' {
    BeforeAll {
      foreach ($n in 'Get-LocalUser', 'Remove-LocalUser', 'Disable-LocalUser', 'Get-CimInstance', 'Remove-CimInstance') {
        if (-not (Get-Command $n -ErrorAction SilentlyContinue)) { Set-Item -Path "function:global:$n" -Value { param([Parameter(ValueFromRemainingArguments = $true)]$Rest) } }
      }
    }
    BeforeEach {
      $global:LockTest.native = @()
      Mock Initialize-NativeApi { }
      Mock Get-LocalUser { [pscustomobject]@{ SID = 'S-1-5-21-1-2-3-1050' } }
      Mock Get-CimInstance { }
      Mock Remove-ItemProperty { }
    }

    It 'removes the logon rights only after the account is gone' {
      Mock Remove-LocalUser { }
      Mock Disable-LocalUser { }
      & $global:RealRemoveUnlockAccount 'S-1-5-21-1-2-3-1050'
      Assert-MockCalled Initialize-NativeApi -Times 1 -Exactly -Scope It   # rights removed after the delete
      Assert-MockCalled Remove-LocalUser -Times 1 -Exactly -Scope It
      Assert-MockCalled Disable-LocalUser -Times 0 -Exactly -Scope It
    }

    It 'disables an account it cannot delete, keeps its rights and throws' {
      Mock Remove-LocalUser { throw 'in use' }
      Mock Disable-LocalUser { }
      { & $global:RealRemoveUnlockAccount 'S-1-5-21-1-2-3-1050' } | Should -Throw 'not deleted, disabled: in use'
      Assert-MockCalled Disable-LocalUser -Times 1 -Exactly -Scope It
      Assert-MockCalled Initialize-NativeApi -Times 0 -Exactly -Scope It   # rights untouched
    }
  }

  Context 'mutex timeout' {
    It 'skips the step when another process holds the mutex, unless -Force' {
      $LockMutexTimeout = [TimeSpan]::FromMilliseconds(300)
      $held = New-Object Threading.ManualResetEventSlim($false)
      $ps = [powershell]::Create()
      [void]$ps.AddScript('param($n, $e) $m = New-Object Threading.Mutex($false, $n); [void]$m.WaitOne(); $e.Set(); Start-Sleep -Seconds 3; $m.ReleaseMutex()').AddArgument($LockMutexName).AddArgument($held)
      $h = $ps.BeginInvoke()
      $held.Wait([TimeSpan]::FromSeconds(20)) | Should -Be $true
      try {
        (Use-LockMutex { 'ran' }) | Should -BeNullOrEmpty
        ($global:LockTest.log -join "`n") | Should -Match 'skipped until the next check'
        (Use-LockMutex -Force { 'forced' }) | Should -Be 'forced'
      } finally {
        [void]$ps.EndInvoke($h); $ps.Dispose()
      }
    }
  }

  Context 'certificate renewal (one at a time, never keeping a revoked certificate)' {
    BeforeEach {
      $global:LockTest.renews = 0
      $global:LockTest.saved = @()
      $script:Settings = [pscustomobject]@{ cert_thumbprint = 'OLD'; agent_id = 'a1'; server_url = 'https://x' }
      Mock Read-AgentSettings { [pscustomobject]@{ cert_thumbprint = $global:LockTest.diskThumb; agent_id = 'a1' } }
      Mock New-AgentCsr { @{ Csr = 'csr'; Enrollment = $null } }
      Mock Invoke-Ordinode { $global:LockTest.renews++; [pscustomobject]@{ certificate = 'NEWCERT' } }
      Mock Install-AgentCertificate { 'NEW' }
      Mock Save-AgentSettings { $global:LockTest.saved += $Settings.cert_thumbprint }
      Mock Remove-AgentCertificate { $global:LockTest.events += "remove-cert:$Thumbprint" }
      Mock Remove-AgentPendingRequests { }
      $global:LockTest.diskThumb = 'OLD'
    }

    It 'renews, saves the new thumbprint, then removes the old certificate' {
      Update-OrdinodeCertificate ([pscustomobject]@{ Thumbprint = 'OLD' })
      $global:LockTest.renews | Should -Be 1
      $global:LockTest.saved | Should -Be @('NEW')
      $global:LockTest.events | Should -Contain 'remove-cert:OLD'
    }

    It 'stops when another process already renewed (settings on disk changed)' {
      $global:LockTest.diskThumb = 'OTHER'
      Update-OrdinodeCertificate ([pscustomobject]@{ Thumbprint = 'OLD' })
      $global:LockTest.renews | Should -Be 0
      $script:Settings.cert_thumbprint | Should -Be 'OTHER'
    }

    It 'skips while another process holds Global\OrdinodeRenew' {
      $RenewMutexTimeout = [TimeSpan]::FromMilliseconds(300)
      $held = New-Object Threading.ManualResetEventSlim($false)
      $ps = [powershell]::Create()
      [void]$ps.AddScript('param($n, $e) $m = New-Object Threading.Mutex($false, $n); [void]$m.WaitOne(); $e.Set(); Start-Sleep -Seconds 3; $m.ReleaseMutex()').AddArgument($RenewMutexName).AddArgument($held)
      $h = $ps.BeginInvoke()
      $held.Wait([TimeSpan]::FromSeconds(20)) | Should -Be $true
      try {
        Update-OrdinodeCertificate ([pscustomobject]@{ Thumbprint = 'OLD' })
        $global:LockTest.renews | Should -Be 0
        ($global:LockTest.log -join "`n") | Should -Match 'Renew: another Ordinode process kept the mutex'
      } finally { [void]$ps.EndInvoke($h); $ps.Dispose() }
    }

    It 'heals an interrupted renewal: a newer certificate of the same agent wins' {
      $t0 = [DateTime]::new(2026, 1, 1)
      Mock Get-AgentCertificatesInStore { @(
        [pscustomobject]@{ Thumbprint = 'OLD'; Subject = 'CN=ordinode-agent:a1'; Issuer = 'CN=Ordinode CA'; NotBefore = $t0 },
        [pscustomobject]@{ Thumbprint = 'NEW'; Subject = 'CN=ordinode-agent:a1'; Issuer = 'CN=Ordinode CA'; NotBefore = $t0.AddDays(60) },
        [pscustomobject]@{ Thumbprint = 'EVIL'; Subject = 'CN=ordinode-agent:a1'; Issuer = 'CN=Someone Else'; NotBefore = $t0.AddDays(90) },
        [pscustomobject]@{ Thumbprint = 'OTHERAGENT'; Subject = 'CN=ordinode-agent:a2'; Issuer = 'CN=Ordinode CA'; NotBefore = $t0.AddDays(99) }) }
      (Get-AgentCertificate).Thumbprint | Should -Be 'NEW'
      $global:LockTest.saved | Should -Be @('NEW')
    }

    It 'writes agent.json atomically (temporary file, then replace)' {
      $dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
      [void](New-Item -ItemType Directory -Path $dir)
      try {
        $SettingsPath = Join-Path $dir 'agent.json'
        Set-Content -LiteralPath $SettingsPath -Value '{"cert_thumbprint":"OLD"}'
        & $global:RealSaveAgentSettings ([pscustomobject]@{ cert_thumbprint = 'NEW' })
        (Get-Content -LiteralPath $SettingsPath -Raw | ConvertFrom-Json).cert_thumbprint | Should -Be 'NEW'
        Test-Path -LiteralPath "$SettingsPath.tmp" | Should -Be $false
      } finally { Remove-Item -Recurse -Force $dir }
    }
  }
}
