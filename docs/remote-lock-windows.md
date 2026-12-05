# Remote lock for Windows (through the Ordinode Agent)

GitHub issue #19. Windows MDM has no usable remote lock (Intune's is preview-only; our OMA-DM
`DeviceLock` answers 400 by design, see `internal/windows/omadm/NOTES.md`), so Ordinode locks Windows
PCs with its own agent. macOS keeps using the MDM lock command; the server model is platform-aware
but only Windows is implemented here.

**Status:** server, console and agent are implemented and unit-tested. The agent part has **not run on
real Windows yet** — use the VM checklist at the end before enabling it for real computers.

## What a lock does

An admin opens a Windows computer that has an active Ordinode Agent, chooses **Lock computer**, enters
the message for the sign-in screen and a reason, and types the computer name. Then:

| When | What happens |
|---|---|
| Console | `POST /api/v1/devices/{id}/remote-lock` → lock record `sent`, audited `remote_lock.lock` with the reason. A one-time unlock code is generated. |
| ≤ 2 min | The agent's 2-minute task asks `GET /agent/v1/lock?applied=<lock id or empty>` (mTLS) and gets `lock` + message + unlock code. |
| Agent | 1. writes `HKLM\SOFTWARE\Ordinode\Lock` (lock id, message, time, **previous legal notice values**) *before* changing anything; 2. sets `LegalNoticeCaption` = "This computer is locked" and `LegalNoticeText` = the message (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`); 3. registers the task **Ordinode Lock** (SYSTEM; triggers: any user logon, session unlock, console/remote connect) running `OrdinodeAgent.ps1 -EnforceLock`; 4. creates the break-glass account (below); 5. shows the message in every session (WTS message box), waits 5 s and signs every session out (`WTSLogoffSession`); 6. reports `locked` (+ break-glass `ready`/`unavailable`). |
| While locked | The sign-in screen shows the message before anyone can sign in. Anyone who signs in is shown the message and signed out again a few seconds later by the Ordinode Lock task. Every agent check (2 min, also offline) signs out any session again, re-registers a deleted task and re-sets a legal notice that Group Policy overwrote. |
| Unlock | `POST .../remote-lock/unlock` (reason required, audited). At its next check the agent restores the previous legal notice values exactly (or removes them if there were none), deletes the break-glass account and its profile, removes the task (last), and reports `unlocked`. |

The console shows the status (`Lock queued` → `Locking…` → `Locked`, `Unlock queued` → `Unlocked`,
`Lock failed`), who locked/unlocked and why, timestamps, and the break-glass state.

### Why a 2-minute check

The main agent run is hourly (`-IntervalMinutes`, default 60), which is too slow for a lost laptop. The
agent already has a 2-minute SYSTEM task ("Ordinode Agent Popups"); the lock check rides on it, one
small authenticated GET per 2 minutes per PC (the server's agent rate limit is 60 calls/min). No push
channel or new task is needed. The hourly run checks too. Faster (e.g. 30 s) would mean a new
always-running service; not worth it while the agent is a scheduled-task script.

## How sign-in is blocked, and why this way

Mechanism: **legal notice + SYSTEM logon task that signs the session out**. It never touches
accounts, logon rights, credential providers, `Winlogon\Shell`/`Userinit` or the password of any
existing account. Everything it changes is listed in one registry key and undone by deleting one task:

- The worst failure mode is "not locked" (e.g. the task's script is missing → the task fails → users sign
  in normally), never "nobody can ever sign in again".
- Any local administrator, Safe Mode, an MDM/Intune script, or the uninstaller can restore normal sign-in
  by removing the **Ordinode Lock** task (`Unregister-ScheduledTask 'Ordinode Lock'`).

Rejected alternatives:

| Mechanism | Why not |
|---|---|
| Deny "log on locally" for Users / all accounts (secedit) | Can lock out administrators too; restore needs a working session or Safe Mode; Group Policy fights it. Brick risk. |
| Disable all local / cached domain accounts | No way back without another account; Entra accounts cannot be disabled locally. Brick risk. |
| Filter / remove credential providers | A bug leaves no way to type a password at all. Brick risk. |
| Replace the Winlogon shell / userinit | Broken value = black screen for everyone; known malware technique; Task Manager still escapes. |
| Windows "lock workstation" only | The user just unlocks it with their password. |

Trade-off accepted: a user who signs in gets a desktop for a few seconds (task start + 5 s message)
before being signed out. Short-lived, repeated, and enough to read the message — not enough to work.
It is a deterrent and a "return this device" message, not data protection (see Limits).

**Exempt:** the built-in Administrator (RID 500) *of this computer* is never signed out. It is disabled
by default; where IT enables it (ideally with Windows LAPS), it is the documented on-site break-glass for
IT. A domain/Entra account named Administrator is not exempt (checked by SID and domain = computer name).

## Break-glass: the one-time unlock code

For a user who is offline (no network, so the console unlock never arrives) or locked by mistake:

1. An admin opens the computer in the console, **Show unlock code** (admins only; `POST
   .../remote-lock/unlock-code`; audited `remote_lock.code_revealed`; the button is disabled for viewers,
   API tokens get 403). The admin verifies the caller and reads the code, e.g. `7K4M-9QX2-HT3P-W8RD`.
2. At the locked PC's sign-in screen the user chooses **Other user**, types `.\OrdinodeUnlock` as the
   user name and the code as the password (capitals, with the dashes).
3. The Ordinode Lock task sees the break-glass sign-in, signs that session out, restores normal sign-in
   (as for a console unlock), deletes the account and remembers "unlocked via break_glass". The user then
   signs in normally. On first use Windows creates a profile, so this takes up to 1–2 minutes.
4. When the PC is online again the agent reports it; the console shows *Unlocked through: Unlock code*,
   the code is marked used, and audited `remote_lock.break_glass_used`.

Design:

- **Generated server-side** (crypto/rand), 16 characters from a 31-character alphabet without
  look-alikes (no 0/O, 1/I/L) = ~79 bits, in 4 groups. Always contains a letter and a digit, so with the
  dashes it meets Windows' complexity rule (3 of 4 character classes) and minimum lengths up to 19.
- **Single use, per lock.** The account is deleted at the first break-glass sign-in, the server marks the
  code used and never re-sends that lock; a new lock gets a new code. Unlocking from the console also
  deletes the account.
- **Stored hashed on the device.** The agent receives the code only once (while `?applied=` differs
  from the lock id), sets it as the password of the local account `OrdinodeUnlock` and forgets it; on the
  PC only Windows' own password hash in the SAM (SYSTEM-only) exists. The code is never logged or written
  to the lock state. Entering the code needs no custom UI: Windows' own sign-in screen verifies it,
  offline, with the machine's account lockout policy applying to guesses.
- The account is a standard user (member of Users only, so that "Allow log on locally" applies), hidden
  from the sign-in user list (`Winlogon\SpecialAccounts\UserList`), password never expires and cannot be
  changed, and recognised by its **SID** (a domain account with the same name does nothing).
- **On the server** the code is kept in the lock's settings document (`agent.remote_lock.<device id>`)
  so admins can read it out; whoever can read the database can read codes. It is never in the
  `GET .../remote-lock` response, list views or the audit log.
- If the account cannot be created (password policy longer than 19 characters, a foreign account named
  OrdinodeUnlock, local accounts blocked by policy), the lock still applies and the console shows
  *Unlock code: Not available on this PC* with the error. IT then uses the RID-500 account, an
  MDM-run script, or the recovery steps below.

Why not a code prompt in the user's session (a Windows Forms dialog shown at sign-in)? The prompt only
exists after a sign-in, so the locked user would sit in a live desktop behind the dialog for as long as
it is open, and could repeat that indefinitely; and a code typed into a user-owned process has to reach
SYSTEM through some user-writable channel. Using a Windows account keeps the locked user out of any
desktop and lets Windows verify the code.

## States, API and audit

Record per device (`core.RemoteLock`): `action` lock/unlock, `status` sent/locked/unlocked/failed
(`none` = never locked), message, `locked_by`, `lock_reason`, `requested_at`, `delivered_at`,
`locked_at`, `unlock_requested_by`, `unlock_reason`, `unlock_requested_at`, `unlocked_at`,
`unlocked_via` (console / break_glass / local), `break_glass` (ready / unavailable / used),
`code_available`, `error`, `history[]` (last 50 events).

| Route | Who | Notes |
|---|---|---|
| `GET /api/v1/devices/{id}/remote-lock` | everyone signed in | never contains the code |
| `POST /api/v1/devices/{id}/remote-lock` `{message, reason, confirm_name}` | admin users, bootstrap token | 201 new, 200 already locked/locking (idempotent); 400 non-Windows / no reason / wrong name; 409 no active agent |
| `POST .../remote-lock/unlock` `{reason}` | admin users, bootstrap token | idempotent; 409 not locked |
| `POST .../remote-lock/unlock-code` | admin users, bootstrap token | 409 when no usable code |
| `GET /agent/v1/lock?applied=` | the device's agent (mTLS) | `{action: lock\|unlock\|none, id, message, unlock_code?}` |
| `POST /agent/v1/lock/{id}/result` `{status, unlocked_via, break_glass, error, at}` | the device's agent | 204; repeats are no-ops |

Viewers get 403 on the POSTs; **API tokens too** (even read-write ones), so a leaked automation token can
neither lock the fleet nor read codes. Audit actions: `remote_lock.lock`, `remote_lock.unlock` (with
`reason`; `repeated=true` for idempotent repeats), `remote_lock.code_revealed`, `remote_lock.reported`,
`remote_lock.break_glass_used`.

The agent protocol is desired state: the agent sends the lock it applies, the server answers what it
should apply. A lost response, a reinstall or a week offline converge on the next check. If the PC
applies a lock the server does not know (device record deleted and re-created), the server tells it to
unlock (fail-open rather than locked forever). A failed lock is rolled back by the agent and not
retried; lock again to retry.

**Not implemented on purpose:** bulk / group lock (the Computers mass-action menu stays macOS-only).
Shield must review the feature before one click can lock many PCs.

## Offline, reboot, upgrade, uninstall

- **Offline when locked from the console:** nothing happens until the PC reaches the server (the lock
  stays `Lock queued`). Use wipe or BitLocker recovery for a PC that never comes back.
- **Offline while locked:** fully enforced (state in the registry, task at every sign-in, 2-minute
  sweeps keep running offline). Console unlock arrives when it is online again; break-glass works offline.
- **Reboot:** the state and the task survive; the legal notice is shown at boot.
- **Upgrade (re-running Install-OrdinodeAgent.ps1):** restores normal sign-in with the new agent's code,
  then the new agent re-applies the lock within ~2 minutes if the console still says locked (same lock,
  same code). This replaces any lock task of the old version.
- **Uninstall-OrdinodeAgent.ps1:** restores normal sign-in first (with the agent's code, or with built-in
  minimal steps if the agent file is gone), then removes the agent. The console keeps showing the last
  reported state; unlock there to tidy it up.

## Limits (read this before promising anything)

- **Not data protection.** Safe Mode (the lock task is not expected to run there; checklist step 14),
  the Windows Recovery Environment (WinRE), booting another OS from USB, or removing the disk all bypass
  it. **BitLocker (with TPM+PIN or at least a protected WinRE) is the
  real protection.** The console says this next to the lock.
- **Local administrators can undo it** (delete the task, edit the registry) — by design (no brick). A user
  who is a local admin can therefore escape within the few seconds of desktop they get. Lock is meant for
  standard users.
- **A few seconds of desktop** after each sign-in (see above). Unsaved work is lost when sessions are
  signed out.
- **Group Policy / Intune** may set the legal notice too: Ordinode re-sets its message every 2 minutes
  while locked and restores the org's value (captured before the lock) on unlock. A policy refresh can
  briefly show the org's text instead of the lock message.
- The message box before sign-out is best-effort (it disappears with the sign-out).
- The break-glass account's profile may be left in `C:\Users\OrdinodeUnlock` if Windows still had it
  loaded; harmless, delete it manually.
- Entra-joined PCs: "Other user" must be available on the sign-in screen to type `.\OrdinodeUnlock`
  (it is by default). Policies that block local accounts from signing in locally disable break-glass.
- macOS: not covered (use MDM lock). Windows Home: works (no Group Policy), but untested.

## Manual recovery (if something went wrong)

From any administrator session, Safe Mode or an MDM/Intune PowerShell script (as SYSTEM):

```powershell
Unregister-ScheduledTask -TaskName 'Ordinode Lock' -Confirm:$false        # sign-in works again
# Optional tidy-up (the agent does this itself when it can):
$k = 'HKLM:\SOFTWARE\Ordinode\Lock'; (Get-ItemProperty $k).Restore          # previous legal notice values
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' legalnoticecaption, legalnoticetext
Get-LocalUser OrdinodeUnlock -ErrorAction SilentlyContinue | Remove-LocalUser
Remove-Item $k -Recurse
```

Then unlock in the console so it stops asking the agent to lock.

## Testing

Automated (all run in CI-like sandboxes, no Windows needed):

- Go: `internal/agentapi/remotelock_test.go` (lifecycle over real mTLS: lock → deliver with code →
  locked → unlock → unlocked; idempotent repeats; reason / name validation; code shape and that the
  code is never in the public record or audit details; break-glass single use; failure; stale and
  untracked locks; macOS refused; revoked agent; another device's agent cannot see or report the lock),
  `internal/api/remotelock_test.go` (routes, 201/200, error mapping, viewers and API tokens 403).
- PowerShell: `sh agents/windows/check-syntax.sh` (parses every script) and
  `pwsh -NoProfile -Command "Invoke-Pester -Path agents/windows/tests"` (Pester 4.10+ or 5; registry,
  tasks, accounts, WTS and the server are mocked): restore data saved before any change, lock /
  idempotent repeat / replacement keeps the original notice, rollback on failure, break-glass account
  failure still locks, malformed id/code, console unlock ordering (task removed last), unlock of an
  unknown lock, break-glass sign-in (by SID only), never re-applying a break-glass-unlocked lock,
  RID-500 exemption, message cleaning, reports kept/retried/dropped, offline enforcement.

### Manual VM checklist (pending Sebastian's VMs)

Use a Windows 11 VM (and one Windows 10 22H2) with a snapshot, enrolled with the agent from this branch,
a standard user account and the built-in Administrator enabled with a known password (for recovery).
Take a snapshot first.

1. Run `Test-OrdinodeAgent.ps1` as admin: all checks pass, including "WTS session API", "session state
   triggers", "local accounts cmdlets" and "remote lock state: not locked".
2. Record the current `LegalNoticeCaption/Text` (set a custom one on the second VM via `secpol.msc` →
   Interactive logon: Message title/text, to test restore of an existing value incl. multi-line).
3. Sign in as the standard user, open Notepad with unsaved text. Lock from the console (message with two
   lines). Within ~2 min: a message box appears, then the session is signed out. Console: *Locked*,
   break-glass *Ready*. Check `HKLM\SOFTWARE\Ordinode\Lock`, task "Ordinode Lock", local user
   `OrdinodeUnlock` (hidden from the sign-in list), agent.log has no code.
4. The sign-in screen shows "This computer is locked" + the message (check line breaks render).
5. Sign in as the standard user: signed out within ~10 s. Repeat with Remote Desktop and with fast user
   switching (lock with a second user signed in / disconnected): both signed out.
6. Reboot: message still shown; sign-in still signs out.
7. Sign in as the built-in Administrator: **not** signed out (exempt).
8. Disconnect the network. Show the unlock code in the console; at the sign-in screen use Other user →
   `.\OrdinodeUnlock` + code. Within 1–2 min the session ends, the legal notice is back to the recorded
   value, the task and the account are gone. The standard user signs in normally.
9. Reconnect: console shows *Unlocked* via *Unlock code*, code no longer available; audit log has
   `remote_lock.lock`, `code_revealed`, `reported`, `break_glass_used`. Sign in again with the same
   code: fails (account gone).
10. Lock again, then unlock from the console: everything restored within ~2 min, console *Unlocked*.
11. Lock, then run `Install-OrdinodeAgent.ps1` again (upgrade): sign-in works right after; within ~2 min
    the PC is locked again (same lock). Then run `Uninstall-OrdinodeAgent.ps1`: sign-in works, notice
    restored, no task, no account, `HKLM\SOFTWARE\Ordinode` gone.
12. Failure path: as admin, set a password policy minimum length of 24 (`net accounts /minpwlen:24`), lock:
    console *Locked*, break-glass *Not available* with the policy error. Reset the policy, unlock.
13. Group Policy: on a domain/Intune-managed VM with a legal notice policy, lock and run `gpupdate /force`:
    within 2 min the lock message is back; after unlock the policy's text is back.
14. Safe Mode: boot into Safe Mode while locked and confirm sign-in works there (documented bypass), then
    run the manual recovery script and check normal boot has normal sign-in.

## Questions for Sebastian

1. OK that **API tokens cannot lock/unlock** (admin users and the bootstrap token only)? Automation such
   as offboarding scripts would need a user session or the bootstrap token.
2. OK to rely on the **built-in Administrator (RID 500, LAPS)** as the exempt on-site account, or should
   the installer take a list of exempt local accounts?
3. Is a few seconds of desktop per sign-in acceptable, or do you want the locked session's Explorer
   killed immediately as well (more aggressive, more fragile)?
4. Should the server keep unlock codes encrypted with a server key (we have no general secret-encryption
   key today), or is "database access = code access" acceptable?
5. Do you want lock to also force a **BitLocker** step (e.g. rotate the recovery key, or `manage-bde
   -forcerecovery` for a stolen PC)? That is real protection, but a much bigger hammer.
