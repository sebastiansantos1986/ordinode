# Remote lock for Windows (through the Ordinode Agent)

GitHub issue #19. Windows MDM has no usable remote lock (Intune's is preview-only; our OMA-DM
`DeviceLock` answers 400 by design, see `internal/windows/omadm/NOTES.md`), so Ordinode locks Windows
PCs with its own agent. macOS keeps using the MDM lock command; the server model is platform-aware
but only Windows is implemented here.

**Status:** server, console and agent are implemented and unit-tested, and the security
review is addressed (see "Security review fixes"). The agent part has **not run on real Windows yet** — use
the pre-production VM checklist at the end before enabling it for real computers.

**Defaults** (pending the owner's decision; each is one switch, listed here so they are easy to
change):

| Decision | Default | Where to change it |
|---|---|---|
| Who may lock / unlock / read codes | admin users and the bootstrap token; **not API tokens** | `adminOnly` on the routes in `internal/api/handlers_fleet.go` |
| Exempt local account | RID 500 (built-in Administrator) of the PC only | `$LockExemptRids` in `OrdinodeAgent.ps1` |
| Desktop window at sign-in | a few seconds (no Explorer kill) | `Invoke-LockEnforcement` |
| Unlock codes on the server | AES-256-GCM when `MDM_SECRETS_KEYS` is set; **without a key: still allowed, stored in clear text, startup warning + console warning** | `MDM_SECRETS_REQUIRED=true` refuses locks without a key instead |
| BitLocker step on lock | none | — |
| Kept unlock code of a forgotten lock | 1 year, or until an admin deletes it | `MDM_REMOTE_LOCK_KEEP_CODE_DAYS` (1–3650) |

## What a lock does

An admin opens a Windows computer that has an active Ordinode Agent, chooses **Lock computer**, enters
the message for the sign-in screen and a reason, and types the computer name. Then:

| When | What happens |
|---|---|
| Console | `POST /api/v1/devices/{id}/remote-lock` → lock record `sent`, audited `remote_lock.lock` with the reason. A one-time unlock code is generated. |
| ≤ 2 min | The agent's 2-minute task asks `GET /agent/v1/lock?applied=<lock id or empty>` (mTLS) and gets `lock` + message + unlock code. |
| Agent | 1. writes `HKLM\SOFTWARE\Ordinode\Lock` (lock id, message, time, **previous legal notice values**) *before* changing anything; 2. sets `LegalNoticeCaption` = "This computer is locked" and `LegalNoticeText` = the message (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`); 3. registers the task **Ordinode Lock** (SYSTEM; triggers: any user logon, session unlock, console/remote connect) running `OrdinodeAgent.ps1 -EnforceLock`; 4. creates the break-glass account (below); 5. shows the message in every session (WTS message box), waits 3 s and signs every session out (`WTSLogoffSession`); 6. reports `locked` (+ break-glass `ready`/`unavailable`). |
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

Trade-off accepted (default, see the table above): a user who signs in gets a desktop for a few seconds
(task start + 3 s message; the WTS/LSA helpers are precompiled by the installer, so the task does not
compile C# at sign-in)
before being signed out. Short-lived, repeated, and enough to read the message — not enough to work.
It is a deterrent and a "return this device" message, not data protection (see Limits).

**Exempt (default):** the built-in Administrator (RID 500) *of this computer* is never signed out
(`$LockExemptRids`). It is disabled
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
4. When the PC is online again the agent reports it; the console shows *Unlocked through: Unlock code at the sign-in screen*,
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
- **Never in a cmdlet parameter on the PC.** The code becomes a SecureString character by character as
  soon as the response arrives and is removed from the response object, so PowerShell module logging
  (event 4103) cannot record it (checklist step 17 verifies this, including Invoke-RestMethod output).
- The account is a standard user (member of Users only, so that "Allow log on locally" applies), hidden
  from the sign-in user list (`Winlogon\SpecialAccounts\UserList`), password never expires and cannot be
  changed, and recognised by its **SID** (a domain account with the same name does nothing). It may only
  sign in at the console: network, Remote Desktop, batch and service logons are denied for it in the LSA
  policy (best effort). The deny entries are removed only once the account is deleted, so no orphaned SID
  stays in policy and a leftover account keeps them.
- If the account cannot be deleted at unlock, it is **disabled** at once and its SID is kept in
  `HKLM\SOFTWARE\Ordinode\PendingAccountCleanup`; every agent check retries the delete. Uninstall keeps
  that value (and warns) when it cannot delete the account either.
- **One agent per code.** The server records the agent the code was delivered to. If another agent of
  the same computer record asks (reinstall, a device-bound enrollment), it gets a **new** code (audited
  `remote_lock.code_rotated`); the old one is never sent again. Device-bound enrollment stays allowed
  while locked (it is how a PC is reinstalled) and revokes the previous agent; that previous agent's
  computer may still be locked with the old code (it keeps enforcing offline, then gets 401). So the old
  code is **not hidden**: Show unlock code lists the current code and, labelled "earlier unlock codes"
  with the replaced agent and time, up to 3 previous codes of the same lock. (Alternative considered:
  hold the rotation back until the new agent reports "locked". Rejected: more state, and it still hides
  the code the old PC has once the new agent reports.)
- **On the server** the code is kept in the lock's settings document (`agent.remote_lock.<device id>`)
  so admins can read it out, **sealed with AES-256-GCM** when `MDM_SECRETS_KEYS` is set
  (`core.SecretSealer`: key id + nonce + ciphertext; AAD = the lock id, so a sealed code cannot be copied
  to another lock; it deliberately does not include the device id, because a lock moves with its agent
  between device records, see below). Known limit: someone who can **write** the database can copy a
  whole sealed record to another device's key and read it there through the API. Binding the AAD to the
  device would need core to re-seal on every move (core has no keys); not done, since database write
  access already allows far worse (e.g. rebinding agent certificates). Keys: `MDM_SECRETS_KEYS="k2026:<base64 32 bytes>,k2025:<...>"` (or
  `MDM_SECRETS_KEYS_FILE`); the first key seals, every listed key opens, and a code sealed with an older
  key (or stored in clear text before a key existed) is re-sealed with the current key the next time it
  is read, and in a one-time pass at server start (`SealStoredCodes`, logged). Generate a key with
  `openssl rand -base64 32`. **Rotation: put the new key first and keep the old key listed until the
  start-up pass has run with the new key and every lock that used the old key has ended** (a forgotten
  lock's tombstone counts as such a lock). A code sealed with a removed key cannot be read: reveal says
  so (409), and the lock is still delivered to the agent, just without break-glass (audited
  `remote_lock.code_unreadable`, once). **Without a key** codes are stored in clear text: the
  server logs a warning at start and the console's Remote lock card says so; `MDM_SECRETS_REQUIRED=true`
  refuses new locks instead. The code is never in the `GET .../remote-lock` response, list views or the
  audit log, and it is **cleared** when the lock ends (unlocked, break-glass used, failed lock, cancelled
  before delivery). It stays readable while an unlock is not confirmed: an offline PC never receives the
  console unlock, so the code is then the user's only way out.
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
| `POST /api/v1/devices/{id}/remote-lock` `{message, reason, confirm_name}` | admin users, bootstrap token | 201 new, 200 already locked/locking (idempotent); 400 non-Windows / no reason / wrong name / message or reason over 500 characters; 409 no active agent, agent older than 2.3.0, or `MDM_SECRETS_REQUIRED` without a key |
| `POST .../remote-lock/unlock` `{reason}` | admin users, bootstrap token | idempotent; 409 not locked |
| `POST .../remote-lock/unlock-code` | admin users, bootstrap token | 409 when no usable code |
| `POST .../remote-lock/forget` `{reason}` | admin users, bootstrap token | 204; only after an unlock request (or a failed lock), 409 otherwise; drops the record so the device can be deleted |
| `GET /agent/v1/lock?applied=` | the device's agent (mTLS) | `{action: lock\|unlock\|none, id, message, unlock_code?}` |
| `POST /agent/v1/lock/{id}/result` `{status, unlocked_via, break_glass, error, at}` | the device's agent | 204; repeats are no-ops |

Viewers get 403 on the POSTs; **API tokens too** (even read-write ones), so a leaked automation token can
neither lock the fleet nor read codes. Audit actions: `remote_lock.lock`, `remote_lock.unlock` (with
`reason`; `repeated=true` for idempotent repeats), `remote_lock.code_revealed`, `remote_lock.code_rotated`,
`remote_lock.reported`, `remote_lock.break_glass_used`, `remote_lock.forgotten`.

Texts: message and reason are limited to 500 **characters** (not bytes; 400 above, as in the console and
OpenAPI); control characters and bidi override characters (U+202A–202E, U+2066–2069) are removed from
what is shown on the sign-in screen and stored in the audit log. An unlock of a lock the agent never
fetched takes effect at once (nothing to undo on the PC).

### Deleting the device or revoking its agent while locked

Not possible: while the lock is queued or applied, or an unlock is not confirmed yet, **deleting the
computer record** (core) and **revoking or deleting its active agent** (including rejecting a pending
link) answer **409** "unlock it first". Otherwise the PC would stay locked forever: its agent would get
401 and keep enforcing, and the console could no longer unlock it or show the code. The console disables
Delete computer record and explains why. Deleting a device clears its lock record (and code).

Approving a pending agent link onto a locked computer is refused as well (409): it would revoke that
computer's agent.

**Moving agents between device records** (link approval, admin link, and the automatic merge of an
agent-only record into its MDM record when the PC enrolls in MDM) **moves the lock record with the
agent** (`core.MoveRemoteLock`, audited `remote_lock.moved`), so the PC stays locked and manageable
under its new record. The merge is never blocked by a lock; a link onto a record that has an engaged
lock of its own is refused (409). The agent-only records these paths delete go through the same guard.
Core and the agent service serialize every lock-record change with one mutex (`core.LockRemoteLocks`),
so a lock cannot start between a delete's check and the delete.

For a PC that will never come back (stolen, lost): **Unlock**, then **Forget lock** (reason and the
typed computer name required, audited `remote_lock.forgotten`). Ordinode stops waiting, so the device
record and agent can be deleted. The lock record becomes a **tombstone** that keeps the (sealed) unlock
code(s): they are shown right away in the Forget dialog (audited as revealed) and stay available
through `POST .../remote-lock/unlock-code` for that device ID even after the record is deleted.

What the PC does if it comes back: while its agent is still accepted (record not deleted, agent not
revoked) it is told to unlock (logged and audited `remote_lock.untracked_unlock`). After the record or
agent is gone its agent gets **401** and the PC **stays locked for good**: a locked PC never releases the
lock on its own (decision, fourth review: an earlier 30-day self-release after repeated 401s kept
creating bypasses and was removed). It is unlocked only by the console, the break-glass code (current or
an earlier one, see "One agent per code") or the exempt local Administrator — so keep the code.

**401 reason codes** (logged by the agent, nothing acts on them): on the lock routes and renew, a 401 for
a certificate this CA really issued to an agent says `agent_revoked`, `agent_unknown` or
`cert_superseded` (the agent renewed and this is its old certificate). Anything else is a bare
`unauthorized`.

**Lost renewal response.** Renew replaces the agent certificate and revokes the old one. If the agent
never gets the response it still holds only the old certificate. The server then lets that **previous**
certificate renew again as long as its successor was never used (marked used at its first
authenticated request), at most 3 times and only within **7 days** after the newest certificate was
issued (audited `agent.renewed` with `via_previous_certificate`); an expired previous certificate
follows the same rule as any expired certificate (locked devices only, < 1 year). This applies to every
agent, locked or not; a locked agent that sees `cert_superseded` on the lock check renews right away.

Renewals are serialized on both sides. Server: `Renew` re-checks, under the agent service mutex, that
the certificate the request authenticated with may still renew, so of two racing renewals only one
wins; the successor's "used" flag is a compare-and-set. Agent: every renewal runs under the named mutex
`Global\OrdinodeRenew` (skipped until the next check if another process holds it), re-reads the
settings inside it, writes `agent.json` atomically (temporary file, then replace), and heals an
interrupted renewal by switching to a newer certificate of the same agent from the same issuer. The
renewal state per agent (`agent.renewal.<id>`) is deleted with the agent.

**Expired agent certificates.** Agent certificates last 90 days and are renewed in the background. A
locked PC that was offline longer than that would otherwise get 401 forever. So the server accepts an
expired agent certificate that is otherwise valid (our CA's signature, client certificate, serial
recorded with this fingerprint, agent template, not revoked, bound to an active agent) on exactly three
routes: the lock check, the lock report and **renew**, and only **up to one year after expiry**.
**Renew** with an expired certificate is allowed only while the agent's device has an active or
unconfirmed remote lock; any other agent with an expired certificate re-enrolls with a token, as
before. The agent renews an expired or nearly expired certificate before anything else. Every other
agent route stays strict. Behind a reverse proxy see the prerequisites below.

**Kept codes (tombstones)** of forgotten locks are kept until an admin deletes them (Remote lock card:
*Delete kept code*, `POST .../remote-lock/delete-kept-code`, audited `remote_lock.tombstone_deleted`) or
for `MDM_REMOTE_LOCK_KEEP_CODE_DAYS` (default **365**), then purged (at start and daily, audited
`remote_lock.tombstone_purged`). The tombstone index entry is written before the tombstone (a failure
fails Forget without changing anything) and re-built at start from the existing devices.

### Prerequisites for using remote lock

- **CA pin on the agents** (`Install-OrdinodeAgent.ps1 -ServerCACertificate`) for every PC that may be
  remote-locked: then only Ordinode itself can answer the agent (lock, unlock, reports). The agent does
  not report whether it is pinned yet, so the console cannot warn per PC; check `pin_server_ca` in
  `C:\ProgramData\Ordinode\agent.json`.
- **Reverse proxy** (client certificate header mode): it must pass client certificates to Ordinode
  **without validating them**, including expired ones, at least on `/agent/v1/renew` and
  `/agent/v1/lock*` — nginx `ssl_verify_client optional_no_ca;`, Caddy `client_auth { mode request }`
  (both as in `deploy/`). A proxy that validates expiry (`ssl_verify_client on`/`optional`, Caddy
  `verify_if_given`/`require_and_verify`) would strand a locked PC that was offline longer than 90 days.
  Listed in docs/OPERATIONS.md (deployment checklist).
- `MDM_SECRETS_KEYS` set (unlock codes encrypted), see above.

The agent protocol is desired state: the agent sends the lock it applies, the server answers what it
should apply. A lost response, a reinstall or a week offline converge on the next check. If the PC
applies a lock the server does not know (device record re-created, lock forgotten), the server tells it to
unlock (fail-open rather than locked forever). A failed lock is rolled back by the agent and not
retried; lock again to retry.

**Not implemented on purpose:** bulk / group lock (the Computers mass-action menu stays macOS-only).
The security review must cover it before one click can lock many PCs.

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
- **One process at a time:** the hourly run, the 2-minute check, the sign-in task and the installer take
  the named mutex `Global\OrdinodeRemoteLock` before applying, undoing or enforcing a lock and read the
  state inside it. A process that cannot get it within 2 minutes skips that step until its next check,
  except the sign-in enforcement, the installer and the uninstaller, which proceed (signing out a locked
  session and restoring sign-in beat waiting). Standard users cannot create `Global\` objects, so they cannot squat the name.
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

## Security review fixes

| Finding | Fix |
|---|---|
| H1 device delete / agent revoke while locked leaves the PC locked forever | 409 "unlock first" in core (device delete) and agentapi (revoke, delete, reject link); lock record cleared on device delete; Forget lock for lost PCs; console disables Delete computer record |
| M1 no cross-process lock on the PC | `Global\OrdinodeRemoteLock` mutex around apply / undo / enforce, state re-read inside; reports cleared only if unchanged |
| M2 code could reach module logging (4103) via ConvertTo-SecureString | SecureString built with AppendChar right after the response; code removed from the response object |
| M3 code delivered to any agent of the device | code bound to the first agent; another agent gets a new code (`remote_lock.code_rotated`) |
| M4 code kept after the lock ended | cleared on unlocked / used / failed lock / cancelled before delivery |
| Re-review H1(a) | link approval onto a locked PC → 409; device-bound enrollment allowed, earlier codes stay revealable (labelled) |
| Re-review H1(b) | lock record moves with the agent (link approval, admin link, MDM merge), audited `remote_lock.moved`; deletions on those paths guarded; one mutex for lock records in core and agentapi |
| Re-review M-a | Forget needs the typed name, shows the codes, keeps a sealed tombstone (revealable after delete); honest texts (the 30-day self-release added then was removed in the fourth pass) |
| Re-review M-b | unreadable code: lock delivered without break-glass, audited once |
| Third pass HIGH | expired agent certificates accepted on lock check / report / renew only; 401 reason codes |
| Third pass LOW | failed merge moves the lock back; tombstone purge; CA pin recommended (documented); AAD transplant limit documented |
| Fifth pass | renewals serialized (server re-check + compare-and-set; agent `Global\OrdinodeRenew`, atomic settings, self-heal); previous-certificate renewal follows the expired rule and a 7-day window; link approval and partial merges keep lock and agent together; renewal state deleted with the agent; stale tombstone index entries dropped at start |
| Fourth pass HIGH | **self-release removed** (a locked PC stays locked); superseded certificates reported as `cert_superseded`, the previous certificate may renew while its successor is unused; expired-certificate renew only for locked devices and < 1 year past expiry; kept codes for 1 year or until deleted, index written first and repaired at start; proxy and CA pin prerequisites |
| Re-review LOW | rights removed only after delete; uninstall keeps PendingAccountCleanup on failure; mutex timeout skips (except sign-in/install/uninstall); start-up sealing pass; key rotation guidance; VM steps 21–23 |
| LOW | 500-character limits (400), bidi stripped, agent < 2.3.0 → 409, break-glass account denied network/RDP/batch/service logon, undeletable account disabled + retried, 3 s instead of 5 s and precompiled helpers, VM checklist steps 15–20 |

## Testing

Automated (all run in CI-like sandboxes, no Windows needed):

- Go: `internal/agentapi/remotelock_review_test.go` (the security review's scenarios as assertions: revoke / delete /
  forget while locked, cleared record, code rotation for another agent, codes cleared, sealed codes with
  key rotation / unknown key / required key, character limits, bidi, agent version),
  `internal/core` `TestDeleteRemoteLockedDevice` and `TestSecretSealer`,
  `internal/agentapi/remotelock_test.go` (lifecycle over real mTLS: lock → deliver with code →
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
  RID-500 exemption (and the configurable RID list), message cleaning incl. bidi, the code as a
  SecureString, reports kept/retried/dropped, offline enforcement, the two mutex interleavings from the
  review (enforcer after an unlock; two concurrent applies) plus the real named mutex, a report that
  changes while being sent, and the undeletable-account retry.

### Pre-production VM checklist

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
14. Safe Mode: boot into Safe Mode while locked and record whether the "Ordinode Lock" task runs there
    (Task Scheduler) and whether sign-in works (documented bypass either way); then boot normally and
    confirm the lock is still enforced. Also run the manual recovery script once and check normal sign-in.
15. Registry ACL: `Get-Acl HKLM:\SOFTWARE\Ordinode\Lock | Format-List` — Users may read only; SYSTEM and
    Administrators full control. Same for `HKLM:\SOFTWARE\Ordinode`.
16. Desktop window: with a stopwatch (or the Security log: logon event 4624 vs. logoff 4634 of the
    session) measure the time from pressing Enter at sign-in to the sign-out, five times, on a cold boot
    and later; note the numbers in the issue. Expect about 5–10 s; check `OrdinodeNative-2.3.0.dll`
    exists in `C:\Program Files\Ordinode`.
17. Module logging: enable PowerShell module logging for `*` (GPO: Administrative Templates › Windows
    Components › Windows PowerShell › Turn on Module Logging, module names `*`) and script block logging,
    lock the PC, then search the Microsoft-Windows-PowerShell/Operational log (events 4103, 4104) for
    the unlock code: it must not appear anywhere (also not in Invoke-RestMethod output records).
18. Break-glass account rights: while locked, `net use \\<pc>\c$ /user:<pc>\OrdinodeUnlock <code>` from
    another machine and an RDP attempt as `.\OrdinodeUnlock` both fail ("logon type not granted");
    after unlock `secedit /export /cfg c:\t.inf` shows no orphaned SID for it.
19. Delete / revoke while locked: in the console Delete computer record is disabled; `DELETE
    /api/v1/devices/<id>` and Revoke on the Agents page answer 409. Unlock, wait for *Unlocked*: both work.
20. Concurrency: while locked, start "Ordinode Agent Popups" and sign in as a standard user at the same
    time, repeatedly; then unlock from the console while signing in: after the unlock the legal notice
    is the original one and the task is gone (no re-applied notice), and only one OrdinodeUnlock account
    ever exists.
21. LSA calls: while locked, `secedit /export /cfg c:\t.inf` lists the OrdinodeUnlock SID under
    SeDenyNetworkLogonRight, SeDenyRemoteInteractiveLogonRight, SeDenyBatchLogonRight and
    SeDenyServiceLogonRight; agent.log has no "denying network/RDP sign-in failed" line. After unlock the
    SID is gone from every right.
22. Precompiled helpers: `C:\Program Files\Ordinode\OrdinodeNative-2.3.0.dll` exists after install,
    agent.log has no "precompiled DLL not loaded, compiling" line at sign-in, and re-running the
    installer while a sign-in task runs succeeds (the DLL is loaded from bytes, not locked).
23. The 3 s pause: the message box appears and the session ends about 3 s later (compare with step 16).
    Also: Forget a locked VM's lock in the console, delete its record, and check the VM stays locked
    for good (also after days of 401 and with its clock moved forward); the kept code unlocks it.
24. Expired certificate (Windows PowerShell 5.1): lock a VM, shut it down, on the server advance time or
    issue the agent a short-lived certificate (lab build), boot the VM after the certificate expired:
    it still receives the lock and renews (agent.log "Renewed the agent certificate"), heartbeats work
    again. The same with an *unlocked* VM: no renewal (re-enroll with a token).
25. Lost renewal response: block the renew response once (e.g. a firewall rule after the request is
    sent, or a lab proxy that drops it); the agent keeps its old certificate, the next lock check logs
    `cert_superseded` and renews; heartbeats work again.
26. 401 parsing on 5.1: revoke an *unlocked* test VM's agent and check agent.log shows the reason
    (`agent_revoked`) from `Get-ErrorReason`.
27. Renewal on 5.1: run the hourly task and the popups task at the same moment with a certificate
    within a day of expiry (lab build): exactly one "Renewed the agent certificate" in agent.log, the
    other logs "kept the mutex" or "already renewed"; `agent.json` is valid JSON afterwards (Move-Item
    -Force replaced it) and no `agent.json.tmp` is left. Then kill the agent process right after the
    certificate is installed (lab build with a pause) and check the next run logs "Using the newer agent
    certificate".

## Open questions for the owner

Answered provisionally by the defaults at the top of this page; one owner decision is already in
(no self-release of a locked PC, see "Deleting the device…"). Still open:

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
