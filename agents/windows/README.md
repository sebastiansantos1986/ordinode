# Ordinode Agent for Windows

(Ported from the PatchOps Windows agent; see `docs/merge-patchops.md`. Owner: module M4.)

A read-only PowerShell agent. Every hour (and at startup) it reports to Ordinode:

- computer name, serial number, manufacturer and model, CPU architecture
- Windows version, build and update revision (e.g. 10.0.26100.7171, 24H2)
- installed apps (machine-wide and per-user) with versions and publishers
- installed updates (KB numbers), BitLocker status, signed-in user, last reboot, pending reboot

It runs as the "Ordinode Agent" scheduled task under SYSTEM. Apart from **app updates an admin asks
for** (see "App patching" below, only when the server runs with `MDM_APP_PATCHING=true`) it never
installs, removes or changes anything.

## Install on a test PC

1. Copy this folder to the PC (or unzip `Ordinode-Agent-Windows-kit.zip`).
2. Open **PowerShell as administrator** in that folder and run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 `
     -ServerUrl https://<your-ordinode-server> `
     -EnrollmentToken '<enrollment token>'
   ```

   Create the enrollment token in the Ordinode console under **Computers › Agents › Enrollment tokens**.
   It is short-lived (24 hours by default) and is used once. On its first run the agent creates an
   RSA 2048 key **inside the machine key store** with CertEnroll (Microsoft Software Key Storage
   Provider, export policy *none*, access for SYSTEM and Administrators only), sends the certificate
   request (CSR) and the token to `POST /agent/v1/enroll`, and installs the client certificate issued
   by Ordinode's CA on that key in `Cert:\LocalMachine\My`. Every later call uses it for mutual TLS
   (`Invoke-RestMethod -Certificate`). The token is deleted afterwards; there is no shared or default
   token.

   To link the agent to a computer that is already enrolled in Ordinode MDM, create the token *for that
   device* (or let Ordinode install the agent through MDM). With a general token, an agent that reports
   the serial number of an MDM-managed computer stays separate until an administrator approves the link.
   Behind a reverse proxy, the proxy must request client certificates on `/agent/v1/` and forward
   them like it does for `/ManagementServer/MDM.svc` (see `deploy/`).

3. The installer runs a first check-in and prints the result. The PC appears in Ordinode within a minute,
   listed as seen by **Ordinode Agent** (merged with its Intune / CrowdStrike record by serial number).

Options: `-IntervalMinutes 30` (default 60), `-ServerCACertificate .\ordinode-ca.cer` to pin Ordinode's
CA when the server uses a TLS certificate issued by Ordinode itself (`MDM_TLS_AUTO`, see "Trust model"),
and `-AllowHttp` for a lab server without HTTPS.

On MDM-enrolled PCs Ordinode can install the agent itself (signed MSI via
EnterpriseDesktopAppManagement; the MSI is not built yet). The MSI command line then carries
`SERVERURL` and an install ticket (`ENROLLMENTTOKEN=ticket:…`). The ticket is not an enrollment
token: Ordinode accepts it only after the PC has confirmed the MDM install, only once, and it links
the agent to that PC. Until the PC has confirmed the install, enrollment answers 409 and the agent
retries every 30 seconds for 10 minutes, then at its next scheduled run.

## Trust model

**Server certificate.** Without `-ServerCACertificate` the agent uses the normal Windows validation
(machine trust store, host name). With it, the CA is **pinned**:

- The CA file is copied to `C:\ProgramData\Ordinode\server-ca.cer` by the installer only, and only
  from its argument (it must be a CA certificate). The agent never writes or replaces it from a network
  response (the `ca_certificates` of the enrollment response are ignored). Changing the pin means
  reinstalling; reinstalling without `-ServerCACertificate` removes it. Get the CA file from the server
  administrator over a trusted channel.
- For connections to the host of the configured server URL, a certificate is accepted only if .NET
  reports no host name mismatch, the leaf has the **serverAuth** EKU, and the chain (built with the
  serverAuth application policy) ends at **exactly the pinned CA**, even if Windows trusts the
  certificate through another root. Other hosts (e.g. a redirect) get the default Windows validation.
- Ordinode's CA also signs device and agent client certificates. Those never carry serverAuth, never
  carry DNS/IP names and never have a host-like CN (enforced in `internal/pki`), and the Windows MDM
  enrollment accepts only real Windows DeviceIDs (hex or GUID) as certificate CN. So a device or agent
  certificate cannot be presented as the server's, even though it chains to the pinned CA. Only the
  server's own `MDM_TLS_AUTO` certificate has serverAuth.

Compatibility: the pin is now strict. An agent installed with `-ServerCACertificate` that talks to a
server (or reverse proxy) presenting a publicly trusted certificate instead of the `MDM_TLS_AUTO` one is
now rejected; reinstall it without `-ServerCACertificate`. Existing agents keep their old script until
they are reinstalled with this kit.

**Data folder.** A standard user can create folders in `C:\ProgramData`. The installer trusts an
existing `C:\ProgramData\Ordinode` only if it is a real directory (not a junction or symbolic link),
owned by SYSTEM or Administrators, and nobody else has write-type rights on it; otherwise it moves the
folder aside (`Ordinode.untrusted-<timestamp>`, then deletes it with `rmdir /s`, which does not follow
junctions) and recreates it. The folder is then owned by SYSTEM, does not inherit permissions, and only
SYSTEM and Administrators have access. The agent refuses to run if the folder is a reparse point or owned
by anyone else. Log rotation (`agent.log` → `agent.log.old`) deletes a junction or symbolic link planted
in place of either file (the link only) instead of following it.

**Status of these changes:** written without Windows and without `pwsh`; not parsed or run. Run
`Test-OrdinodeAgent.ps1` (it now also checks the folder owner and protection, and that the CA pin rejects
the agent's own client certificate) and test: install with a pre-created user-owned folder, a junction
in place of the folder and of `agent.log.old`, and with `-ServerCACertificate` against an `MDM_TLS_AUTO`
server (accept) and against a server presenting an Ordinode device certificate (reject).

## Check a test PC

The agent has **not been run on a real Windows machine yet**. Before deploying it, run the self-check
from an elevated Windows PowerShell 5.1 in this folder (no Pester needed; it sends nothing):

```powershell
powershell -ExecutionPolicy Bypass -File .\Test-OrdinodeAgent.ps1 -KeyTest
```

It parses every script, checks PowerShell / .NET / CertEnroll / DPAPI, runs the inventory collection,
creates and deletes a throwaway non-exportable key and CSR, and, if the agent is installed, checks the
scheduled task, the folder ACL and that the client certificate's key is not exportable.
`check-syntax.sh` runs the PowerShell parser on non-Windows machines when `pwsh` is installed.

To see exactly what would be sent, without sending anything:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\Ordinode\OrdinodeAgent.ps1" -Inventory
```

## Where things live

| What | Where |
|---|---|
| Agent script | `C:\Program Files\Ordinode\OrdinodeAgent.ps1` (only administrators can change it) |
| Settings (server URL, agent ID, certificate thumbprint) | `C:\ProgramData\Ordinode\agent.json` |
| Enrollment token (until the first enrollment) | `C:\ProgramData\Ordinode\secrets.bin`, encrypted for this computer (DPAPI) |
| Client certificate and key (not exportable) | `Cert:\LocalMachine\My`, subject `CN=ordinode-agent:<agent id>` |
| Pinned Ordinode CA for TLS (only with `-ServerCACertificate`; written only by the installer) | `C:\ProgramData\Ordinode\server-ca.cer` |
| Log | `C:\ProgramData\Ordinode\agent.log` |

`C:\ProgramData\Ordinode` is owned by SYSTEM, does not inherit permissions and is accessible only to
SYSTEM and Administrators (see "Trust model").

## Remove

```powershell
powershell -ExecutionPolicy Bypass -File .\Uninstall-OrdinodeAgent.ps1
```

## Deploying with Intune (later)

Wrap the folder as a Win32 app (`IntuneWinAppUtil.exe`) with install command
`powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 -ServerUrl … -EnrollmentToken …`,
uninstall command `powershell -ExecutionPolicy Bypass -File .\Uninstall-OrdinodeAgent.ps1`, and detection rule
"file exists: `C:\Program Files\Ordinode\OrdinodeAgent.ps1`". If your organisation requires signed scripts,
sign the three `.ps1` files with your code-signing certificate first.

## Popups

The installer also registers **Ordinode Agent Popups** (SYSTEM, every 2
minutes). For each popup from **Computers › User popups** it creates a
one-time task "Ordinode Popup <id>" for the Users group, which runs
`Show-OrdinodePopup.ps1` in the signed-in user's session. The message is
passed in the task's arguments and the user's choice comes back as the
task's exit code (10 primary, 11 later, 12 no answer), so the agent never
shares a writable file with the user. The primary button can open a link or
start a normal restart in 60 seconds (`shutdown /r /t 60`, as the user).
Reinstall with the new kit to get popups on PCs that already run the agent.

## App patching

When the server has app patching on (`MDM_APP_PATCHING=true`) and an admin clicks **Patch now** /
**Bulk patch** for a catalog app (Chrome, Edge, Firefox, Zoom, VS Code, Git, PuTTY, Temurin...), the
agent picks the job up at its next run (the 2-minute popup task starts the run early when a job is
waiting) and:

1. checks the job against its own rules (installer type msi/exe only, silent switches from a fixed
   vocabulary, a signer name, a download URL on one of the hosts built into `OrdinodeAgent.ps1`);
2. checks that a **machine-wide** copy of the app is installed and older than the target (per-user
   copies in AppData are reported as `per_user_install` and left alone);
3. downloads the vendor's installer over HTTPS (each redirect must stay on the built-in host list) to
   `C:\ProgramData\Ordinode\patches\<job>` (SYSTEM and Administrators only);
4. checks the SHA-256 when the vendor publishes one, and always the **Authenticode** signature: it must
   be `Valid` and signed by the name the catalog gives (e.g. "Google LLC");
5. if the app must close and is running, asks the signed-in user ("Update now" / "Later"; a "Patch
   now" job only waits 5 minutes) and closes it the normal way in the user's session;
6. runs `msiexec /i <file> /qn /norestart` or the signed .exe with its silent switches, checks the
   installed version and reports it (plus "restart needed" for exit code 3010).

Each step is reported to Ordinode (Patching › Jobs). `Install-OrdinodeAgent.ps1 -DisablePatching`
turns app patching off on a PC. `Test-PatchLogic.ps1` checks the rules with PowerShell 7 (no Windows
needed); `check-syntax.sh` parses every script.
