# Ordinode Agent for Windows

(Ported from the PatchOps Windows agent; see `docs/merge-patchops.md`. Owner: module M4.)

A read-only PowerShell agent. Every hour (and at startup) it reports to Ordinode:

- computer name, serial number, manufacturer and model, CPU architecture
- Windows version, build and update revision (e.g. 10.0.26100.7171, 24H2)
- installed apps (machine-wide and per-user) with versions and publishers
- installed updates (KB numbers), BitLocker status, signed-in user, last reboot, pending reboot

It never installs, removes or changes anything. It runs as the "Ordinode Agent" scheduled task under SYSTEM.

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

Options: `-IntervalMinutes 30` (default 60), `-ServerCACertificate .\ordinode-ca.cer` when the server
uses a TLS certificate issued by Ordinode itself (`tls_auto`) and that CA is not trusted by the PC, and
`-AllowHttp` for a lab server without HTTPS.

On MDM-enrolled PCs Ordinode can install the agent itself (signed MSI via
EnterpriseDesktopAppManagement; the MSI is not built yet). The MSI command line then carries
`SERVERURL` and an install ticket (`ENROLLMENTTOKEN=ticket:…`). The ticket is not an enrollment
token: Ordinode accepts it only after the PC has confirmed the MDM install, only once, and it links
the agent to that PC. Until the PC has confirmed the install, enrollment answers 409 and the agent
retries every 30 seconds for 10 minutes, then at its next scheduled run.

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
| Ordinode CA for TLS (only with `-ServerCACertificate`) | `C:\ProgramData\Ordinode\server-ca.cer` |
| Log | `C:\ProgramData\Ordinode\agent.log` |

`C:\ProgramData\Ordinode` is readable only by SYSTEM and Administrators.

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
