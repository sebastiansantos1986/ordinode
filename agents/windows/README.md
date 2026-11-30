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
   It is short-lived (24 hours by default) and is used once: the agent sends it with a certificate
   request (CSR) to `POST /agent/v1/enroll`, receives a client certificate from Ordinode's CA and
   then authenticates every call with that certificate (mutual TLS). The token is deleted afterwards.
   Behind a reverse proxy, the proxy must request client certificates on `/agent/v1/` and forward
   them like it does for `/ManagementServer/MDM.svc` (see `deploy/`).

3. The installer runs a first check-in and prints the result. The PC appears in Ordinode within a minute,
   listed as seen by **Ordinode Agent** (merged with its Intune / CrowdStrike record by serial number).

Options: `-IntervalMinutes 30` (default 60) and `-AllowHttp` for a lab server without HTTPS.
On MDM-enrolled PCs Ordinode can install the agent itself (signed MSI via
EnterpriseDesktopAppManagement, planned): see the agent deployment settings in the console.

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
