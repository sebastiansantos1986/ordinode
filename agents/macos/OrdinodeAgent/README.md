# Ordinode Agent for macOS

A read-only agent for macOS 13 or newer, ported from the PatchOps macOS lab agent (see
`docs/merge-patchops.md`; owner: module M4). It gathers device and application inventory and
reports it to Ordinode.

It runs as the **root LaunchDaemon** `com.ordinode.agent` (`/Library/Ordinode/ordinode-agentd`)
and refreshes inventory on the interval set in the console (default 15 minutes, minimum 60 seconds).

> **Status: not compiled or run.** The Swift sources and scripts were written without a Mac or a
> Swift toolchain. Build and test on macOS 13+ before use (see "Test on a Mac" below).

## Trust model

Earlier builds ran as a per-user LaunchAgent: the identity key sat in the user's login keychain and
the install ticket in world-readable managed preferences, so any local user could read and replay
the ticket, use the identity and **forge the Mac's posture** (report other apps, OS version, ...).
That is fixed by running the agent as root:

| What | Where | Who can use it |
|---|---|---|
| Daemon | `/Library/Ordinode/ordinode-agentd`, root:wheel 0755 | started by launchd as root |
| LaunchDaemon | `/Library/LaunchDaemons/com.ordinode.agent.plist`, root:wheel 0644 | |
| Settings, `identity.json`, `inventory.json` | `/Library/Application Support/Ordinode/`, root:wheel **0700** (files 0600) | root |
| Enrollment token (manual install) | `/Library/Application Support/Ordinode/enrollment-token` (0600), deleted after enrollment | root |
| Install ticket (MDM install) | `/Library/Managed Preferences/com.ordinode.agent.plist` (`EnrollmentToken`) | see below |
| Agent key and certificate | **System keychain**, key non-extractable, access list trusting only the daemon executable | root (the daemon) |
| Log | `/Library/Logs/Ordinode/agent.log` | |

- The daemon refuses to run as a non-root user and refuses to start if the state folder is a
  symbolic link, is not owned by root or is accessible to group/others.
- The identity is created only by root (`AgentIdentity.createKeyAndCSR` checks `geteuid() == 0`)
  in the System keychain. Logged-in users cannot use the key, so they cannot report as this Mac.
- Managed preferences are read from the device-level file directly, never through `UserDefaults`
  (which would merge per-user preferences a user can write), and only if the file is root-owned and
  not writable by others.
- **Install ticket.** The profile writes the managed preferences world-readable. The daemon:
  makes the file root-only (0600) as soon as it sees an unused `EnrollmentToken`; removes the
  `EnrollmentToken` key from the file after the ticket enrolled (and again if a profile refresh
  restores it); and never sends a ticket twice (SHA-256 kept in `settings.json`). This is best
  effort: until the daemon first starts, and whenever macOS rewrites the file, the ticket is
  readable by local users. The ticket is single-use and only works after the Mac confirmed the MDM
  install, but **the server should also stop delivering it**: remove or replace the InstallAgentConfig
  profile (or deliver it without `EnrollmentToken`) once the agent has enrolled. That is a server
  change in `internal/agentinstall` (not done here).
- The installer reads the token from the terminal and writes it with the shell's `printf` builtin,
  so it never appears in a process argument list (`ORDINODE_ENROLLMENT_TOKEN` is still accepted
  for the console's command, but then it is visible in `sudo`'s arguments while it runs).
- Server trust: default macOS trust (`SecTrust` with the SSL policy: host name and serverAuth EKU),
  plus Ordinode's CA as an extra anchor once the agent has enrolled (CA from the enrollment
  response, which itself was received over a connection validated by the system trust store).
- Production needs a Developer ID signature with a stable designated requirement: the System
  keychain access list trusts the daemon by its code signature, so an **ad-hoc signed rebuild may
  lose access to its key** after an update; reinstall with a new enrollment token in that case.

## Identity

No shared secret and no bearer token:

1. On first start the daemon creates a non-extractable P-256 key in the System keychain
   (`Sources/AgentIdentity.swift`), builds a PKCS#10 certificate request (CSR) with
   Security.framework and sends it together with the short-lived **enrollment token** (or MDM
   install ticket `ticket:…`) to `POST /agent/v1/enroll`.
2. Ordinode's CA issues a client certificate (`CN=ordinode-agent:<agent id>`, clientAuth only);
   the daemon stores it next to the key and deletes the enrollment token.
3. Every other call (`/agent/v1/heartbeat`, `/inventory`, `/renew`) is authenticated with that
   certificate (mutual TLS). The daemon renews it when the server asks.

For MDM installs `EnrollmentToken` is an install ticket: Ordinode accepts it only after the Mac
has confirmed the install through MDM (until then enrollment answers 409 and the daemon retries
every 30 seconds for 10 minutes), only once, and it links the agent to that Mac. With a general
(unbound) enrollment token, an agent that reports the serial number of a Mac already enrolled in
Ordinode MDM is kept separate until an administrator approves the link.

## Notifications (TODO)

**Console notifications are not shown in this build.** The daemon runs without a GUI session, so
it cannot post banners or popups, and the former SwiftUI app (now `Sources/NotificationHelper/`,
not built) did everything itself as the user, including enrollment. The daemon does not poll or
acknowledge `/agent/v1/notifications`, so queued notifications stay on the server until the helper
exists.

Design for the helper (not implemented):

- `ordinode-notify`: a per-user LaunchAgent (`com.ordinode.agent.notify`, `LimitLoadToSessionType`
  Aqua) built from `Sources/NotificationHelper/` minus everything that talks to Ordinode. It has no
  identity, no token and no network access to Ordinode.
- The daemon listens on a UNIX socket `/var/run/com.ordinode.agent/notify.sock`: directory
  root:wheel 0755, socket 0666 (any local user may connect; nothing is trusted from the socket
  mode). On each connection the daemon checks the peer with `getpeereid`/`LOCAL_PEERCRED` and only
  serves the uid of the current console user (`SCDynamicStoreCopyConsoleUser`).
- Protocol: newline-delimited JSON, at most 64 KiB per message. Daemon → helper:
  `{"type":"notification", ...RemoteNotification}`. Helper → daemon only
  `{"type":"action","notification_id":"…","action":"install_now|defer|details|dismiss"}` for a
  notification id the daemon sent to that connection; everything else is dropped. The daemon
  fetches, acknowledges and records actions with its own identity. A user can at most click on
  notifications addressed to their Mac, which they can do anyway.
- Alternative: an XPC Mach service in the daemon's LaunchDaemon plist with the client's audit token
  checked against the helper's code signature. Needs a Developer ID signature to be meaningful.

## Safety boundary

The agent is read-only: it never installs packages, closes applications or restarts the Mac.

Collected fields:

- Hostname, hardware model, serial number and CPU architecture
- macOS version and build
- Uptime, last reboot time and battery percentage when available
- Application name, version, bundle identifier and source folder from `/Applications`,
  `/System/Applications` and every user's `~/Applications` folder

## Build and install on a test Mac

```bash
agents/macos/OrdinodeAgent/scripts/probe.sh      # print the inventory JSON, send nothing
agents/macos/OrdinodeAgent/scripts/build.sh      # dist/ordinode-agentd (universal, ad-hoc signed)
agents/macos/OrdinodeAgent/scripts/package.sh    # dist/Ordinode-Agent-macOS-kit.zip
```

On the test Mac, in the unzipped kit:

```bash
sudo ORDINODE_SERVER_URL=https://mdm.example.com sh install-on-mac.sh
```

It asks for the enrollment token (create one in the console under
**Computers › Agents › Enrollment tokens**). It also removes the previous per-user agent of the user
running `sudo` (LaunchAgent, app, login-keychain identity); that Mac re-enrolls with the new token.
Remove the agent with `sudo sh uninstall-on-mac.sh`.

Note: the console currently shows `ORDINODE_SERVER_URL=… ORDINODE_ENROLLMENT_TOKEN=… sh
install-on-mac.sh` (`internal/api/handlers_fleet.go`); it must be prefixed with `sudo` now, and
should drop the token so the installer prompts for it. Not changed here (other module).

## Test on a Mac (nothing of this has run yet)

1. `scripts/build.sh` compiles without errors (expect deprecation warnings for `SecKeychainOpen`,
   `SecAccessCreate`, `SecTrustedApplicationCreateFromPath`).
2. Install, then check: `sudo launchctl print system/com.ordinode.agent` runs as root;
   `/Library/Application Support/Ordinode` is `drwx------ root wheel`; the log shows "Enrolled".
3. Keychain Access → System: key "Ordinode Agent" and certificate `ordinode-agent:<id>`; the key's
   access control lists only `ordinode-agentd`.
4. As a standard user: `cat "/Library/Application Support/Ordinode/settings.json"` and
   `security find-identity -v` (no Ordinode identity) both fail/show nothing; running
   `/Library/Ordinode/ordinode-agentd` exits with "must run as root".
5. MDM install: after enrollment `/Library/Managed Preferences/com.ordinode.agent.plist` has no
   `EnrollmentToken`; before enrollment it is mode 0600.
6. Upgrade the binary (rebuild, reinstall the same way) and check whether the daemon can still use
   its key (ad-hoc signature, see "Trust model").

## Other notes

- `APIClient.swift` speaks the agent API (`/agent/v1/…`, mutual TLS through the `URLSession`
  client-certificate challenge). The CSR byte layout in `AgentIdentity.swift` is mirrored by a Go
  test (`internal/agentapi/csrlayout_test.go`) that the server accepts.
- The key is a System keychain key, not a Secure Enclave key: Secure Enclave keys need a
  Developer ID-signed binary with a keychain access group.
- Production needs a Developer ID signature, notarization and a signed `.pkg` for MDM
  installation (`InstallEnterpriseApplication` requires one) that installs the LaunchDaemon.
