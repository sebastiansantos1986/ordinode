# Ordinode Agent for macOS

A native SwiftUI agent for macOS 13 or newer, ported from the PatchOps macOS lab agent
(see `docs/merge-patchops.md`; owner: module M4). It gathers read-only device and
application inventory, reports it to Ordinode, and shows console-managed notifications
(native banners or a PUSH-style popup).

It runs as a hidden per-user LaunchAgent (`com.ordinode.agent`), refreshes inventory on
the interval set in the console (default 15 minutes) and polls its notification queue
(default every 15 seconds).

## Identity

The agent has no shared secret and no bearer token:

1. On first start it creates a P-256 key in the login Keychain and sends a certificate
   request (CSR) together with a short-lived **enrollment token** to
   `POST /agent/v1/enroll`.
2. Ordinode's CA issues a client certificate (`CN=ordinode-agent:<agent id>`); the agent
   stores it next to the key and deletes the enrollment token.
3. Every other call (`/agent/v1/heartbeat`, `/inventory`, `/policy`, `/notifications…`)
   is authenticated with that certificate (mutual TLS). The agent renews it when the
   server asks.

On MDM-managed Macs Ordinode can install the agent itself: a configuration profile with
`com.ordinode.agent` managed preferences (`ServerURL`, `EnrollmentToken`) and an
`InstallEnterpriseApplication` command for the signed package. The agent reads those
preferences on start.

## Safety boundary

This build is in simulation mode. **Install now**, **Later** and **Details** record a
notification action, but never install packages, close applications or restart the Mac.
It needs no administrator rights and installs no daemon.

Collected fields:

- Hostname, hardware model, serial number and CPU architecture
- macOS version and build
- Uptime, last reboot time and battery percentage when available
- Application name, version, bundle identifier and source folder from `/Applications`,
  `/System/Applications` and the user's `Applications` folder

## Build and install on a test Mac

```bash
agents/macos/OrdinodeAgent/scripts/probe.sh      # print the inventory JSON, send nothing
agents/macos/OrdinodeAgent/scripts/build.sh      # dist/Ordinode Agent.app (ad-hoc signed)
agents/macos/OrdinodeAgent/scripts/package.sh    # dist/Ordinode-Agent-macOS-kit.zip
```

On the test Mac, as the user (not with sudo), in the unzipped kit:

```bash
ORDINODE_SERVER_URL=https://mdm.example.com sh install-on-mac.sh
```

It asks for the enrollment token (create one in the console under
**Computers › Agents › Enrollment tokens**). Remove it with `sh uninstall-on-mac.sh`.

## Status of this port

- `APIClient.swift` speaks the new agent API (`/agent/v1/…`, mutual TLS).
- `AgentIdentity` (key generation, CSR encoding, certificate storage) is a documented
  TODO for module M4: until it is implemented, enrollment fails with
  "Not implemented yet".
- Production needs a Developer ID signature, notarization and a signed `.pkg` for MDM
  installation (`InstallEnterpriseApplication` requires one).
