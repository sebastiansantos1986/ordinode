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

1. On first start it creates a non-extractable P-256 key in the login Keychain
   (`Sources/AgentIdentity.swift`), builds a PKCS#10 certificate request (CSR) with
   Security.framework and sends it together with a short-lived **enrollment token** to
   `POST /agent/v1/enroll`.
2. Ordinode's CA issues a client certificate (`CN=ordinode-agent:<agent id>`); the agent
   stores it next to the key and deletes the enrollment token.
3. Every other call (`/agent/v1/heartbeat`, `/inventory`, `/policy`, `/notifications…`)
   is authenticated with that certificate (mutual TLS). The agent renews it when the
   server asks.

The server URL comes from the settings written by the installer (`ORDINODE_SERVER_URL`) or
from managed preferences; nothing is hard-coded and there is no default token.

On MDM-managed Macs Ordinode can install the agent itself: a configuration profile with
`com.ordinode.agent` managed preferences (`ServerURL`, `EnrollmentToken`) and an
`InstallEnterpriseApplication` command for the signed package. The agent reads those
preferences on start. For MDM installs `EnrollmentToken` is an install ticket (`ticket:…`):
Ordinode accepts it only after the Mac has confirmed the install through MDM (until then
enrollment answers 409 and the agent retries every 30 seconds), only once, and it links the
agent to that Mac. The agent remembers the hash of the ticket it used and never sends it again.

With a general (unbound) enrollment token, an agent that reports the serial number of a Mac
already enrolled in Ordinode MDM is kept separate until an administrator approves the link.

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

- **Not compiled or run yet.** The Swift sources were written without access to a Mac or a
  Swift toolchain. Build and test on macOS 13+ before use (`scripts/build.sh`, then enroll
  against a test server and check Keychain Access for the "Ordinode Agent" key and the
  `ordinode-agent:<id>` certificate).
- `APIClient.swift` speaks the agent API (`/agent/v1/…`, mutual TLS through the
  `URLSession` client-certificate challenge).
- `AgentIdentity.swift` implements the key, the CSR, certificate storage, the
  `SecIdentity` lookup (`SecIdentityCreateWithCertificate`), the pinned Ordinode CA
  anchors and `reset()`. The CSR byte layout is mirrored by a Go test
  (`internal/agentapi/csrlayout_test.go`) that the server accepts.
- The key lives in the login keychain, not the Secure Enclave: Secure Enclave keys need a
  Developer ID-signed app with a keychain access group. Switch to
  `kSecAttrTokenIDSecureEnclave` once the agent is properly signed.
- Production needs a Developer ID signature, notarization and a signed `.pkg` for MDM
  installation (`InstallEnterpriseApplication` requires one).
