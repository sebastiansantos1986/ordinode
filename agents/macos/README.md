# Ordinode Agent for macOS

Two editions live here:

- **`ordinode-agent.sh`: the script agent (recommended).** A read-only zsh
  agent that uses only what every Mac has (zsh, curl, openssl, PlistBuddy,
  launchd). Nothing to build, sign or notarize, so it can be pushed with one
  command or a Jamf policy. Ordinode serves it at
  `https://<server>/agent/download/macos.sh`.
- `OrdinodeAgent/`: the Swift app (end-user notifications); needs Xcode
  and a Developer ID to build and distribute.

## What the script agent reports (hourly)

Computer name, serial number, model, architecture, signed-in user, macOS
version and build, uptime, installed apps (`/Applications`,
`/Applications/Utilities`, every user's `~/Applications`), FileVault,
firewall, Gatekeeper, System Integrity Protection, automatic login, pending
macOS updates (daily, from `softwareupdate --no-scan`), and, when the
console sets a compliance baseline (Settings › Agent settings), the result of
Ordinode's read-only mSCP check (daily). It never changes settings.

## Popups (every 2 minutes)

Popup rules in **Computers › User popups** ("not restarted for 14 days",
"CrowdStrike missing", announcements...) reach the Mac within 2 minutes:
the agent shows a dialog to the signed-in user and reports the button they
clicked. The primary button can open a link (https, Jamf Self Service,
Company Portal) or ask macOS for a normal restart, as the Apple menu does,
so apps can still ask to save. Nothing happens unless the user clicks it.

When **Ordinode Notifier** is installed
(`/Applications/Utilities/Ordinode Notifier.app`, deployed with its own
package), popups use it: centered alerts or corner toasts (top/bottom,
left/right) with the popup's icon and the organization name. The app used to
be called **Regina Pro**: when `Ordinode Notifier.app` is not there, the agent
uses `/Applications/Utilities/Regina Pro.app` (same command-line flags and
exit codes), so Macs that still have the old app keep working. The agent log
says which app showed each popup. Without either app the agent shows a native
macOS alert with the icon. Either way the answer is an exit code: 10 primary,
11 later, 12 no answer, anything else an error (left unanswered in the
console). `ORDINODE_NOTIFIER` (or the older `ORDINODE_REGINA`) points the
agent at another executable, for tests.

Icons come from **Computers › User popups › Icons & branding** (uploaded PNG
or JPEG, or a built-in SF Symbol). The agent downloads an uploaded icon once
from `/agent/download/icons/<sha256>`, checks its SHA-256 and keeps it in
`/Library/Application Support/Ordinode Icons` (root-owned, readable by
users so the popup can show it).

## App patching (when the server has it on)

With `MDM_APP_PATCHING=true` on the server, an admin can update catalog apps (Chrome, Edge, Firefox,
Zoom, VS Code, Slack) that are already in /Applications. On each tick the agent asks for its next
patch job and, for each one: checks it against its own rules; downloads the vendor's pkg / dmg / zip
over HTTPS from a host built into the script (redirects checked); checks the SHA-256 when the vendor
publishes one and always the signature (`pkgutil --check-signature` Developer ID Installer with the
catalog's Team ID, or `codesign --verify --deep --strict` + Team ID + bundle ID, plus Gatekeeper
`spctl --assess`); asks the signed-in user before closing a running app (the app is asked to quit the
normal way); installs (`installer -pkg ... -target /`, or replaces the app bundle keeping the old one
until the new one is in place); and reports the installed version. `install --no-patching` turns it
off on a Mac. `test-patch.sh` checks this logic with fakes (any machine with zsh).

## Upgrading

Run the console's macOS command again on an enrolled Mac and press Return
at the token prompt (or omit `--token`): the agent is replaced in place and
keeps its identity. A new token enrolls it again.

## Install

Create an enrollment token in **Computers › Agents** and copy its macOS
command. It downloads the script from your server, checks its SHA-256 and
runs `install`, which asks for the token (hidden):

    curl -fsSL https://<server>/agent/download/macos.sh -o /tmp/ordinode-agent.sh \
      && echo '<sha256>  /tmp/ordinode-agent.sh' | shasum -a 256 -c - \
      && sudo zsh /tmp/ordinode-agent.sh install --server https://<server>

Servers with their own Ordinode TLS certificate (`MDM_TLS_AUTO`) add
`--ca-sha256 <hex>`: the agent downloads the CA, checks the fingerprint and
pins it.

**Jamf:** add the script to Jamf (Settings › Scripts) and run it from a
policy. Jamf calls a script with the mount point, computer name and user
name first, so the agent reads its settings from the script parameters:
**Parameter 4** = server URL (`https://<server>`), **Parameter 5** =
enrollment token, **Parameter 6** = CA fingerprint (only for servers with
their own Ordinode certificate, the `--ca-sha256` value of the console
command). Name the parameter labels in Jamf accordingly. Empty parameters
fall back to `ORDINODE_SERVER` / `ORDINODE_TOKEN`; a whole command line
(`install --server … --token …`) in Parameter 4 still works. The token is
never written to the log. Set the policy's **Execution Frequency** to
**Once per computer** (recommended). The parameters are for install only: if
the policy runs again on a Mac already enrolled with the same server (and
its certificate has not expired), the agent ignores the token and only
upgrades the script ("already enrolled; upgrading" in the log), so re-runs
never use up enrollments or replace a working identity. On the command line
an explicit `--token` still enrolls the Mac again. Tick *Match computers by
serial number* on the token so the agent joins the Mac's Jamf record.
`zsh agents/macos/test-jamf-dispatch.sh` checks these calls (it also runs
in `go test ./agents`).

Files: `/Library/Application Support/Ordinode/` (root-only: key, certificate,
state), `/Library/LaunchDaemons/com.ordinode.agent.plist`,
`/Library/Logs/Ordinode/agent.log`.

    sudo zsh "/Library/Application Support/Ordinode/ordinode-agent.sh" status
    sudo zsh "/Library/Application Support/Ordinode/ordinode-agent.sh" run
    sudo zsh "/Library/Application Support/Ordinode/ordinode-agent.sh" uninstall

## Identity

First run: an ECDSA P-256 key is created (root-only file), a CSR and the
one-time token go to `POST /agent/v1/enroll`, and the issued client
certificate (wrapped with the key in a PKCS#12 file for curl) is used for
mutual TLS on every later call. The token is deleted once enrollment
succeeds; the certificate is renewed when the server asks.

## Tested

End to end against a local Ordinode server (TLS with its own CA): install
from the console command, enrollment, heartbeat, inventory, compliance check
download and results, uninstall, with the macOS commands simulated. Not yet
run on a real Mac.
