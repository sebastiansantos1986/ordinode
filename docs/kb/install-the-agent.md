# Install the Ordinode Agent on macOS and Windows

**What you'll get:** the Ordinode Agent on your Macs and Windows PCs. It reports apps, OS version, disk encryption, firewall and pending updates every hour, and it shows your user popups. It never changes settings on the computer.

## Before you start

- An admin account in the Ordinode console.
- Admin rights on the computer: `sudo` on a Mac, an elevated PowerShell ("Run as administrator") on Windows.
- The computer must reach your Ordinode server over HTTPS. In this article the server is `https://ordinode.acme.example`; use your own address.

## Create an enrollment token

An enrollment token lets agents join your Ordinode server. It is short-lived and shown only once.

### 1. Open Agents

Click **Settings** in the sidebar, then the **Agents** tab. Click **+ New enrollment token**.

![The Agents page with the New enrollment token button](images/install-the-agent/01-agents-page.png)

### 2. Fill in the token

- **Description:** what the token is for, for example *Acme Corp laptops - December rollout*.
- **Platform:** *Any platform*, or only macOS or Windows.
- **Bind to computer:** leave *Not bound* for a rollout. Bind it to one computer when that computer is already in Ordinode MDM, so the agent joins exactly that record (a bound token works once).
- **Maximum enrollments:** how many computers may use it. *0* means unlimited until it expires.
- **Expires after:** keep it short.
- **Match computers by serial number:** tick this when the computers are already in Jamf, Intune or CrowdStrike. Each agent then joins the computer's record when the serial number and the computer name or model match, and fills in what that record doesn't report. Without it, an agent joins only when the serial number **and** the computer name match, and then its data isn't used and popups don't go to it (see below). Anyone holding this token could claim another computer's serial number, so keep it private.

Click **Create token**.

![New agent enrollment token form](images/install-the-agent/02-new-token-form.png)

### 3. Copy the secret and the commands

The console shows the token's **secret**, a **Windows** command and a **macOS** command. They are shown **only once**: copy what you need now, then click **Done**. (The secret is hidden in this picture.)

![The token secret and install commands](images/install-the-agent/03-token-commands.png)

If you lose the secret, create a new token and **Revoke** the old one in the **Enrollment tokens** list.

## Install on a Mac

### 1. Run the macOS command in Terminal

Open **Terminal** on the Mac and paste the macOS command from the console. It looks like this (one line):

```
curl -fsSL 'https://ordinode.acme.example/agent/download/macos.sh' -o /tmp/ordinode-agent.sh && echo '<fingerprint>  /tmp/ordinode-agent.sh' | shasum -a 256 -c - && sudo zsh /tmp/ordinode-agent.sh install --server 'https://ordinode.acme.example'
```

It downloads the agent from your server, checks its fingerprint and installs it. Type your Mac password when `sudo` asks.

### 2. Paste the token when asked

When the installer asks for the token, paste the **secret**. What you type is hidden. The token is not stored on the Mac after the agent has joined.

### 3. Deploy to many Macs with Jamf (optional)

1. In Jamf Pro, open **Settings › Scripts**, add the macOS agent script (download it from `https://ordinode.acme.example/agent/download/macos.sh`) and name the parameters:
   - **Parameter 4:** Ordinode server
   - **Parameter 5:** Enrollment token
   - **Parameter 6:** CA fingerprint (only when the console's macOS command ends with `--ca-sha256 …`)
2. Create a policy with that script and fill in the values:

| Parameter | Value |
|---|---|
| 4 | `https://ordinode.acme.example` |
| 5 | the token's secret |
| 6 | the value after `--ca-sha256` in the console's macOS command, or empty |

3. Set the policy's **Execution Frequency** to **Once per computer** (recommended) and scope it to the Macs you want.

Tick **Match computers by serial number** on the token so each agent fully joins the Mac's Jamf record (serial number plus the Mac's name or model). The token is never written to the agent's log.

These parameters are for installing only. If the policy runs again on a Mac that is already enrolled with the same server, the agent doesn't use the token: it only upgrades itself and keeps its identity (the log says "already enrolled; upgrading"). So a policy that runs twice, or after the token has expired, does no harm. To enroll a Mac again on purpose, run the console's macOS command on that Mac with `--token <new secret>` added at the end.

### Useful Mac commands

```
sudo zsh "/Library/Application Support/Ordinode/ordinode-agent.sh" status
sudo zsh "/Library/Application Support/Ordinode/ordinode-agent.sh" run
sudo zsh "/Library/Application Support/Ordinode/ordinode-agent.sh" uninstall
```

The log is in `/Library/Logs/Ordinode/agent.log`. To upgrade, run the console's macOS command again on the Mac. A Mac already enrolled with the same server isn't asked for a token: the agent is replaced and keeps its identity. (Give a new token only to enroll the Mac again.)

## Install on Windows

### 1. Download and unzip the Windows agent kit

In the console, open **How to install the agent** on the Agents page and click **Windows agent kit** (or open `https://ordinode.acme.example/agent/download/windows.zip`). Unzip it on the PC. You get a folder named `Ordinode-Agent-Windows`.

![How to install the agent](images/install-the-agent/04-how-to-install.png)

### 2. Run the Windows command in an elevated PowerShell

Right-click **Windows PowerShell** and choose **Run as administrator**. Go to the unzipped folder and paste the Windows command from the console:

```
cd $HOME\Downloads\Ordinode-Agent-Windows
powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 -ServerUrl 'https://ordinode.acme.example' -EnrollmentToken '<secret>' -ServerCACertificate .\ordinode-ca.cer
```

The `-ServerCACertificate` part appears only when your server uses its own Ordinode certificate; the kit already contains that file. The installer creates the agent's key and certificate in the computer's certificate store, deletes the token and runs a first check-in.

### 3. Deploy to many PCs with Intune (optional)

Wrap the kit folder as a Win32 app with:

- **Install command:** `powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 -ServerUrl https://ordinode.acme.example -EnrollmentToken <secret>`
- **Uninstall command:** `powershell -ExecutionPolicy Bypass -File .\Uninstall-OrdinodeAgent.ps1`
- **Detection rule:** file exists `C:\Program Files\Ordinode\OrdinodeAgent.ps1`

### Useful Windows commands

Run these in an elevated PowerShell in the kit folder:

```
powershell -ExecutionPolicy Bypass -File .\Test-OrdinodeAgent.ps1
powershell -ExecutionPolicy Bypass -File .\Uninstall-OrdinodeAgent.ps1
```

The log is in `C:\ProgramData\Ordinode\agent.log`.

## Check that it worked

### 1. Find the computer in the agent list

Within a minute the computer appears at the bottom of the **Agents** page with status **Active**. Type part of the name in the search box to find it.

![Agent list filtered to two Macs](images/install-the-agent/05-agent-list.png)

### 2. Open the computer's Agent tab

Click the computer name and open the **Agent** tab. You see the agent version, when it was last seen, and the latest health report (user, model, disk encryption, uptime, last restart).

![A computer's Agent tab](images/install-the-agent/06-computer-agent-tab.png)

## Why it looks like this

- **"Agent only"** next to a computer means Ordinode knows it only through the agent: it isn't in Ordinode MDM. That is normal for a fleet managed by Jamf or Intune. When the computer is also in Jamf, Intune or CrowdStrike, Ordinode shows it once:
  - With **Match computers by serial number** on the agent's token, the two join when the serial number and the computer name or model match. What Jamf, Intune or CrowdStrike report wins (macOS or Windows version, apps, encryption); the agent only fills in what they don't report.
  - Without it, they join only when the serial number and the computer name match. The computer is counted once, but the agent's data isn't used (apps, encryption, firewall, compliance stay as Jamf, Intune or CrowdStrike report them) and popups don't go to it, because anyone with the token could fake the serial number and name. It also doesn't count as having the agent: the computer stays under **No Ordinode Agent**, **Ordinode Agent installed**, the **Seen by** criterion and **agent:yes** or **source:agent** in Search don't include it, and macOS updates don't list the agent under who manages it. The computer's page says so under **Seen by**, where the agent is marked **unconfirmed**. To get the full join, install the agent with a token that has **Match computers by serial number**.
- **The same computer shows twice** when the serial numbers match but the name doesn't (and, with **Match computers by serial number**, the model doesn't either), or when two agents report the same serial number. Ordinode keeps them apart on purpose (someone could fake a serial number). Check the computer, then delete the wrong agent on the Agents page.
- **Link review** at the top of the Agents page lists agent-only computers and agents that claim the serial number of a computer already in Ordinode MDM. An admin approves or rejects each link there.
- Inventory arrives **every hour**; popups are checked **every 2 minutes**.
- A computer that has just joined shows on the Agents page at once, but can take **a few minutes** to appear in Search, groups and dashboards: those are worked out from a summary that Ordinode refreshes in the background.

## Related articles

- [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md)
- [Send a user popup to computers](send-user-popups.md)
- [Smart groups and static groups](smart-and-static-groups.md)
