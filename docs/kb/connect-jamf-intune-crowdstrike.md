# Connect Jamf, Intune and CrowdStrike

**What you'll get:** your Jamf Pro, Microsoft Intune and CrowdStrike Falcon computers in Ordinode, merged with the Ordinode Agent's data, so Search, Dashboards, Vulnerabilities and popups see the whole fleet. Ordinode only **reads** from Intune and CrowdStrike. It only reads from Jamf too, unless you turn on app deployments through Jamf (see step 2).

## Before you start

- **Access to the Ordinode server's configuration.** Credentials are not typed into the console. They go into the server configuration (environment variables or the JSON config file), and the server is restarted. Ask whoever runs your Ordinode server if that isn't you.
- An admin account in Jamf Pro, Microsoft Entra ID (for Intune) and the CrowdStrike Falcon console, to create read-only API clients.
- Never paste secrets into tickets, chat or screenshots. The console never shows them either.

## See what is connected

### 1. Open Integrations & sources

Click **Settings** in the sidebar. The **Integrations & sources** tab opens. Each source shows **Not connected** until it is set up, and its card says which settings it needs and which permission.

![Integrations & sources before anything is connected](images/connect-jamf-intune-crowdstrike/01-sources-not-configured.png)

## Create the read-only API clients

### 2. Jamf Pro

1. In Jamf Pro, open **Settings › System › API roles and clients**.
2. Create an **API role** with the privilege **Read Computers**.
3. Create an **API client** with that role, turn it on, and generate a **client secret**.
4. Note the Jamf URL (for example `https://yourcompany.jamfcloud.com`), the **client ID** and the **client secret**.

Only if Ordinode update plans should deploy apps through Jamf App Installers: also add *Create, Read and Update* for **Static Computer Groups**, **Smart Computer Groups** and **App Installers**, and set `MDM_JAMF_DEPLOY=true` in step 5. This is the only case where Ordinode writes to Jamf: it creates groups and App Installers deployments named "Ordinode · …".

### 3. Microsoft Intune

1. In the Microsoft Entra admin center, open **App registrations** and create a new registration (for example *Ordinode (read-only)*).
2. Under **API permissions**, add these **Microsoft Graph application permissions** and click **Grant admin consent**:

| Permission | Needed for |
|---|---|
| `DeviceManagementManagedDevices.Read.All` | Computers and their apps (required) |
| `GroupMember.Read.All` and `User.Read.All` | The **User's Entra ID group** criteria (optional) |
| `DeviceManagementConfiguration.Read.All` | Exact lists of installed Windows updates (optional, see below) |

For exact lists of installed Windows updates, also deploy the Remediation script `contrib/intune/Detect-InstalledKBs.ps1` (from the Ordinode source) in Intune, and give its ID to the server as `MDM_INTUNE_KB_SCRIPT_ID` in step 5.

3. Under **Certificates & secrets**, create a **client secret**.
4. Note the **tenant ID**, the **application (client) ID** and the **client secret**.

### 4. CrowdStrike Falcon

1. In the Falcon console, open **Support and resources › API clients and keys** and click **Create API client**.
2. Give it these **read** scopes:

| Scope | Needed for |
|---|---|
| **Hosts: Read** | Computers and sensor status (required) |
| **Assets: Read** | Installed applications (optional) |
| **Vulnerabilities: Read** | Spotlight vulnerabilities and the Ordinode-vs-CrowdStrike comparison (optional) |

3. Note the **client ID**, the **secret** and your Falcon cloud (`us-1`, `us-2`, `eu-1`, `us-gov-1` or `us-gov-2`).

## Add the credentials to the server

### 5. Set the configuration and restart

Give the values to the Ordinode server as environment variables (or the matching keys in its JSON config file), then restart it. Each secret can also be read from a file with `_FILE` at the end of the name; keep that file readable only by the server.

```
# Jamf Pro
MDM_JAMF_URL=https://yourcompany.jamfcloud.com
MDM_JAMF_CLIENT_ID=<client ID>
MDM_JAMF_CLIENT_SECRET_FILE=/etc/ordinode/jamf-secret
# optional: let update plans deploy apps through Jamf App Installers
MDM_JAMF_DEPLOY=true

# Microsoft Intune
MDM_INTUNE_TENANT_ID=<tenant ID>
MDM_INTUNE_CLIENT_ID=<application ID>
MDM_INTUNE_CLIENT_SECRET_FILE=/etc/ordinode/intune-secret
# optional: exact installed-update lists (ID of the Detect-InstalledKBs Remediation)
MDM_INTUNE_KB_SCRIPT_ID=<remediation ID>

# CrowdStrike Falcon
MDM_CROWDSTRIKE_CLIENT_ID=<client ID>
MDM_CROWDSTRIKE_CLIENT_SECRET_FILE=/etc/ordinode/crowdstrike-secret
MDM_CROWDSTRIKE_CLOUD=us-1
```

For Intune, set all three values or none. CrowdStrike finds the cloud by itself when you leave `MDM_CROWDSTRIKE_CLOUD` out.

## Check the connection

### 6. Sync and look at the cards

Back in **Settings › Integrations & sources**, each card now shows **Configured**, how many devices it brought in and when it last synced. Sources sync every 30 minutes by themselves; click **Sync all now** (or **Sync now** on one card) to start at once.

![All three sources connected](images/connect-jamf-intune-crowdstrike/02-sources-connected.png)

### 7. Open Details to check each permission

Click **Details** on a card. Every part of the source has its own card with the permission it uses, how many records arrived and its state:

- **Live:** working.
- **No permission:** the API client is missing that permission. The error says which one. Add it, grant consent if needed, and click **Sync now**.
- **Not connected:** an optional part you haven't set up.

In this example, Intune devices and apps work, but group membership is missing `GroupMember.Read.All`:

![Intune details with one missing permission](images/connect-jamf-intune-crowdstrike/03-intune-details.png)

Jamf needs only **Read Computers**:

![Jamf details](images/connect-jamf-intune-crowdstrike/03-jamf-details.png)

CrowdStrike with hosts, applications and Spotlight vulnerabilities:

![CrowdStrike details](images/connect-jamf-intune-crowdstrike/03-crowdstrike-details.png)

## Why the numbers look like this

- **Each source counts its own devices.** The same laptop can be in Jamf, CrowdStrike and the Ordinode Agent. Ordinode merges them by **serial number** (by host name when a record has no serial number), so Search and Dashboards count it once. An Ordinode Agent joins that record when it is bound to the computer or an admin approved the link, or, for a computer that is not in Ordinode MDM, when the serial number matches and something else confirms it. With **Match computers by serial number** on the token, the computer name or model must match; the Jamf, Intune or CrowdStrike data wins and the agent only fills gaps. Without it, the computer name must match, and the computer is then counted once but the agent's data isn't used, popups don't go to it and it doesn't count as having the agent (it stays under **No Ordinode Agent**; **Seen by** marks the agent **unconfirmed**). Two agents reporting the same serial number join neither.
- **Intune 43 + Jamf 29 + CrowdStrike 66 is not the size of your fleet.** Most computers are in two or three sources.
- When a sync fails, the card shows the error and **Last attempt**; **Last successful sync** tells you how old the data is.

## Related articles

- [Install the Ordinode Agent on macOS and Windows](install-the-agent.md)
- [Fix first and Vulnerabilities](fix-first-and-vulnerabilities.md)
- [Search computers and save the result](search-and-save.md)
