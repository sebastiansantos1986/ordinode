# Find outdated and vulnerable apps

**What you'll get:** one page for the third-party apps on your Windows PCs and Macs (browsers, Zoom, Slack, Acrobat, 7-Zip and the rest): how many are compliant, outdated or vulnerable, how severe their vulnerabilities are, and for every app the versions installed, the latest version, its most severe CVE and the computers that run it.

This page only shows information. Ordinode does not patch apps from here yet: **Patch now**, **Bulk patch** and **Patch policies** are shown as "Coming with patching" and do nothing.

## Before you start

- Apps appear here from any connected source that reports installed apps: the Ordinode Agent, Ordinode MDM, Jamf, Intune or CrowdStrike. See [Install the Ordinode Agent](install-the-agent.md) and [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md).
- Vulnerabilities come from the Ordinode scanner (public NIST NVD data) and from CrowdStrike Spotlight when it is connected. See [Fix first and Vulnerabilities](fix-first-and-vulnerabilities.md).
- **Scan now** is for admins. Viewers see the page with the button disabled.

## Find the apps to update

### 1. Open 3rd-party apps

Click **Security › Vulnerabilities**, then the **3rd-party apps** tab at the top of the page.

![3rd-party apps](images/third-party-apps/01-third-party-apps.png)

The bar at the top of the page:

![The bar at the top of the page](images/third-party-apps/02-header-bar.png)

- **Windows · Mac · All:** which computers to count. Everything on the page follows this choice.
- **All time / Last 7, 30 or 90 days:** for trends over time, which are coming. Ordinode does not keep a history per app yet, so every range shows today's numbers (a note says so when you pick one).
- **Scan now:** syncs the connected sources and checks the installed apps against the latest versions and vulnerabilities again (admins). "Scanning…" shows while it runs, and the page updates when it finishes. One scan can start every 5 minutes; inside that time the button tells you when to try again.
- **Export:** downloads the apps that match your filters as a CSV file.
- On the right: when the numbers were last updated, how many of your computers report their apps (coverage), and the sources the page is built from.

### 2. Read the overview

**Application compliance** sums up every app. Click **Hide overview** to fold it away; the page remembers your choice.

![Application compliance](images/third-party-apps/03-application-compliance.png)

- **Compliance:** the apps in each status, with the count and the share. The middle shows the share that is compliant.
  - **Compliant:** every computer runs the latest version.
  - **Outdated:** a newer version exists, but the installed versions have no known vulnerabilities.
  - **Vulnerable:** at least one installed version has open vulnerabilities (CVEs).
  - **Unknown:** Ordinode has no source for the app's latest version yet.
- **At a glance:** the total number of apps, the outdated and vulnerable ones (with how many have actively exploited CVEs), and the computers that run an outdated or vulnerable app. Click **Outdated** or **Vulnerable** to show only those apps in the table; click again to show all.
- **Vulnerability severity:** the vulnerable apps by their most severe CVE (Critical, High, Medium, Low), and how many different CVEs that is.
- **CVSS score distribution:** the different open CVEs by CVSS score, from 9.0–10.0 (critical) down.

Click a name in any legend to filter the table to it.

### 3. Read a row

Each row is one app on one platform, riskiest first.

![The patch and vulnerability table](images/third-party-apps/04-table.png)

- **Application:** the name, the publisher and on how many computers it is installed.
- **Status:** Compliant, Outdated, Vulnerable or Unknown, with what to do: **Patch urgently** (an actively exploited or critical CVE), **Patch available**, **Up to date** or **No version data**.
- **Installed version:** a version installed on your computers; when there are several, point at "+1 more version" to see them all.
- **OS:** Windows or macOS.
- **Exposure:** the latest version, in green, and where it comes from: **Patch catalog** (the version you approved), **Fix in NIST NVD** or **Vendor fix** (the version that fixes the CVEs), or **Newest on devices** (the newest version already on your computers).
- **Severity:** the severity of the most severe CVE, its number, its CVSS score and how many CVEs apply to the installed versions. **Exploited** means a CVE is on the CISA Known Exploited Vulnerabilities list.
- **Action:** **Patch now** is not available yet. The **i** button opens the app's details.

### 4. Narrow the list

Search for an app, a publisher or a CVE number, or use the menus: platform, status, severity, auto update, manageability (whether the Ordinode Agent, Jamf or Intune can update the app on most of its computers) and the sort order (risk, name, devices, CVSS or number of CVEs). **Reset filters** clears them all. The filters stay in the address, so you can bookmark or share the view.

No source reports whether an app updates itself yet, so every app shows **Auto update not reported** for now.

![Searching for Chrome, vulnerable only](images/third-party-apps/05-filters.png)

The table shows 25 apps per page; change it to 50 or 100 at the bottom, next to **Previous** and **Next**.

### 5. Open an app's details

Click the **i** button at the end of a row. A panel opens on the right with the app's status, how many computers run it and how many are vulnerable or outdated, its most severe CVE (with a link to all its CVEs in **Vulnerabilities**) and the computers that run it, with the version, the status and the last check-in. Click a computer to open it. Press Esc or click outside the panel to close it.

![The app's computers and CVEs](images/third-party-apps/06-side-panel.png)

Until patching is available in Ordinode, update the app with Jamf, Intune or an [update plan](track-a-software-rollout.md).

## Why the numbers look like this

- An app installed on Windows and on Macs is two rows, one per platform: each has its own versions and fixes.
- **Outdated** and **Vulnerable** count apps, not computers. **Devices affected** counts computers that run at least one outdated or vulnerable app, once each.
- An app is **Vulnerable** as soon as one computer runs a version with an open CVE, even when the others are up to date.
- The severity of an app is that of its most severe open CVE. The CVSS chart counts different CVEs: a CVE found on 40 computers counts once.
- The overview follows the platform switch only; the search and the menus filter the table.
- Posture › Overview shows the same compliance donut in a **3rd-party apps** card.
- **Coverage** is the share of your computers that report their installed apps. Computers without app inventory are not in the counts.
- **Unknown** apps (no latest version known) are never counted as compliant.

## Related articles

- [Fix first and Vulnerabilities](fix-first-and-vulnerabilities.md)
- [Find Macs that need a macOS update](macos-updates.md)
- [Track a software rollout by version](track-a-software-rollout.md)
- [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md)
