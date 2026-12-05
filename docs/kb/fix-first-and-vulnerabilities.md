# Fix first and Vulnerabilities

**What you'll get:** a short, ranked to-do list of updates that remove the most risk ("Fix first"), the full list of open vulnerabilities behind it, and a check of how well the Ordinode scanner agrees with CrowdStrike.

## Before you start

- Ordinode finds vulnerabilities in two ways:
  - **The Ordinode scanner** compares the app and OS versions your computers report (Ordinode Agent, MDM, Jamf or Intune) with public data: NIST NVD for about 30 common apps, and Apple and Microsoft security releases for macOS and Windows.
  - **CrowdStrike Spotlight**, when CrowdStrike is connected with **Vulnerabilities: Read**. See [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md).
- On a new server the public data downloads in the first few minutes. Until then a notice says the counts will grow.

## Fix first: what to patch first

### 1. Open Fix first

Click **Fix first** in the sidebar. The four tiles count the fixes by urgency. Below them, each card is **one update** (an app or the OS, on one platform) and the computers it fixes, ranked from most to least urgent.

![Fix first](images/fix-first-and-vulnerabilities/01-fix-first.png)

Each card shows:

- the update to install and how many computers need it,
- its priority: **Fix now**, **This week**, **This month** or **Watch**,
- how many of its vulnerabilities are actively exploited, and its risk from 0 to 100.

### 2. Open the details

Click **Details and devices** on a card. You see how many vulnerabilities the update clears, the chance they are exploited in the next 30 days, the computers with the most vulnerabilities and the version each one has. **Very outdated** marks computers 3 or more major versions behind: update them first, or check whether they still need the app.

![The details of the top fix](images/fix-first-and-vulnerabilities/02-fix-first-details.png)

- **Create update plan** starts an update plan for that app and version on that platform.
- **See devices** lists every computer that needs it.

### 3. Narrow the list

Use the menus above the cards to show only Macs or Windows, one priority, or only apps or only the operating system.

![Fix first filtered to Windows and Fix now](images/fix-first-and-vulnerabilities/03-fix-first-filters.png)

## Vulnerabilities: every open CVE

### 4. Open Vulnerabilities

Click **Security › Vulnerabilities**, or **All vulnerabilities** on Fix first. The tiles count unique CVEs, critical ones, known exploited ones (CISA KEV) and the computers with vulnerability data. The line under them shows when each data source was last updated.

![Vulnerabilities](images/fix-first-and-vulnerabilities/04-vulnerabilities.png)

Each row is one CVE: its priority, severity, CVSS score, exploit chance (EPSS), whether it is exploited, the affected app and version, how many computers have it (click to see them), the version that fixes it, and who found it.

### 5. Filter by who found it

Use the search box and the menus to filter by priority, severity, exploit status and **source**. The source menu has two useful checks:

- **Only Ordinode found it:** possible false alarms, or CrowdStrike hasn't re-checked those computers yet.
- **Only CrowdStrike found it:** possible misses by the Ordinode scanner.

![Only the CVEs found by Ordinode alone](images/fix-first-and-vulnerabilities/05-only-ordinode-filter.png)

### 6. Compare Ordinode with CrowdStrike

At the bottom of the page, open **Ordinode scanner compared with CrowdStrike**. It looks only at computers that have both a CrowdStrike sensor and an app inventory, and counts each computer + CVE pair:

- **found by both:** the two agree.
- **only by Ordinode:** possible false positives, or CrowdStrike not re-checked since an update.
- **only by CrowdStrike** for products Ordinode scans: possible misses.
- **CrowdStrike findings for products Ordinode does not scan yet:** a coverage gap, not a miss.

The table lists the products where they disagree most first. In this example they agree on 1,874 findings and disagree on 137 (96 + 41), mostly Adobe Acrobat Reader and Zoom.

![The comparison card](images/fix-first-and-vulnerabilities/06-ordinode-vs-crowdstrike.png)

Read this card on your own fleet before you rely on the Ordinode scanner alone.

## Why the numbers look like this

Open **How Ordinode ranks fixes** at the bottom of Fix first for the full rules. In short:

![How Ordinode ranks fixes](images/fix-first-and-vulnerabilities/07-how-ranking-works.png)

- **Risk (0 to 100)** combines severity (CVSS), the chance of exploitation in the next 30 days (FIRST EPSS) and whether a public exploit exists. CVEs in the CISA Known Exploited Vulnerabilities list score at least 85.
- **Fix now** = the update clears at least one actively exploited CVE. **This week** = critical or likely to be exploited. **This month** = high.
- **A CVE found by both Ordinode and CrowdStrike is counted once.** That is why "Unique CVEs" is much smaller than "open findings" (one CVE on 40 computers is 40 findings).
- **Fix first has fewer cards than Vulnerabilities has rows**, because one update usually clears many CVEs.

## Related articles

- [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md)
- [Track a software rollout by version](track-a-software-rollout.md)
- [Search computers and save the result](search-and-save.md)
