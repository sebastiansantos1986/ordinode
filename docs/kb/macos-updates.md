# Find Macs that need a macOS update

**What you'll get:** for every Mac, whoever manages it (Ordinode MDM, the Ordinode Agent, Jamf, Intune or CrowdStrike), the macOS version it runs, the release that fixes it, how many vulnerabilities that update closes and how many of them are actively exploited, and whether the Mac can still run a macOS that Apple supports. Plus a list of serial numbers for Jamf, and a dashboard.

This page only shows information. Ordinode installs nothing, sends no command to the Macs and changes nothing in Jamf.

## Before you start

- Macs appear here from any connected source: the Ordinode Agent, Ordinode MDM, Jamf, Intune or CrowdStrike. See [Install the Ordinode Agent](install-the-agent.md) and [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md).
- The release data comes from Apple's security releases (the public SOFA feed), which Ordinode downloads in the first few minutes after the server starts. Until it is loaded, a notice says so and the targets are the newest versions seen on your own Macs.
- For **Open in Jamf** links, Jamf must be connected (Settings › Integrations & sources).

## Find the Macs to update

### 1. Open macOS updates

Click **Security › Vulnerabilities**, then the **macOS updates** tab at the top of the page.

![macOS updates](images/macos-updates/01-macos-updates.png)

The four cards count your Macs:

- **Up to date:** on the latest security release of a macOS that Apple still supports.
- **Need a security update:** a newer release of the same macOS exists (for example 26.5 to 26.7.3).
- **Need a major upgrade:** the Mac runs a macOS that no longer gets security fixes (Apple fixes the newest three), so it must move to a newer macOS.
- **Unsupported:** the hardware cannot run any macOS that still gets security fixes. Plan to replace these Macs.

Click a card to show only those Macs; click it again to show all. The line under the cards says how many vulnerability findings close when the Macs update and how many Macs carry actively exploited ones.

### 2. Read a row

Each row is one Mac, worst first:

![The table of Macs](images/macos-updates/02-a-mac-row.png)

- **macOS: current → target:** the version the Mac runs and the release to install. Point at the version to see which source reported it. Under it, the status and, for older Macs, why (for example "runs macOS 14 at most: replace it").
- **CVEs closed:** the open macOS vulnerabilities on this Mac that the target release fixes.
- **Exploited:** how many of them are actively exploited (CISA Known Exploited Vulnerabilities, or marked by Apple as possibly exploited).
- **Managed by:** every system that reports the Mac.
- **Open in Jamf** opens the Mac in Jamf Pro in a new tab; **Details** opens its posture page in Ordinode.

### 3. Narrow the list

Use the menus above the table: the status (**Need an update** shows every Mac that needs any update), the macOS release, who manages the Mac, a minimum number of CVEs closed, and **Actively exploited only**. The search box finds a computer, user or serial number. The filters stay in the address, so you can bookmark or share the view.

![Filtered to Jamf Macs that need an update and close exploited CVEs](images/macos-updates/03-filters.png)

**Download CSV** saves every Mac that matches the filters, with the target, the counts, the source of the version, Apple support, hardware support and the Jamf link.

### 4. Update Jamf Macs with Jamf

Ordinode does not change anything in Jamf. Below the table, the **Macs managed by Jamf** card says how many Jamf Macs need an update.

![Open in Jamf and Download serials](images/macos-updates/04-jamf-link-and-serials.png)

1. Set the filters you want (for example **Need an update** and **Actively exploited only**).
2. Click **Download serials (CSV)**. You get one column, "Serial Number", with the matching Macs that Jamf manages.
3. In Jamf Pro, import the file into a static computer group, then send the update to that group with Jamf's own managed software updates.

### 5. Put it on a dashboard

On **Dashboards**, click **All dashboards › Add starter dashboards** to add the ready-made **macOS updates** dashboard (it is added only if you don't have it yet). It shows the Macs by update status, the Macs whose update closes actively exploited vulnerabilities over time, the Macs whose update closes 10 or more, and the Macs that need an update by macOS release.

![The macOS updates dashboard](images/macos-updates/05-dashboard.png)

To build your own widgets and smart groups, use the criteria **macOS update needed**, **macOS CVEs closed by update** and **Exploited macOS CVEs closed by update**.

### 6. From Fix first

On **Fix first**, every macOS card has **See Macs to update**. It opens this page filtered to the Macs of that macOS release that need an update (and to the actively exploited ones when the card has some).

![See Macs to update on a Fix first card](images/macos-updates/06-fix-first-os-card.png)

## Why the numbers look like this

Open **Where these numbers come from** at the bottom of the page for the short version.

![Where these numbers come from](images/macos-updates/07-where-the-numbers-come-from.png)

- **Current version:** when several systems report a Mac, the most recent precise report wins; CrowdStrike's shorter version is used only when nobody else reports one, and on a Mac enrolled in Ordinode MDM the agent never overrides MDM.
- **Target:** the latest security release of the Mac's macOS in Apple's data. When that macOS no longer gets fixes, the target is the newest macOS the Mac can run (from Apple's list of supported models). A Mac that can't leave an unsupported macOS gets the last release of its own macOS as target: it closes what Apple fixed, but the Mac stays exposed. When the model isn't known, Ordinode doesn't propose a newer macOS the Mac may not be able to install: the target is the last release of its own macOS, and the row says **check the hardware** with the newest macOS to move to if the model supports it.
- **CVEs closed:** counted per Mac, so 20 Macs missing the same 50 fixes count 1,000 findings. Apple lists every CVE a release fixes, so a Mac several releases behind can have hundreds.
- **Hardware:** Apple's list names models like "MacBook Air (M2, 2022)" or "Mac14,2". Ordinode uses the model identifier any source reports (Ordinode MDM, Jamf, and CrowdStrike, which reports it as the model), then the model name, also when it is written a little differently (for example without the chip). A model identifier older than every model in the list means the Mac can't run any macOS in it.
- **Hardware unknown:** when no source reports a model Ordinode can find in the list (for example only "MacBook Pro"), hardware support is shown as unknown and a Mac on a macOS that no longer gets fixes is counted as **Need a major upgrade** with **check the hardware**, not **Unsupported**.
- A Mac with the Ordinode Agent that Jamf also manages can appear twice, once per source, when the agent is not linked to an Ordinode MDM computer.

## Related articles

- [Fix first and Vulnerabilities](fix-first-and-vulnerabilities.md)
- [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md)
- [Smart groups and static groups](smart-and-static-groups.md)
- [Track a software rollout by version](track-a-software-rollout.md)
