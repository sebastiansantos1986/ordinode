# Track a software rollout by version

**What you'll get:** a dashboard that shows how far a rollout has come. In this example Acme Corp is rolling out version 30 or later of its *Acme Endpoint* agent. One pie shows **installed at 30 or later vs older vs missing**; a second pie shows **each version**, with every computer counted once, at the highest version it has.

## Before you start

- The app must be in your inventory (from the Ordinode Agent, Jamf, Intune or CrowdStrike). Use the exact app name as it appears in **Devices › Apps**.
- You build everything with menus in **Add widget**. No query to type.

## Create the dashboard

### 1. Add a dashboard

Click **Dashboards** in the sidebar. On the list of dashboards, click **+ New dashboard**, type *Acme Endpoint rollout* and click **OK**.

![All dashboards with the New dashboard button](images/track-a-software-rollout/01-new-dashboard.png)

### 2. Click Add widget

The new dashboard is empty. Click **Add widget**.

![The empty dashboard](images/track-a-software-rollout/02-empty-dashboard.png)

## Pie 1: version 30 or later vs older vs missing

### 3. Title, chart and the first slice

- **Title:** *Acme Endpoint: version 30 or later*
- **Chart:** *Pie* (the default)
- First series (one series = one slice): **Label** *Version 30 or later*, **Color** *Green (good)*. Click **+ Add criteria** and choose **Application version (exact name)** · *Acme Endpoint* · **version is at least** · *30*.

The count on the right of each series shows how many computers it matches: 57.

![The first slice](images/track-a-software-rollout/03-installed-vs-missing-first-series.png)

### 4. Add the other slices

Click **+ Add series** for each:

| Label | Color | Criteria |
|---|---|---|
| Older than 30 | Orange (warning) | **Application version (exact name)** · Acme Endpoint · **version is less than** · 30 |
| Not installed | Red (needs action) | **Application** · **not installed, name is** · Acme Endpoint |

![All three slices](images/track-a-software-rollout/03-installed-vs-missing-all-series.png)

Click **Add widget**.

## Pie 2: each version, every computer counted once

A computer sometimes has two versions of the same app (for example an old copy left behind next to the new one). Criteria such as "version is at least 31 and less than 32" would then count that computer in two slices. To count every computer once, at its **highest** version, first create one **device rule** per version step. A rule answers "does this computer have a copy at this version or later?", which the slices can then combine.

### 5. Create one device rule per version

Click **Security › Posture**, then the **Device rules** tab, then **+ Add rule**. Fill in:

- **Name:** *Acme Endpoint 32 or later*
- **Kind:** Software · **Requirement:** Required · **Severity:** Low
- Tick **macOS** and **Windows**.
- For each platform: **Name** · **is** · *Acme Endpoint*, tick **Version**, choose **at least** and type *32*.

Click **Preview** to see how many computers have it (here 30) and **Add rule**.

![The device rule "Acme Endpoint 32 or later"](images/track-a-software-rollout/04-device-rule-32.png)

Repeat for *Acme Endpoint 31 or later* (version at least 31) and *Acme Endpoint 30 or later* (at least 30).

![The three rules in Device rules](images/track-a-software-rollout/05-device-rules-list.png)

New rules appear in the criteria menus within a minute. Reload the page if you don't see them yet.

### 6. Build the version pie

Back on the *Acme Endpoint rollout* dashboard, click **Add widget**. Title *Acme Endpoint by version*, chart *Pie*. For the slices, use the criteria **Required software (Device rules)**:

| Label | Color | Criteria (match **all**) |
|---|---|---|
| 32 or later | Green (good) | Required software "Acme Endpoint 32 or later" **is installed** |
| 31 | Blue | Required software "Acme Endpoint 31 or later" **is installed** + Required software "Acme Endpoint 32 or later" **is missing** |
| 30 | Orange (warning) | Required software "Acme Endpoint 30 or later" **is installed** + Required software "Acme Endpoint 31 or later" **is missing** |
| 29 or older | Red (needs action) | **Application** · **installed, name is** · Acme Endpoint + Required software "Acme Endpoint 30 or later" **is missing** |

![The first slice of the version pie](images/track-a-software-rollout/06-by-version-first-series.png)

![All four slices](images/track-a-software-rollout/06-by-version-all-series.png)

Click **Add widget**.

### 7. Read the dashboard

![The finished rollout dashboard](images/track-a-software-rollout/07-rollout-dashboard.png)

Click any slice in the legend to see its computers. To show a widget as bars or meters instead, or to rename it, click the pencil icon on the widget.

![Changing the chart type](images/track-a-software-rollout/08-change-chart.png)

## Why the numbers look like this

- **Pie 1 adds up to all 72 computers:** 57 at 30 or later, 6 older, 9 without the app. No computer here has both a version below 30 and one at 30 or later, so no computer is in two slices.
- **Pie 2 adds up to the 63 computers that have the app:** 30 + 18 + 9 + 6. Three computers have both 31.6 and 32.1 installed; they are counted once, in "32 or later". With plain version ranges ("at least 31" and "less than 32") the "31" slice would show 21 and the pie would add up to 66.
- **Percentages are shares of the pie,** not of your whole fleet. Pie 2 leaves out the 9 computers without the app; add an **Application · not installed** slice if you want them in.
- **Only computers that report apps count.** A computer seen only by a source without app inventory is "not installed" in pie 1 and in no slice of pie 2. Add **Last check-in · within the last · 30 days** to every slice to leave out computers that are no longer used.
- The device rules also mark computers below the newest version on **Posture** with a Low issue. Delete the rules when the rollout is finished if you don't want that.

## Related articles

- [Search computers and save the result](search-and-save.md)
- [Smart groups and static groups](smart-and-static-groups.md)
- [Fix first and Vulnerabilities](fix-first-and-vulnerabilities.md)
