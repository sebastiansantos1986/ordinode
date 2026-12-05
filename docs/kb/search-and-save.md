# Search computers and save the result

**What you'll get:** a list of the computers that match your criteria, across every source (Ordinode Agent, Ordinode MDM, Jamf, Intune and CrowdStrike), saved as a smart group or as a chart on a dashboard.

## Before you start

- Computers must report to Ordinode. See [Install the Ordinode Agent](install-the-agent.md) and [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md).
- You never type a query. You pick criteria from menus, the same way as for smart groups.

## Search

### 1. Open Search

In the sidebar, under **Security**, click **Posture**, then the **Search** tab. With no criteria, every computer matches.

![The Search page](images/search-and-save/01-search-page.png)

Short on time? Click one of the **Start from** examples (*Macs without FileVault*, *CrowdStrike not reporting*, *Critical vulnerabilities*...) and adjust it.

### 2. Add criteria

Click **+ Add criteria** and choose what to check, how to compare and the value. This example finds computers with disk encryption off that were active in the last 30 days:

- **Disk encrypted** · **is** · **No**
- **Last check-in** · **within the last** · **30** days

Results update as you change the criteria. Choose **Break down by › Platform** to split the result: here **7 of 72 computers match**, 5 Windows PCs and 2 Macs.

![Criteria, the breakdown and the matching computers](images/search-and-save/02-criteria-and-results.png)

The list below shows each computer with its OS, user, last check-in and risk. Click a name to open it. **Export CSV** downloads every matching computer.

Use **all** to require every row, or **any** to accept any row (see [Smart groups and static groups](smart-and-static-groups.md)).

### 3. Save the result

Two buttons sit under the criteria:

- **Save as smart group** keeps the criteria as a group that updates itself.
- **Save to dashboard** turns the result into a chart.

![The two save buttons](images/search-and-save/03-save-buttons.png)

## Save as a smart group

### 4. Name the group

Click **Save as smart group**, type a name (for example *Unencrypted computers (seen in 30 days)*) and click **OK**. Ordinode opens the new group with its members.

![The new smart group](images/search-and-save/04-new-smart-group.png)

You can now send a popup to it (**Popup to this group**) or use it in an update plan.

## Save to a dashboard

### 5. Choose the dashboard, title and chart

Click **Save to dashboard**. Choose:

- **Dashboard:** an existing dashboard, or *New dashboard…*.
- **Widget title:** for example *Unencrypted computers by platform*.
- **Type:** *Breakdown* is chosen for you when you picked **Break down by**. Other types are *Number*, *Donut*, *Trend* and *Table*.

Click **Add widget**.

![Save to dashboard](images/search-and-save/05-save-to-dashboard-panel.png)

### 6. See the widget

Ordinode opens the dashboard with the new widget. It is worked out again every time you open the dashboard. The pencil icon on the widget changes its chart type or title.

![The new widget on the Security overview dashboard](images/search-and-save/06-dashboard-widget.png)

## Why the numbers look like this

- **"7 of 72"**: 72 is every computer Ordinode knows, each counted once even when it is in several sources.
- **Breakdown bars add up to the match count**, because every computer has exactly one platform.
- **A computer with no encryption data** (for example one seen only by a source that doesn't report it) doesn't match "Disk encrypted is No". Search for **Disk encrypted is Yes** too if the two numbers don't add up to your total.

## Related articles

- [Smart groups and static groups](smart-and-static-groups.md)
- [Track a software rollout by version](track-a-software-rollout.md)
- [Send a user popup to computers](send-user-popups.md)
