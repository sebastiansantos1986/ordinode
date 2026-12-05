# Smart groups and static groups

**What you'll get:** a group of computers you can target with popups, update plans and reports. A smart group keeps itself up to date from criteria. A static group is a fixed list you pick by hand.

## Before you start

- You need an admin account in the Ordinode console.
- Computers must report to Ordinode (through the Ordinode Agent, Ordinode MDM, Jamf, Intune or CrowdStrike). See [Install the Ordinode Agent](install-the-agent.md).

## Which kind should I use?

| | Smart group | Static group |
|---|---|---|
| Who is in it | Every computer that matches your criteria, right now | Exactly the computers you picked |
| Updates itself | Yes. A computer joins as soon as it matches and leaves when it stops matching | No. You add and remove computers yourself |
| Good for | "Macs not restarted in 14 days", "Windows PCs without disk encryption" | A pilot ring, a test team, a list someone sent you |

You choose the kind when you create the group. You can't change it later; create a new group instead.

## Create a smart group

### 1. Open Groups

In the sidebar, under **Devices**, click **Groups**. Click **+ New group**.

![The Groups page with the New group button](images/smart-and-static-groups/01-groups-page.png)

### 2. Name the group and keep "Smart (criteria)" selected

Type a name people will recognise, for example *Macs not restarted in 14 days*. The description is optional. **Smart (criteria)** is selected by default.

![New group form with Smart selected](images/smart-and-static-groups/02-new-group-smart.png)

### 3. Add criteria

Click **+ Add criteria** for each condition. Each row has three parts: what to check, how to compare, and the value. In this example:

- **Platform** · **is** · **macOS**
- **Last restart** · **more than** · **14** days ago

The count at the top right updates as you type. Here **12 computers of 72 match**.

![Two criteria rows and the live count](images/smart-and-static-groups/03-smart-criteria-all.png)

### 4. Choose "all" or "any"

The menu at the start of the criteria decides how the rows combine:

- **all**: a computer must match every row (AND). Use this to narrow down.
- **any**: a computer that matches at least one row is enough (OR). Use this to widen.

With **any**, the same two rows match 45 computers: every Mac, plus every Windows PC not restarted in 14 days. That is rarely what you want for this group, so switch back to **all**.

![The same criteria with "any" selected](images/smart-and-static-groups/04-smart-criteria-any.png)

### 5. Create the group

Click **Create group**. The group appears in the list with its criteria in plain words and how many computers are in it now.

![Groups list with the new smart group](images/smart-and-static-groups/05-groups-list-smart.png)

### 6. Check who is in it

Click the group name. You see every member, whether it has the Ordinode Agent (only those can show popups), and when it was last seen. **Popup to this group** starts a popup aimed at exactly these computers.

![Smart group page with its 12 members](images/smart-and-static-groups/06-smart-group-members.png)

## Create a static group

### 1. Start a new group and pick "Static (pick computers)"

On **Groups**, click **+ New group**, type a name (for example *Pilot ring - IT team*) and click **Static (pick computers)**.

### 2. Add computers

Use either way, or both:

- **Find:** type part of a computer name, serial number or user name and press **Find**. Click **Add** next to a computer, or **Add all**.
- **Paste:** paste computer names or serial numbers, one per line, and click **Add pasted**. A short message tells you how many were found.

The picked computers appear at the bottom. Click **×** on one to remove it.

![Static group: find, paste and the picked computers](images/smart-and-static-groups/07-static-pick.png)

### 3. Create the group

Click **Create group**. The list shows "5 computers picked".

![Groups list with a smart and a static group](images/smart-and-static-groups/08-groups-list-both.png)

## Why the numbers look like this

- **The live count is "right now".** A smart group is worked out again every time you open it, so its size changes as computers restart, check in or get updated.
- **"of 72"** is every computer Ordinode knows about, from every source, counted once.
- **Computers that haven't checked in for a long time still count.** Add **Last check-in** · **within the last** · **30** days if you only want active computers.
- **Members without the Ordinode Agent** are listed but can't show popups. The group page tells you how many have the agent.

## Tips

- To edit a group, click **Edit** in the list. Smart groups keep their kind; you change only the name, description and criteria (or the picked computers for a static group).
- Deleting a group never touches the computers in it.
- You can also build the criteria on the **Search** page first and save the result as a smart group. See [Search computers and save the result](search-and-save.md).

## Related articles

- [Search computers and save the result](search-and-save.md)
- [Send a user popup to computers](send-user-popups.md)
- [Install the Ordinode Agent on macOS and Windows](install-the-agent.md)
