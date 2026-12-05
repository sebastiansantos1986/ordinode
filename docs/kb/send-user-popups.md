# Send a user popup to computers

**What you'll get:** a message on the screen of the person using a computer: a restart reminder, a warning that security software is missing, or an announcement. You choose who sees it, how it looks and what its button does, and you see every answer in the console.

## Before you start

- The computers need the **Ordinode Agent**. Computers without it are counted but skipped. See [Install the Ordinode Agent](install-the-agent.md).
- Popups appear within **2 minutes** on computers with the agent, on the screen the person is working on. If nobody is signed in, the popup waits.
- If you want to reach a fixed set of people, create a group first. See [Smart groups and static groups](smart-and-static-groups.md).

## Set up your branding (once)

### 1. Add your logo and icons

Open **End users › User popups** and scroll to **Icons & branding** at the bottom.

- **Organization name:** shown under the title of toast popups (for example *Acme Corp*).
- **Logo:** the icon used by popups whose icon is *Organization logo*.
- **Icon library:** give the icon a name, choose a PNG or JPEG (512 x 512 works best, up to 256 KB) and click **Upload icon**. Upload your company logo and the logos of apps your popups mention.

Click **Save branding**. New popups use it.

![Icons & branding with two uploaded icons](images/send-user-popups/01-icons-and-branding.png)

The **Later** button text ("Remind Me Later" here) and the window title on Windows come from **Settings › Agent settings › Notification appearance**.

## Create a popup

### 1. Start a new popup

On **User popups**, click **+ New popup**. The **How popups work** box above the list has the same steps in short, with ideas you can start from.

![User popups page](images/send-user-popups/02-user-popups-page.png)

### 2. Start from a template

Click a template next to **Start from**, for example **Restart reminder**. It fills in the check, the message, the button and the icon. Change anything you like.

The **Preview** on the right shows the popup on a Mac desktop, filled in for a real computer that matches, and how many computers it reaches.

![The Restart reminder template with its preview](images/send-user-popups/03-template-restart-reminder.png)

### 3. Choose when and who

- **Show when:** the check a computer must fail to get the popup: not restarted for a number of days, an app missing, CrowdStrike missing, disk encryption or firewall off, OS updates waiting, Mac compliance rules failing, **Computers that match criteria** (your own criteria, see step 7), or **Everyone in scope (announcement)**.
- **Platform:** Mac and Windows, Macs only, or Windows only.
- **Who:** all computers, or a group from **Devices › Groups** (the number in brackets is how many computers are in it).

Below the preview you see, for example, "12 computers match now: 12 will see it". Click **Show computers** to see which ones.

![Who: the group "Macs not restarted in 14 days"](images/send-user-popups/04-who-group.png)

### 4. Choose the look: alert or toast, icon and position

- **Style:**
  - **Alert** is a window with buttons, normally in the center of the screen. Use it for things people must act on.
  - **Toast** is compact, like a notification, usually in a corner. Use it for gentle reminders.
- **Position:** where it appears on the screen the person is using (center, a corner or an edge). A toast is never placed in the center; it moves to the top right.
- **Icon:** *Organization logo*, one of your uploaded icons, or a built-in icon (Restart, Lock, Warning, Info...).

![Toast in the top right with the organization logo](images/send-user-popups/05-toast-top-right.png)

The same popup as an alert in the center:

![Alert in the center](images/send-user-popups/06-alert-center-preview.png)

Click **Windows** above the preview to see the Windows version. On Windows the popup is the Ordinode window at the same position; formatting such as bold is shown as plain text.

![Windows preview](images/send-user-popups/07-windows-preview.png)

On Macs, styles and positions need the **Ordinode Notifier** app (formerly called Regina Pro; Macs that still have the old app keep working). Without it, the Mac shows a standard macOS alert with your icon.

### 5. Write the message (Markdown works)

Write a **Title** and a **Message**. You can format the message:

| Type this | To get |
|---|---|
| `**Email and VPN**` | **bold** |
| `*Friday evening*` | *italic* |
| `[IT help page](https://help.acme.example)` | a link |
| `- ` at the start of a line | a bullet |
| `# ` at the start of a line | a heading |

These words are filled in for each computer: `{user}`, `{computer}`, `{days}` (days since restart), `{updates}` (updates waiting), `{app}` and `{failed}` (failing compliance rules).

Then choose the **Button**: *Just close (OK)*, *Open a link* (a web page, `jamfselfservice://content` for Jamf Self Service, or `companyportal:` for Intune Company Portal) or *Restart the computer*. Nothing happens unless the person clicks it. A restart is a normal restart, so apps can still ask to save work.

![An announcement with Markdown, aimed at a static group](images/send-user-popups/08-markdown-message.png)

### 6. Send it now, or turn it on

- **Send now** shows the popup once, right away, to every matching computer with the agent. You are asked to confirm.
- **Create popup** with **On** ticked saves a rule. Ordinode checks computers every 5 minutes and shows the popup again at the **Show again** interval (every 2 hours up to once every 30 days) while the computer still fails the check. Fixed computers stop getting it.

![The Send now button](images/send-user-popups/09-send-now.png)

### 7. Target with criteria (optional)

For anything the ready-made checks don't cover, set **Show when** to **Computers that match criteria** and add rows, the same way as for smart groups. This example reaches computers that checked in during the last 7 days and don't have *Acme Endpoint*: 9 computers match now. The button opens Jamf Self Service, the icon is the uploaded *Acme Endpoint* logo, and it repeats every 8 hours.

![A popup aimed with criteria](images/send-user-popups/10-criteria-targeting.png)

## See what happened

Your popups are listed with what they check, who they go to, how many computers fail the check now and how many times each was shown. Use **Turn off** to pause a popup without deleting it.

![The list of popups](images/send-user-popups/11-popup-list.png)

**Recent popups** shows every popup sent and the person's answer.

![Recent popups with answers](images/send-user-popups/12-recent-answers.png)

## Why the answers look like this

The agent reports the person's choice as a number (an exit code) and the console turns it into a word:

| Exit code on the computer | Meaning | Shown in the console |
|---|---|---|
| **10** | The person clicked the main button | **OK**, **Opened link** or **Restarted**, depending on the button |
| **11** | The person clicked **Later** (or closed the window) | **Later / ignored** |
| **12** | Nobody answered in time | **Later / ignored** |
| anything else | The popup could not be shown | **Mac:** nothing is reported, so it stays **On screen**. **Windows:** reported like Later, so it shows **Later / ignored** |

The other states are:

- **Waiting for agent:** the agent hasn't picked the popup up yet (the computer is off, or nobody is signed in).
- **On screen:** the agent is showing it and the person hasn't answered yet.

"Failing now" counts every computer that fails the check, including computers without the agent. The number "without agent" under it is how many of those can't show popups.

## Related articles

- [Smart groups and static groups](smart-and-static-groups.md)
- [Install the Ordinode Agent on macOS and Windows](install-the-agent.md)
- [Search computers and save the result](search-and-save.md)
