# Ordinode Setup (preview)

**What you'll get:** a first look at Ordinode Setup, the zero-touch setup for new Macs and Windows PCs. You build a workflow of steps: the **Essentials** the user waits for (security settings, Wi-Fi, the OS update, the apps they need on day one) and the **Background** steps that run after the user starts working. You see how long the user will wait, what their screen will show, and what to fix before you publish.

This is a **preview**. Workflows are saved on your Ordinode server, but no device runs them yet. The step library (Jamf policies, Intune apps, scripts) and the device progress list are made-up sample data. Publishing only changes a workflow's status.

## Before you start

- Click **Setup** in the sidebar. It has four tabs: **Workflows**, **Builder**, **Devices** and **Settings**.
- Admins can change workflows and settings. Viewers see everything, with every control turned off.
- Nothing in Setup uses query syntax: conditions are picked from lists (Department is…, Model is…, Chip is Apple silicon or Intel, OS at least…).

## Workflows

Every workflow, with the platforms it runs on, its scope, its status and version, who changed it last and how many devices are setting up with it right now.

![The Workflows list](images/ordinode-setup/01-workflows.png)

- **Draft:** being edited. It runs nowhere.
- **Pilot:** runs on new devices in the pilot group only.
- **Live:** runs on every new device in its scope.

Click **+ New workflow**, give it a name, pick Mac, Windows or both, and the builder opens. The **⋯** menu of a row duplicates or deletes a workflow.

## Build a workflow

### 1. Open the builder

Click a workflow's name. The bar at the top has its name (click the pencil to rename it), its status and version, the **Mac / Windows** switch (each platform has its own steps), **Import from Jamf / Intune**, **Dry run** and **Publish to pilot group**. Every change is saved by itself.

![The builder](images/ordinode-setup/02-builder.png)

Under the bar, **Runs on** shows who gets the workflow: the platform's own conditions (macOS 15.0 or later, Apple silicon), the conditions for every platform (Department is Marketing) and **New enrollment only**. Click **+ Add condition**, pick from the lists and click **Add**.

### 2. Add and arrange steps

- Drag a step from **Add a step** into a lane, or click its **+** and pick **Add to Essentials** or **Add to Background**.
- Drag a card to move it. Without a mouse: the up and down arrows on the card (or Alt + arrow keys) move it, past the end of Essentials into Background and back. **Move to Background / Essentials** under the step's name does it in one go.
- The copy and bin buttons duplicate and remove a step.

Each lane shows its estimate. The Essentials estimate is how long the user waits.

### 3. Set up the selected step

On the right, **Selected step** shows the step you clicked: its name, its **Source** (the Jamf policy, Intune app, package or script it uses), what happens when it fails, its timeout and whether the user sees it. Click **Change** to edit the retries, the timeout, what happens after the last try, the estimate and **Show to user**. **Only when** limits a step to some devices, e.g. Adobe Creative Cloud only on Apple silicon.

![The selected step, the preview and the checks](images/ordinode-setup/03-side.png)

**Live preview** is what the user sees on their new device for that step. **Checks** lists what to fix: a step without a source or with one that no longer exists, a password or key typed into a field, a package or script that is not signed, a step without a timeout. Click a check to jump to its step. Problems marked ✕ block publishing; warnings marked ! do not.

### 4. Dry run

**Dry run** adds up the estimates: when each step starts and is done, how long the user waits, the background time, and the longest wait if every timeout and retry is used. Nothing is sent to any device.

![The dry run](images/ordinode-setup/04-dry-run.png)

### 5. Import from Jamf / Intune

**Import from Jamf / Intune** lists the Jamf policies (Mac) or Intune apps (Windows), profiles, packages and scripts you can turn into steps. Tick them, pick the lane and click **Add**. Below the list, the apps your connected sources see on your computers help you find the right ones. Nothing changes in Jamf or Intune. In the preview, the list is sample data.

### 6. Publish

**Publish to pilot group** shows the scope, the pilot group and the wait, with any warnings, and moves the workflow to **Pilot**. Then **Make live** moves it to **Live**. Changing a pilot or live workflow starts the next draft version.

## Follow new devices

**Devices** lists new devices going through Setup: the device and its user, the workflow and version, the step it is on (4/7), the time left, the status (In progress, Waiting for user, Failed, Done) and what failed. In the preview these rows are sample data that follow your pilot and live workflows.

![Setup progress of new devices](images/ordinode-setup/05-devices.png)

## Branding and defaults

**Settings** sets what new users see: the name on the screen, your logo, the accent color and a support line. The screen is always dark; the accent colors the progress. **Step defaults** are the retries and timeout of every step that does not set its own, and when the user may skip ahead and start working.

![Setup settings](images/ordinode-setup/06-settings.png)

## Related articles

- [Install the Ordinode Agent on macOS and Windows](install-the-agent.md)
- [Connect Jamf, Intune and CrowdStrike](connect-jamf-intune-crowdstrike.md)
- [Find Macs that need a macOS update](macos-updates.md)
