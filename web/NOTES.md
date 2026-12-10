# web — implementer notes (M7, PatchOps merge)

## Files

The console is still plain files with no build step. `index.html` loads, in order and
with `defer`:

| File | Contents |
|---|---|
| `app.js` | The shell, sign-in, router, helpers, the existing MDM screens, and the `window.Ordinode` helper namespace (frozen). `O.route(re, view, section, title)` registers a hash route. `O.deviceTab({id, label, render})` adds a computer-record tab that loads the first time it is opened. |
| `criteria.js` | The criteria builder (`window.OrdinodeCriteria`, frozen; `window.Ordinode` is frozen too, so it cannot be added there): Jamf-style rows that write the query, read saved queries back, a live count, the app picker, plain-words descriptions. See "Criteria builder" below. |
| `dashlayout.js` | Dashboard layout, pure functions (`window.OrdinodeDashLayout`, frozen): widget sizes (`effectiveSize`, `isLegacy`), `move`, `toDashboard` (GET `DashboardData` → PUT `Dashboard`), `applyLayout`, `dropIndex` (where a dragged widget lands), `autoScrollStep`, the screen-reader sentences. Tested under node by `web/dashlayout_test.go` (the PUT body is decoded strictly into the Go types). Loaded before `fleet.js`. |
| `fleet.js` | Security posture: Posture, Explore, Dashboards, Vulnerabilities, Device rules, the posture-only device page, Settings › Integrations & sources, and the record's **Posture** tab. Exposes `window.OrdinodeFleet` (charts and formatters) to `patching.js`. |
| `apprisk.js` | Vulnerabilities › **3rd-party apps** (`#/posture/third-party-apps`): the app risk view (header bar, Application compliance overview, Applications inventory filters, Patch & vulnerability table, side panel). Uses `window.OrdinodeFleet` charts; loaded after `fleet.js`. |
| `patching.js` | Findings (+ detail), Patch catalog, Remediation drafts, Update plans (list/new/edit/detail), End-user notifications, Reports › Evidence reports, and the record's **Patching** tab. |
| `setupmodel.js` | **Ordinode Setup** data model, pure functions (`window.OrdinodeSetupModel`, frozen): step types and badges, condition chips (dropdowns, no query language), lane editing (insert, move, moveTo, duplicate, remove), estimates, `dryRun`, `checks` (with `looksSecret`, the same detector as `internal/setup`), `toBody` (the strict PUT body). PREVIEW: the workflow format is a stand-in until Atlas designs the real one. Tested under node by `web/setupmodel_test.go`. |
| `setup.js` | **Setup** sidebar entry (PREVIEW): Workflows (`#/setup`), Builder (`#/setup/builder[/<id>]?platform=macos\|windows`), Devices (`#/setup/devices`, sample progress), Settings (`#/setup/settings`, branding + step defaults). See "Ordinode Setup" below. |
| `kbsynonyms.js` | Knowledge Base search synonyms (`window.OrdinodeKBSynonyms`, frozen groups of words and phrases, Jamf and Intune names included). |
| `kbsearch.js` | Knowledge Base search, pure functions (`window.OrdinodeKBSearch`): splits articles into sections at their headings, `anchor()` (GitHub-style heading ids, shared with `help.js`), `buildIndex`, `search` (title > heading > text; prefix, one typo for 5+ letters, two for 9+, synonyms), `suggest`. Tested under node by `web/kbsearch_test.go`. |
| `help.js` | **Knowledge Base** (`#/help`, `#/help/<article>`, alias `#/kb`; it was "Help"): the knowledge base in `docs/kb`, served read-only by `web.Handler` under `/ui/kb/` (`<article>.md`, `images/<article>/<name>.png`; nothing else, no listings). Articles are rendered as DOM nodes (headings with anchors, lists, tables, code blocks, screenshots); `?s=<anchor>` scrolls to and focuses a section; inline formatting reuses the popup Markdown renderer, exposed by `popups.js` as `window.OrdinodeMarkdown`. A search box at the top searches every article (index built in the browser on first open). It also exposes `window.OrdinodeKB.contextLink(path)`: the "?" next to a page title (`O.pageHead`), one map (`CONTEXT`) from page to article section. The Knowledge Base is the 16th sidebar entry, after Settings. |
| `agents.js` | Computers › Agents (enrollment tokens, install commands, link review, agent list), Settings › Agent settings (policy, notification appearance, MDM deployment), and the record's **Agent** tab. |

Boot now waits for `DOMContentLoaded` (it used to run as soon as `app.js` ran) so the
deferred feature scripts can register their routes first.

## Behaviour choices / deviations

* **501.** When a page's main call answers 501, the router shows a "Not available yet"
  page with a *Try again* button instead of "Something went wrong". This uses the new
  4th element of the route entry, the page title. Secondary calls degrade quietly: the
  dashboard posture tile, the inventory "Seen by" column and the record tabs show a
  notice. On Agent settings, each card handles 501 separately.
* **Record tabs vs categories.** §3.3 says *tabs* (Posture, Patches, Agent). They are
  tabs named **Posture**, **Patching** and **Agent**, next to Inventory, Management
  and History, with `?tab=posture|patching|agent` deep links.
* **Unmanaged status.** It is labelled "Agent only" (gray) and is in the inventory
  status filter and on the dashboard. On the record, a notice explains it, and
  *Unenroll* and *Allow re-enrollment* are disabled. Commands were already disabled
  because only `enrolled` devices get them.
* **Link review (admins only).** Computers › Agents has a **Link review** card, shown
  to admins only (viewers get 403 on `GET /agents/pending-links`, so the console does
  not call it for them). It has three parts:
  * *Pending agent links* (`GET /agents/pending-links`): agents that used an unbound
    token and claimed the serial of an existing computer. Each row has a *Link to*
    computer picker (same platform, the candidate pre-selected), **Approve**
    (`POST /agents/{id}/link {"device_id"}`) and **Reject**
    (`DELETE /agents/{id}/pending-link`), both behind a confirmation panel that says
    what happens (replacement, placeholder deletion, revocation).
  * *Agent-only computers*: active agents on their own agent-only record without a
    pending claim, with a picker + **Link** (`POST /agents/{id}/link`, `device_id`
    required) and *Revoke*.
  * *Recent link decisions*: the last 8 audit events of `GET /audit?target_type=agent`
    whose action is `agent.link_pending`, `agent.link_approved`,
    `agent.link_rejected`, `agent.linked` or `agent.replaced`, with actor and target,
    plus a link to the full audit log.
  The agent list marks pending agents with a *Link pending* pill. On the computer
  record, the **Agent** tab of a placeholder shows a *Link pending approval* card with
  Approve / Reject, and the Agent tab of the claimed computer tells admins that an
  agent claims its serial. All write controls carry `data-write`.
* **Token commands.** `POST /agent-tokens` returns `windows_command` and
  `macos_command`, which embed the secret. They are shown once in the reveal panel
  (`showToken`), never stored (no sessionStorage/localStorage, no URL), and the panel
  is cleared by *Done* or by leaving the page.
* **Device rules.** Editing a saved rule and unticking "A reporting CrowdStrike sensor
  counts as installed" sends `detect_source: "off"` (explicit opt-out, kept even for
  rules named CrowdStrike/Falcon); a new rule with the box unticked leaves it unset
  (the server infers it from the name).
* **Simulation.** Remediation drafts, the *Draft remediation* buttons and End-user
  notifications all carry an orange "Simulation" pill and a banner that says nothing
  is installed, scheduled or restarted.
* **Downloads.** CSV and JSON downloads (`posture/export.csv`,
  `update-plans/{id}/devices.csv`, `reports/evidence?format=csv`) go through
  `O.download()`. It uses `fetch` with the same auth and CSRF headers as `api()`,
  because a plain link would not carry the bearer token in token mode. Evidence JSON
  is saved from the response already loaded.
* **Criteria builder (issue #16).** Nobody types a query. Every screen that
  used to take query text (Dashboard › Add widget / Edit criteria, Search (the
  old Explore, route kept), Computers › Groups smart groups, User popups
  "Computers that match criteria", Device rules scope and OS detection, Patch
  Tuesday, update-plan rings) shows `OrdinodeCriteria.builder()`: rows of
  [Criteria ▾] [Operator ▾] [Value], "+ Add criteria", ✕ per row, and one
  "Computers that match **all / any** of these criteria" choice. We chose one
  all/any switch over Jamf's per-row And/Or with parentheses: it covers the
  smart groups people build without "a or b and c" precedence puzzles; a
  hand-written mixed query still works and is shown read-only.
  * The rows write the e/ f/ r/ language (internal/posture/query stays the
    stored format). Composite rows (User = User or Email) are parenthesised so
    they parse back as one row.
  * Saved queries are read back through `GET /posture/query/parse`: each
    `clauses` node is unified with each criterion's template (`build(S1, S2)`
    with sentinel values). "is" and "contains" are separate operators
    (Application, Application version, Entra ID group, CVE), each read back
    only into itself, so re-saving never changes what a query matches; `also`
    templates are kept only where the meaning is identical (`risk:high` =
    RiskLevel contains high). `Compliance contains …` is ambiguous and stays
    read-only. New Application rows default to "name contains". Anything else
    (mixed AND/OR, fields not offered) is shown in plain words (the parse
    description), read-only, with **Replace with new criteria**; saving keeps
    the saved query untouched until it is replaced.
  * Loading: until a builder / app picker has loaded its saved query
    (`/posture/config` + parse), `query()` / `value()` / `isEmpty()` answer
    with the saved query unchanged and `validate()` says it is loading;
    `OrdinodeCriteria.whenReady(buttons, editors)` keeps Save / Preview
    disabled until every editor on the form is ready. An app clause that
    cannot be parsed or loaded is shown read-only (kept as saved). An unticked
    platform of a device rule keeps its saved detection.
  * Live count: `GET /posture/query?q=&limit=1` (debounced 400 ms) → "N of T
    computers match" (`role=status`). Search, Patch Tuesday and popups show
    their own results instead.
  * Software-rule detection and update-plan software use
    `OrdinodeCriteria.appPicker()` (App clause: name is / contains / starts
    with any of a few names, optional version).
  * Lists show criteria in words (`describeInto`): group list and page, popup
    "When", plan rings and software.
  * Tests: `web/criteria_test.go` runs criteria.js under node: every
    criterion × operator × value (quotes, commas, parentheses, "or") is
    written, parsed by `query.Parse`, and read back to the same query, alone
    and with all/any; saved Ordinode searches and the default dashboards'
    queries open as rows.
  * `group:"X"` in Ordinode search pointed at a relation Device does not have
    (parse error); it now means the user's Entra ID group
    (`r/ ( e/ User r/ ( e/ Group … ) )`), like the builder.
* **Starter dashboards.** With no dashboards (or from All dashboards when one
  is missing) "Add starter dashboards" creates Vulnerability scanners,
  Security agents (one donut per required software rule, CrowdStrike sensor,
  Ordinode Agent coverage) and Patch status, all written by the builder.
* **Charts** are SVG built with `createElementNS`. Colours come from CSS classes
  (`tone-*`), and widths use the existing `w0…w100` classes, so there are no inline
  styles and the CSP stays `style-src 'self'`. Dashboards print with browser print
  (`@media print` hides the chrome).
* **Vulnerability sources.** A CVE's `sources` says who found it on a device:
  `crowdstrike` and/or `ordinode` (Ordinode's own scanner); `feeds` says
  which public data the Ordinode finding used (`nvd`, `apple`,
  `microsoft`), shown as "Ordinode (NIST NVD)". The source filter also
  offers "Only Ordinode / Only CrowdStrike found it", and the page ends
  with a collapsed "Ordinode scanner compared with CrowdStrike" card
  (`comparison`, only with CrowdStrike data). API change for release
  notes: `source` used to be `apple` / `microsoft` / `nvd` for those
  findings; it is now `ordinode` and the old value is in `feed`
  (details: docs/vuln-scanner.md, "API change").
* **No vendor logos.** Sources are text labels (`SOURCE_LABELS` in app.js). Credentials
  only show as configured / not configured, with the config key names.
* **Inventory "Seen by"** comes from `GET posture` (`devices[].device_id` →
  `sources`). It shows "—" when posture is unavailable.
* `posture/dashboards/{id}` returns `DashboardData`. To save, the UI rebuilds a
  `Dashboard` from it (`dashboardBody` = `OrdinodeDashLayout.toDashboard`: exactly the
  `Widget` / `WidgetSeries` fields, because PUT rejects unknown fields) and PUTs the
  whole thing (add or remove widget, rename, layout).
* **Dashboard layout (issue #25).** Admins get **Edit layout** on a dashboard
  (viewers do not see it; `O.isViewer()`). In edit mode each widget shows a bar:
  a drag handle, "3 of 6", Move earlier / Move later (← →) and a size menu
  (Small 1/3, Medium 1/2, Wide full row); the other page actions and the ✎ ✕
  widget tools are hidden. Dragging uses Pointer Events on the handle
  (mouse, touch, pen; `touch-action: none`, pointer capture): the widget floats
  under the pointer (`position: fixed` + a transform), a dashed placeholder of
  its size shows where it lands, the other widgets reflow (and glide, with the
  Web Animations API, unless reduced motion is asked for), the page scrolls
  near the top/bottom edge, Escape cancels. On the focused handle the arrow
  keys move by one, Home/End to the start/end. Every move and resize is
  announced in a polite live region ("Moved Forcepoint DLP to position 3 of
  6"). **Save layout** reads the dashboard again, applies the order and sizes
  by widget ID (widgets added meanwhile stay at the end, removed ones are
  dropped) and PUTs it; **Cancel** restores the order and sizes. Leaving the
  page (another page, reload, closing the tab) with unsaved changes asks first
  (`O.guardLeave`, below).
  * Sizes: `Widget.size` is `small`, `medium`, `wide`, or `normal`/empty (saved
    before sizes). A dashboard with no small/medium widget keeps the old
    auto-fill grid, so existing dashboards look the same until a layout is
    saved; in the editor `normal` starts as Medium (what the old grid shows on a
    laptop: two a row) and tables/trends as Wide. Saving writes an explicit size
    for every widget. The sized grid has six columns (Small 2, Medium 3, Wide
    all); at ≤ 1180px Small takes half a row, at ≤ 640px every widget takes the
    row. The server keeps the widget order as given, lowercases/validates the
    size (unknown → `normal`) and gives a repeated widget ID a new one.
  * Pixel sizes of the dragged widget and the placeholder are set with
    `element.style` (CSSOM), which `style-src 'self'` allows; nothing is written
    as a `style` attribute string. No container queries: their containment
    would make the grid the containing block of the fixed-position widget.
* **Leave guard.** `O.guardLeave(fn)` (app.js): until the next page renders, a
  hash change first asks `fn()`; a non-empty answer is shown in a confirmation
  and Cancel puts the address back (`history.replaceState`, no re-render).
  `beforeunload` asks too. `O.guardLeave(null)` removes it.
* **macOS updates (issue #27, Phase 0).** A tab
  next to Vulnerabilities (`SUBNAV.vulnerabilities`, `#/posture/macos-updates`;
  no new sidebar entry). Four summary cards (Up to date / Need a security
  update / Need a major upgrade / Unsupported; each filters the table, again
  to clear, `aria-pressed`), a line with the OS CVE findings the updates
  close and the Macs with actively exploited ones, filters (status, managed
  by, macOS release, CVEs closed ≥ N, actively exploited only, search; all in the
  URL),
  the table (computer + model/serial, user, current → target with the status
  and the reporting source, CVEs closed, exploited, managed by, link) and
  CSV. Jamf Macs get **Open in Jamf** (`jamf_url` from the server:
  `<jamf_url>/computers.html?id=<id>&o=r`, opens a new tab) and a **Macs
  managed by Jamf** card with **Download serials (CSV)** for Jamf Pro's own
  managed software updates. There is deliberately no button that installs,
  schedules or sends anything. Fix first macOS cards get "See Macs to
  update" (status=needs_update and the card's major, plus exploited=true when
  the card has exploited CVEs). Criteria rows: "macOS update needed" (is / is not; "Any
  update" = `in (security_update, major_upgrade, unsupported)`), "macOS
  CVEs closed by update" and "Exploited macOS CVEs closed by update"
  (numbers). Starter dashboard "macOS updates" uses them.
* **3rd-party apps (apprisk.js).** A tab next to Vulnerabilities and macOS
  updates (`SUBNAV.vulnerabilities`, `#/posture/third-party-apps`; no new
  sidebar entry). Header bar: platform (Windows · Mac · All, a segmented
  control, `aria-pressed`), date range (All time / 7 / 30 / 90 days, sent as
  `from`/`to`; the API ignores them until it keeps per-app history, so a
  chosen range shows a "History per app is coming" note), **Scan now**
  (`data-write`: admins only; `POST /posture/scan`; "already running" /
  "try again in N min" when throttled; "Scanning…" and a reload when done), **Patch policies** (placeholder), **Export** (CSV of the
  filtered list), "Updated N min ago · NN% coverage" and the "N devices ·
  synced with …" chip from `sources`. **Application compliance** (a
  `<details>`, "Hide overview" remembered in localStorage): compliance donut
  (Compliant / Outdated = `compliance.not_compliant` / Vulnerable / Unknown,
  legend with counts and %, each a link that filters), 2×2 stat tiles (Total
  applications, Outdated, Vulnerable, Devices affected; Outdated and
  Vulnerable filter the table, `aria-pressed`), severity donut, CVSS
  distribution bars. **Applications inventory**: search (app or CVE),
  platform, status, severity, auto update, manageability, Reset filters; all
  in the URL. Platform, range and search reload the whole page (the summary
  follows them); the other filters reload the table only. Table: checkbox
  (select all on the page), app (initials tile, publisher, devices), status
  pill + hint, installed version (+N more), OS (generic icon + word, no vendor
  logos), exposure (latest version in green + where it comes from), severity
  pill + top CVE + "CVSS x · N applicable" + "Exploited" (KEV), Action. Pages
  of 25/50/100 (`offset`, `limit`).
  * **Placeholders until patching ships:** *Patch now*, *Bulk patch* and
    *Patch policies* are `aria-disabled` (still focusable so the tooltip and
    the screen-reader text "Coming with patching" reach everyone; a click
    only shows that text). They never call the API. `patchable` is always
    false and `auto_update` always `unknown` in phase 1.
  * Posture › Overview shows a **3rd-party apps** card (compliance donut,
    counts, link) from `GET /posture/app-risk/summary`
    (`window.OrdinodeAppRisk.summaryCard`).
  * **Side panel** (info button): `role=dialog`, `aria-modal`, focus moves to
    Close and comes back to the info button, Tab stays inside, Esc and the
    backdrop close it. It shows the facts of the row, the top CVE (link to
    Vulnerabilities, which now reads `?q=`; a full `cves` list is shown if the
    devices answer ever carries one), and the devices.
* **Visual system (one look for every dashboard).** `style.css` starts with
  design tokens (custom properties) for both themes: page `--bg`, panels
  `--surface` (dark `#151B26` on `#0E131B`), `--border`, 14px `--radius`,
  `--accent` (indigo primary buttons, white text ≥ 5:1), pill colours, and the
  chart marks `--c-critical/high/medium/low/good/neutral/gray/track` (checked
  for colour-vision separation; every mark also has a text label). Component
  rules use only tokens, so the light theme matches. Shared components:
  donut with gaps between slices + legend (counts and %), stat tiles with a
  coloured icon square (`O.tileIcon(name, tone)`, `O.statTile(…, icon)`),
  horizontal distribution bars (`.bars`), pills with a dot and a word
  (`.pill-amber` added), small-caps table headers, segmented control. Every
  dashboard widget type picks it up without a change to saved dashboards:
  Pie/donut, Bars, Meters, Breakdown and Trend only through CSS; Number gets
  an icon square coloured by its series colour (`TONE_ICON`). Tone `warn` is
  orange (its menu label), `medium` is amber.
* `update-plans/{id}` progress is turned back into an `UpdatePlan` the same way
  (`planBody`) for status changes (activate, pause, done).

## API paths the UI calls (for internal/e2e/ui_test.go — M6/coordinator)

`internal/e2e/ui_test.go` scans only `app.js`. It should scan
`app.js fleet.js patching.js agents.js` and also match `download('/…'` call sites.
`TestFleetCallsDocumented` (web/embed_test.go) fails if a feature script calls a path
that is not listed here.

New calls in **app.js**:

* `GET /posture/summary` (dashboard posture tile + top 5 risks; failures ignored)
* `GET /posture` (inventory "Seen by"; failures ignored)

**fleet.js**:

* `GET /posture/app-risk/summary` (Posture page: the 3rd-party apps card; failures leave it out)
* `GET /posture/summary` (Posture page: score, trend, KPIs, top 8 risks, coverage, OS
  currency, outdated apps, app names; a few KB instead of the whole fleet)
* `GET /posture/devices` (Posture page device table, 50 per page, filtered server-side:
  `q`, `platform`, `risk`, `source`, `issue`, `app`, `app_platform`, `offset`, `limit`;
  "Show more" loads `next_offset`; the issue chip uses `issue_title`)
* `POST /posture/sync` body `{"full":false}`
* `GET /posture/export.csv` (download)
* `GET /posture/encryption` (Encryption page: `status`, `platform`, `source`, `q`, `offset`, `limit`)
* `GET /posture/encryption.csv?` (download, same filters plus `tz`)
* `GET /posture/os-updates` (Vulnerabilities › macOS updates, read-only: `platform=macos`, `status` (`needs_update` = security_update + major_upgrade + unsupported), `source`, `exploited=true`, `min_cves`, `major`, `q`, `offset`, `limit`)
* `GET /posture/os-updates.csv?` (download, same filters plus `tz`; `format=jamf_serials` = one "Serial Number" column, Jamf-managed Macs only)
* `GET /posture/query.csv?` (download / Power BI feed: `q`, `tz`, `name`)
* `GET /posture/apps?` (App inventory page: `name` (repeatable, exact), `app`, `version`, `show=missing`, `platform`, `sort`, `offset`, `limit`)
* `GET /posture/apps.csv?` (download, same filters plus `tz`)
* `GET /posture/app-paths.csv?` (download: `app` or `rule`, `platform`, `show`, `tz`)
* `GET /posture/devices/{id}` (id = Device.ID or FleetDevice.ID)
* `GET /posture/config`
* `GET /posture/query` `?q=&group_by=&limit=500`
* `GET /posture/query/parse` `?q=` (criteria.js: saved query → rows; plain-words descriptions)
* `POST /groups` body `{"name","kind":"smart","query"}` (Search › Save as smart group)
* `GET /posture/vulnerabilities`
* `PUT /posture/software-rules` body `{"items":[SoftwareRule]}`
* `POST /posture/software-rules/preview` body `SoftwareRule`
* `PUT /posture/tracked-patches` body `{"items":[TrackedPatch]}`
* `GET /posture/dashboards`
* `POST /posture/dashboards` body `{"name":"…","widgets":[…]}`
* `GET /posture/dashboards/{id}`
* `PUT /posture/dashboards/{id}` body `Dashboard`
* `DELETE /posture/dashboards/{id}`
* `GET /sources`
* `GET /sources/{source}`
* `POST /sources/sync` body `{"source":"intune","full":false}` or `{"full":false}`
* `POST /feeds/refresh` (no body)

**apprisk.js** (3rd-party apps; Atlas, dev/apps-api):

* `GET /posture/app-risk` `?platform=all|windows|macos&q=&status=&severity=&auto_update=on|off|unknown&manageable=agent|jamf|intune|none&from=&to=&sort=risk|name|devices|cvss|cves&offset=&limit=` (`/posture/apps` stays the App inventory; `from`/`to` are accepted and ignored until per-app history exists)
* `GET /posture/app-risk.csv?` (download, same filters plus `tz`)
* `GET /posture/app-risk/{id}/devices` (side panel; the id contains `:` and is URL-encoded)
* `POST /posture/scan` (admins; Scan now: always 202, `throttled` + `retry_after` inside the 5-minute window or while a scan runs)
* `GET /posture/scan` (the scan job, polled every 5 s while `running`; the page reloads when it ends)

**patching.js**:

* `GET /findings` `?platform=&severity=&status=&device_id=&limit=100|500&offset=`
* `POST /remediations` body `{"device_id":"…","catalog_id":"…"}`
* `GET /remediations` `?device_id=&limit=100&offset=`
* `GET /catalog`
* `POST /catalog` body `CatalogInput`
* `DELETE /catalog/{id}`
* `GET /devices` `?limit=500` (existing)
* `GET /update-plans`
* `POST /update-plans` body `UpdatePlan`
* `POST /update-plans/preview` body `UpdatePlan`
* `GET /update-plans/{id}` `?members=1`
* `PUT /update-plans/{id}` body `UpdatePlan`
* `DELETE /update-plans/{id}`
* `GET /update-plans/{id}/devices.csv` (download)
* `GET /compliance/baselines`
* `GET /compliance/report` `?baseline=&macos=`
* `GET /compliance/profiles.zip` `?baseline=&macos=&rules=` (download)
* `GET /compliance/script` `?baseline=&macos=&kind=check|ea` (download)
* `GET /compliance/jamf/groups` (admin; 501 unless `MDM_JAMF_DEPLOY=true`)
* `POST /compliance/jamf/setup` body `ComplianceSetupRequest` (admin)
* `GET /agents/install-info` (admin; install commands, download URLs)
* `GET /compliance/windows` `?refresh=1`
* `GET /compliance/windows/policies/{id}/devices`
* `POST /compliance/windows/baselines` body `{template_id}` (admin; 501 unless `MDM_INTUNE_WRITE=true`)
* `GET /update-plans/deploy/titles` `?q=` (admin; Jamf App Catalog titles; 501 unless `MDM_JAMF_DEPLOY=true`)
* `GET /update-plans/{id}/rings/{ring}/deploy` (admin; ring from 1; Macs that would be updated, skipped reasons)
* `POST /update-plans/{id}/rings/{ring}/deploy` body `{app_title_id, confirm_computers}` (admin; confirm must equal the preview count)
* `POST /update-plans/{id}/rings/{ring}/stop` (admin; disables the Jamf deployment)
* `GET /update-plans/{id}/rings/{ring}/deploy-status` (admin; Jamf installation summary)
* `GET /update-plans/{id}/rings/{ring}/deploy-windows` (admin; Windows PCs that would be updated)
* `POST /update-plans/{id}/rings/{ring}/deploy-windows` body `{winget_id, group_id, group_name, confirm_computers}` (admin)
* `GET /update-plans/{id}/windows-package` (admin; suggested winget ID)
* `GET /update-plans/deploy/entra-groups` `?q=` (admin)
* `GET /notifications` `?limit=100`
* `POST /notifications` body `CreateNotificationRequest`
* `GET /notification-actions` `?limit=100`
* `GET /agents` `?status=active&limit=500`
* `GET /reports/evidence` `?kind=posture|update_plan&plan_id=&format=json|csv` (CSV as download)
* `GET /devices/{id}/patches`

**agents.js**:

* `GET /agents` `?platform=&status=&search=&limit=200`
* `GET /agents/pending-links` (admins only; Link review card and the record's Agent tab)
* `POST /agents/{id}/link` body `{"device_id":"…"}` (approve a pending link / link an agent-only agent)
* `DELETE /agents/{id}/pending-link` (reject a claim)
* `GET /audit` `?target_type=agent&limit=100` (existing; link decisions)
* `POST /agents/{id}/revoke` (no body)
* `DELETE /agents/{id}`
* `GET /agent-tokens` `?limit=200`
* `POST /agent-tokens` body `CreateAgentTokenRequest` (reads `secret`, `windows_command`, `macos_command`, `token`)
* `DELETE /agent-tokens/{id}`
* `GET /devices` `?limit=500` (existing)
* `GET /devices/{id}/agent` (404 = no agent)
* `POST /devices/{id}/actions/install-agent` (no body)
* `GET /agent-policy`, `PUT /agent-policy` body `AgentPolicy`
* `GET /notification-settings`, `PUT /notification-settings` body `NotificationSettings`
* `GET /agent-deployment`, `PUT /agent-deployment` body `AgentDeploymentSettings`

**help.js** (Knowledge Base):

* `POST /kb/unmatched-searches` body `{"query":"…"}` (a search that found no article; signed-in console users of any role, not API tokens; 10 per user per minute, then 429; a user's repeat of their own query changes nothing; one user owns at most 20 entries; trimmed to 120 characters, control and format characters removed; 204)
* `GET /kb/unmatched-searches` (admins only: `{items: [{query, count (different users), last_at, first_by, last_by, last_by_name, users}]}`, newest first, the last 200 distinct queries; shown as "Searches with no article")

**popups.js** (Computers › Groups, Computers › User popups):

* `GET /groups`, `POST /groups` body `ComputerGroup`
* `GET /groups/{id}`, `PUT /groups/{id}` body `ComputerGroup`, `DELETE /groups/{id}`
* `GET /groups/{id}/members`
* `GET /posture/query` `?q=&limit=` (live count of a smart group, static group picker; reads `key`)
* `GET /popup-rules`, `POST /popup-rules` body `PopupRule`
* `PUT /popup-rules/{id}` body `PopupRule`, `DELETE /popup-rules/{id}`
* `POST /popup-rules/preview` body `PopupRule` (live preview: who it reaches, filled-in message)
* `POST /popup-rules/send` body `PopupRule` (admins; send once now)
* `GET /notifications` `?limit=100` (recent popups: `mode` live)
* `GET /devices` `?limit=500` (computer names)
* `GET /popup-icons`, `POST /popup-icons` body `AddPopupIconRequest`, `DELETE /popup-icons/{id}` (icon library; images at `url`)
* `GET /notification-settings`, `PUT /notification-settings` body `NotificationSettings` (organization, logo, accent color)

**setup.js** (Ordinode Setup, PREVIEW; served by the temporary stub `internal/setup`, mounted by `api.Config.Setup`; 501 without it; viewers read only, like every API route):

* `GET /setup/workflows` (`{items: WorkflowSummary[]}`: name, platforms, scope, status, version, steps, essentials_min, updated_at/by, devices_in_progress)
* `POST /setup/workflows` body `Workflow` (new: `{name, scope, new_enrollment_only, macos?, windows?}`; 201)
* `GET /setup/workflows/{id}` (`Workflow` + `checks`), `PUT /setup/workflows/{id}` body `Workflow` (strict: no `checks`; saving a pilot/live workflow starts draft v+1), `DELETE /setup/workflows/{id}`
* `POST /setup/workflows/{id}/publish` body `{"target":"pilot"|"live"}` (409 + `checks` while a check of level `error` fails)
* `GET /setup/sources` (sample step library: Jamf policies, Intune apps, profiles, packages, scripts; `signed`)
* `GET /setup/devices` (sample device progress)
* `GET /setup/settings`, `PUT /setup/settings` body `Settings` (brand_name, logo data URL, accent, support_text, default_retries, default_timeout_min, allow_skip_after_min)
* `GET /groups` (condition values: group names; failures ignored), `GET /posture/apps?` `platform=&limit=1` (Import dialog: apps seen on computers, read-only)

## Ordinode Setup (PREVIEW)

* Sidebar: **Setup** sits after the Devices group. To keep 15 entries + the
  Knowledge Base, **Encryption** moved from the sidebar to a tab of
  **Compliance** (`#/encryption` unchanged; tabs Compliance | Encryption).
* Builder: the bar (name, Draft · vN, Mac/Windows switch, Import from Jamf /
  Intune, Dry run, Publish to pilot group → Make live), the "Runs on" chips
  (platform scope: OS ≥, chip; shared scope: department, model, group; New
  enrollment only), the step library, the Essentials and Background lanes and
  the side column (Selected step, Live preview, Checks). Changes autosave
  half a second after the last edit (PUT); leaving while saving asks first.
* Drag and drop is never the only way: every library item has **Add** (menu:
  Essentials / Background); every card has Move up / Move down / Duplicate /
  Remove buttons, Alt+↑/↓ on a card moves it, and the inspector's **Runs in**
  switch moves it between lanes. Moves are announced in a live region.
* The live preview is the end-user screen (Night shift: ink #0B0E13, mint
  #3DF2B0, violet #7C5CFF; accent from Settings), not Ordinode's look.
* Checks run in the browser (`setupmodel.js`) while you edit; the server runs
  the same checks (`internal/setup/checks.go`) and refuses to publish while an
  error is left (a secret, a missing or unknown source, an unsigned package
  or script). `web/setupmodel_test.go` runs both secret detectors on the same
  strings.
* Viewers: every control is disabled (`data-write`), no dragging.

For the e2e placeholder resolver, these collection names need IDs: `agents`,
`agent-tokens`, `catalog`, `update-plans`, `posture/dashboards` (segment
`dashboards`), `posture/devices` (segment `devices`, the same Windows device works),
`sources` (`intune`). `posture/query` needs `q=e/ Device`.

Expected sidebar strings (index.html), for the e2e assertion: group headings
"Security posture" and "Patch management". Entries: "Agents", "Posture",
"Dashboards", "Search" (a Posture tab; it was "Explore"), "Vulnerabilities", "Device rules", "Findings",
"Patch catalog", "Remediation drafts", "Update plans", "End-user notifications",
"Evidence reports", "Integrations &amp; sources", "Agent settings". Script tags:
`criteria.js`, `fleet.js`, `patching.js`, `agents.js`, `popups.js`.

## Later

* Widgets are edited with ✎ › Edit criteria (same form as Add widget).
* Notification composer: one computer at a time. There is no bulk send to a plan
  ring.
