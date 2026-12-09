# Ordinode vulnerability scanner (issue #13)

Goal: vulnerability findings from what Ordinode already knows about a
device (the Ordinode Agent's app inventory and OS version, or the MDM,
Jamf or Intune inventory) and public data only, so a customer without
CrowdStrike Spotlight or Rapid7 still gets a Vulnerabilities page and a
Fix first list. Own code, public feeds (NIST NVD, CISA KEV, FIRST EPSS,
Apple via SOFA, Microsoft MSRC); nothing copied from a vendor.

## Data flow

```
 public feeds (downloaded by the server)        device inventory
 ───────────────────────────────────────        ────────────────
 internal/feeds   SOFA (macOS releases + CVEs)   agent / MDM / Jamf / Intune
                  MSRC CVRF (KB + fixed build)     apps: name, publisher,
                  CISA KEV                           version, bundle ID or
 internal/intel   NVD CVE API 2.0, per product       uninstall key
                  CPE of the curated table          OS: name + version/build
                  FIRST EPSS (daily CSV)
          │                                               │
          └──────────────┬────────────────────────────────┘
                         ▼
 internal/vulnscan  Identify(app) -> curated Product (CPE-like key
                    "google:chrome") + the version NVD uses;
                    Range.Contains (version comparison)
                         ▼
 internal/intel     AppVulnerabilities: NVD ranges of the product that
                    contain the version (and apply to the platform)
 internal/feeds     OSVulnerabilities: macOS -> CVEs of newer releases of
                    the same major; Windows -> CVEs whose fixing UBR of
                    the same build is newer, with the KB
                         ▼
 internal/posture   mergeVulnerabilities: one entry per device + CVE;
                    CrowdStrike and Ordinode findings of the same CVE are
                    merged (sources ["crowdstrike","ordinode"]); KEV and
                    EPSS added; risk = severity + CVSS + EPSS + KEV
                    (core.VulnRisk); Vulnerabilities page, Fix first
                    (recommend), Explore (Vulnerability entity)
```

Findings of the scanner carry `source: "ordinode"` and `feed` = the
public data they come from (`nvd`, `apple`, `microsoft`). After the merge
`sources` lists every source that reported the CVE on that device, so the
Vulnerabilities page can show "CrowdStrike, Ordinode" and filter on
either.

## API change (release notes)

`core.Vulnerability` (device page, `GET /api/v1/posture/devices/{id}`,
the full snapshot) and the CVE summaries / recommendations of
`GET /api/v1/posture/vulnerabilities`:

* `source` is now who found the CVE: `crowdstrike` or `ordinode`. Before
  sprint 2 the OS and NVD findings had `source` `apple`, `microsoft` or
  `nvd`; that value is now in the new field `feed`.
* `sources` (after the merge) lists `crowdstrike` and/or `ordinode`
  (before: `crowdstrike`, `apple`, `microsoft`, `nvd`). CVE summaries and
  recommendations have a new `feeds` list.
* New `comparison` on `GET /api/v1/posture/vulnerabilities` (see below).
* Explore / saved queries: `Vulnerability.Source` matches any of the
  CVE's sources and, for older queries, its feed: `Source = apple`,
  `Source = nvd` and `Source = ordinode` all work. New fields
  `Vulnerability.Feed` and `Vulnerability.App`.
* Scripts or Power BI reports that read `source` = `apple` /
  `microsoft` / `nvd` from the JSON must read `feed` instead.

Issue #15 (scanner accuracy):

* New admin-only `GET /api/v1/posture/vulnerabilities/diagnose?device=
  &product=&bucket=&cve=&limit=` (`core.VulnDiagnosis`, see "Diagnosing
  the comparison" below). Viewers get 403.
* `FleetDevice.os_source` (device page, snapshot): the record the OS
  version comes from (`intune`, `crowdstrike`, `agent`, ...).
* `fixed_in` of a CVE summary (`summary.list`) lists every distinct
  fixed version of the CVE across devices in version order
  ("10.0.19045.7417, 10.0.26100.9711, 10.0.26200.9711", at most 4, then
  "(+n more)"); before it was the first device's, so a Windows 11 CVE
  could show the Windows 10 fix. Device findings are unchanged (one fix
  each). `remediation` keeps up to 4 entries (was 3).
* Comparison card and Fix first: CrowdStrike's OS findings ("Windows 11
  24H2", "Windows 10 1809", "macOS Tahoe 26.1") are now counted under
  the device's own OS row ("Windows build 26200", "macOS 26") instead of
  a separate "Windows 11" / "macOS Tahoe" row; Firefox ESR installs
  are no longer counted as Firefox.

## Third-party apps view (API)

The per-app roll-up of the same findings for the "3rd-party apps" page
(definitions and numbers: `internal/posture/NOTES.md`, routes:
`internal/api/NOTES.md`, schemas `AppRiskResult` / `AppRiskItem` /
`AppRiskDevicesResult` / `PostureScanJob` in `openapi.json`):

* `GET /api/v1/posture/app-risk` (also `GET /api/v1/posture/apps?sort=risk`):
  compliance donut, tiles, severity donut, CVSS bars, coverage and a
  risk-sorted page of apps with status, installed versions, latest version,
  top CVE / CVSS, devices affected and the management channel. Filters:
  `platform`, `q` (app, publisher or CVE), `status`, `severity`,
  `auto_update`, `manageable`, `sort`, `offset`, `limit`. `from` / `to` are
  ignored (no per-app history yet).
* `GET /api/v1/posture/app-risk.csv` (also `posture/apps.csv?sort=risk`),
  `GET /api/v1/posture/app-risk/summary` (dashboard widgets),
  `GET /api/v1/posture/app-risk/{id}/devices` (also `posture/apps/{id}/devices`).
* `POST /api/v1/posture/scan` (admin, 202, once per 5 minutes) syncs the
  sources, asks for a feed / NVD / EPSS refresh and rebuilds the snapshot;
  `GET /api/v1/posture/scan` reports the job.
* Phase 1 limits: `patchable` is always false, `auto_update` always
  `unknown`.

## Inventory normalization (internal/vulnscan)

`vulnscan.Products` is a curated table (about 30 products: browsers,
Zoom, Slack, Teams, OneDrive, Webex, Cisco Secure Client / AnyConnect,
Acrobat / Reader, 7-Zip, Notepad++, VLC, Python, Node.js, Git, VS Code,
Docker, PuTTY, WinSCP, KeePass, TeamViewer, AnyDesk, Java, Office, ...).
An installed app is a product when, first that applies:

1. its macOS bundle ID is listed (`com.google.chrome`), or
2. its Windows uninstall key (reported by the agent as the bundle ID) is a
   listed key name (`google chrome`, `7-zip`) or starts with a listed MSI
   product-code prefix (`{23170f69-40c1-27` = 7-Zip,
   `{26a24ae4-039d-4ca4-87b4-2f` = Oracle Java), or
3. its display name, lower-cased without ".app", equals a listed name or
   is one followed by " " or "(" ("7-Zip 25.01 (x64)"), and no exclusion
   matches ("Microsoft Edge WebView2", "Zoom Outlook Plugin", "Teams
   Machine-Wide Installer", "Python Launcher", "Java Auto Updater").
   A name match is rejected when the app reports a publisher that
   contains none of the product's publishers ("Git" from "Contoso
   Tools" is not git-scm Git).

The product key is its first NVD CPE `vendor:product`
(`google:chrome`, `notepad-plus-plus:notepad++`), or `ordinode:<id>` for
products identified without NVD data (Java, Office).

Firefox ESR (issue #15): an install whose name or version says ESR
("Mozilla Firefox 115.30.0 ESR (x64 en-US)", which older ESR installers
write with the version before "ESR"; "140.4.0esr") or whose version is an
ESR point release (major >= 100 with a minor above 0, e.g. 140.5.0:
Firefox releases are N.0 / N.0.x) is Firefox ESR, on macOS too (same
bundle ID). Chrome: "Google Chrome for Testing", "... Installer", "...
Helper" and "... Frame" entries are not Chrome.

Version: the first dotted number of the inventory version ("6.6.6
(66925)" -> "6.6.6") with a pre-release tag kept ("1.2.0-rc.1", "8.6b2"
-> "8.6-b.2", so a release candidate is not taken as fixed by the
release); Insiders, Beta, Dev and Canary builds of VS Code and Chrome are
not matched (own names); except where the inventory's version is not the
product version: Python on Windows ("Python 3.12.1 (64-bit)" has
DisplayVersion 3.12.1150.0 -> 3.12.1) and Java ("Java 8 Update 471" ->
8u471).

## Matching rules

* NVD data is downloaded per product CPE (`virtualMatchString`), last 3
  years, incrementally afterwards (internal/intel). For each CVE only
  `vulnerable` cpeMatch entries of that exact vendor:product are kept:
  version ranges (start/end, including/excluding) or exact versions (at
  most 60 per CVE). "Every version" (`*` without bounds) and `-` are
  dropped as too vague to act on. Rejected CVEs are dropped.
* Platform: when a CVE's configuration says the product is vulnerable
  only running on macOS or on Windows (an AND node with a non-vulnerable
  OS CPE), the range only applies to devices of that platform.
* Version comparison (`vulnscan.Compare`): numeric parts numerically with
  any number of parts (Windows 4-part builds, Office builds), missing parts
  are 0 ("26.1" = "26.1.0"), leading zeros ignored ("25.001" = "25.1"),
  semver build metadata ignored, pre-releases below the release
  ("1.2.0-rc.1" < "1.2.0"), leading "v" ignored.
* CPE fields (issue #15): `target_sw` limits a range to Windows or
  macOS builds of the product, and ranges for Android, iOS, Linux or
  other builds (Zoom, Webex, Firefox write them so) are dropped;
  `sw_edition` "classic" / "continuous" (Adobe Acrobat and Reader) only
  apply to installs of that track (continuous YY.NNN.2xxxx, classic
  YY.NNN.3xxxx), so a Classic 2020 Reader is not matched by a continuous
  range "< 25.001.x". NVD state saved before is re-downloaded in full
  once (schema 2) and served meanwhile.
* CVEs NVD has not analyzed yet (issue #15, `internal/intel/derive.go`):
  the CPE query only returns CVEs with a configuration, so after the CPE
  queries two more NVD queries (`keywordSearch=Google Chrome` /
  `keywordSearch=Firefox` with `pubStartDate` / `pubEndDate` over the last
  119 days, at most 6 pages each) read the CVEs that have no
  configuration (Received, Awaiting Analysis, Deferred) and derive the
  range from the description, only in these vendors' fixed forms:
  Google "Google Chrome [on Windows|Mac] prior to A.B.C.D" (one version;
  Android / iOS / Linux / ChromeOS builds ignored; severity from
  "(Chromium security severity: X)" without CVSS) and Mozilla "This
  vulnerability affects Firefox < N, Firefox ESR < M, ..." (Firefox and
  Firefox ESR; one range per ESR line when several are listed;
  Thunderbird and Firefox for iOS ignored). Such entries are marked
  (`Derived`), never replace NVD's own ranges and are dropped once NVD
  analyzes or rejects the CVE; the diagnostic's `app_evidence` says
  "derived from description" (reason, range text, `derived`).
* A device is affected by a CVE when one of its ranges contains the
  installed version; the fix is the highest `versionEndExcluding` of the
  matching ranges ("Update Google Chrome to 142.0.7444.175 or later").
* OS: macOS -> CVEs of every SOFA release of the same major newer than
  the device's version (critical when exploited or on KEV, else medium);
  Windows 10/11 -> MSRC CVEs whose fixing UBR for the device's build is
  newer than its UBR, with the KB. Majors / builds the feeds do not know
  give no findings ("unknown", not "clean").
* macOS updates (issue #27) hardware support: SOFA `SupportedModels`
  per major, looked up by any source's model identifier (Ordinode MDM,
  Jamf `hardware.modelIdentifier`, CrowdStrike `system_product_name`,
  Intune `model`, also read from the raw source records), then the
  marketing name exactly, then by words when every matching listed model
  agrees on the newest major ("MacBook Pro (16-inch, 2021)"). An
  identifier older than every listed one of its family is unsupported.
  Unknown hardware on an unsupported major: target = last release of its
  own major, `check_hardware`. SOFA state saved without model lists is
  downloaded again (no ETag) on the next refresh.
* MSRC rows (issue #15): only Windows 10/11 client products (no Server,
  no hotpatch-only Server editions). The build of a row is the product's
  own release ("Windows 11 Version 25H2" = 26200, "Windows 10 Version
  22H2" = 19045, ...): a FixedBuild of a sibling enablement build (25H2
  listed as 10.0.26100.N) counts for the product's build at the same UBR,
  a FixedBuild of another branch (a Windows 10 product with a Windows 11
  build) is dropped, and a FixedBuild listing several builds picks the
  product's. Releases the table does not know yet (26H2) are taken from
  FixedBuild. Per build + CVE the cumulative update's earliest UBR is
  used; a hotpatch (SubType "Security Hotpatch Update") only when MSRC
  lists no cumulative update for that build.
* Servicing branches: 19044/19045, 22621/22631 and 26100/26200 (plus any
  builds the data shows sharing KB and UBR on at least 3 CVEs, e.g. a
  26300) get one cumulative update with the same UBR. A CVE listed for a
  build is open only below the earliest fixing UBR any build of its
  branch lists. MSRC adds a newly released enablement build to older CVEs
  with the build current at that time ("Added Windows 11 Version 25H2");
  before, every such CVE was open on a PC of that build one update
  behind. A CVE is never added to a build MSRC does not list it for (a
  component removed in 25H2 stays off 26200).
* OS version used (issue #15): among the device's records with a precise
  version (Intune osVersion, Ordinode MDM, agent, CrowdStrike
  kernel_version / os_build with UBR, Jamf), the highest version reported
  within 7 days (was 14) of the device's newest check-in. Before, the
  freshest record won, then source priority: Intune's osVersion, which
  can lag the installed update by days, often hid the UBR CrowdStrike or
  the agent already reported. On a device enrolled in Ordinode MDM the
  agent is still only the fallback. CrowdStrike's build without UBR
  ("26200") only fills gaps, and a precise Windows version without UBR
  ("10.0.26200") never beats one with a UBR ("10.0.26100.7171").
  Rollback: when the device's most recent precise report is lower than
  the version used (reimaged, restored, or a stale source with a higher
  version still in the window), the device gets an `os_version` conflict
  with `note: "rollback"` (`FleetDevice.Conflicts`, shown on the device
  page under "Seen by"). Why 7 days: precise sources report at least
  daily while a device is on, and the window is relative to the device's
  own newest report (a laptop off for a month is unaffected); a longer
  window only keeps a reimaged device on its old version, with its CVEs
  hidden, for longer.
* OS "current" (posture): for a build MSRC publishes, the latest
  security UBR is MSRC's, not the highest UBR in the fleet (an optional
  preview update on a few PCs no longer marks every other PC "update
  pending"), and "older release" compares with the newest build MSRC
  publishes that the fleet runs (an Insider build is not a release).
* De-duplication: one entry per device + CVE. When CrowdStrike reports the
  CVE too, its entry is kept (ExPRT, first seen, its remediation) and
  Ordinode adds its source, fixed-in version, KEV flag and CVSS score when
  CrowdStrike has none.
* Scoring is the same for every source: `core.VulnRisk(severity, CVSS,
  EPSS, KEV, exploit)`, which ranks Fix first.

## Limits

* Curated products only: an app not in the table gets no findings (no
  guessing of CPEs from free-text names, which produces many false
  positives).
* NVD data quality: ranges are sometimes missing or too wide for a few
  weeks after publication; a CVE with only "every version" data is not
  shown.
* Version schemes NVD does not use: Java (NVD uses the update field),
  Office (NVD lists editions, not builds) are identified but not matched.
  Firefox ESR 140.0 (the first ESR of a major) is the same build as
  Firefox 140.0 and is matched as Firefox.
* Windows: only client builds the MSRC feed covers (36 months by
  default, `MDM_CVE_MSRC_MONTHS`); Office and other MSRC products are not
  mapped to inventory yet.
* The workspace that builds Ordinode cannot reach NVD: the NVD parser is
  tested with recorded responses (internal/intel tests), never live.
* NVD analysis lag: a CVE NVD has not analyzed yet has no CPE
  configuration, so the CPE query does not return it; CrowdStrike reports
  it from vendor data. Chrome and Firefox / Firefox ESR are covered by
  the description fallback (Matching rules); other products' recent CVEs
  still show as CrowdStrike-only until NVD analyzes them. The fallback
  is tested on recorded descriptions only (no NVD access from the build
  workspace): the keyword query's live result size is not measured.
* Optional components and editions: MSRC lists Windows client fixes per
  release and architecture, not per edition or installed feature. A CVE
  in Hyper-V, RRAS, or another feature a PC does not have counts as open
  until the cumulative update is installed (CrowdStrike does the same);
  Server-only roles are excluded with the Server products.
* Hotpatch PCs (Windows 11 Enterprise hotpatch) run UBRs of the hotpatch
  numbering; they are compared with the cumulative update's UBR and can
  show CVEs the hotpatch fixed.
* Zoom MSI installs that report "major.minor.build" (6.3.60501) without
  the patch number compare above every patch of that minor (no
  findings for patches within it).
* CrowdStrike's vulnerability download stops at 250,000 findings
  (connector limit); the Sources page then says so in the sync mode, and
  the missing findings show as Ordinode-only.

## Accuracy against CrowdStrike

`GET /api/v1/posture/vulnerabilities` returns `comparison`
(`core.ScannerComparison`, shown as a collapsed card at the end of the
Vulnerabilities page) when CrowdStrike Spotlight data exists. On every
device with a CrowdStrike sensor and an app inventory it counts device +
CVE findings: found by both, only by Ordinode (possible false positives,
or CrowdStrike not re-checked yet), only by CrowdStrike for products
Ordinode scans (possible false negatives), and CrowdStrike findings for
products Ordinode does not scan (coverage gap, not a miss); per product,
most disagreement first. This is the live false-positive / negative
report of issue #13: read it on the production fleet before turning
CrowdStrike off for a customer.

### Diagnosing the comparison (issue #15)

`GET /api/v1/posture/vulnerabilities/diagnose` (admin only, read-only:
the cached snapshot and the feeds' in-memory data, never a download or a
rebuild):

| parameter | |
|---|---|
| `device` | required: posture ID, Ordinode device ID, serial number or hostname |
| `product` | part of a comparison product, case-insensitive (`Windows build 26200`, `chrome`) |
| `bucket` | `ordinode_only`, `crowdstrike_only`, `not_covered`, `both` or `all`; default all but `both` |
| `cve` | one CVE (any bucket) |
| `limit` | findings returned, default 200, max 1000 (`total` / `truncated` say how many matched) |

Answer (`core.VulnDiagnosis`):

* `os`: the version scanned, `source` (record it came from) and every
  record's version and check-in (`sources`, `used`); `feed`: what MSRC /
  SOFA know for that build (`known`, `latest`, `branch`, `cves`, `open`,
  `open_lowered_by_branch`, and `fixes`: the open CVEs grouped by KB +
  fixed build + MSRC product + month document).
* `products`: this device's comparison per product.
* `findings`: per CVE the bucket and product, what CrowdStrike reported
  (product with version, KBs, remediation, status), what Ordinode
  reported (feed, fixed_in), and the evidence: `os_evidence` (MSRC row:
  product, month, KB, fixed build, `listed_fixed_in` + `via_build` when
  the branch's earlier fix was used, hotpatch; or why the CVE is not open:
  fixed at that UBR, not listed for the build, `other_builds` where it
  is) or `app_evidence` (installed app, curated product, compared
  version, every NVD range of the CVE for the product with "(contains)"
  on the matching ones, other products listing the CVE, and when each CPE
  was last downloaded completely; "" = never).
* `apps`: the installed apps of the products listed, with the version
  Ordinode compared and the versions CrowdStrike's findings name.

Example: `curl -H "Authorization: Bearer $TOKEN"
"https://<console>/api/v1/posture/vulnerabilities/diagnose?device=PC-0042&product=windows%20build&bucket=ordinode_only&limit=50"`.

## Status (sprint 2)

Done:

* Inventory normalization: `internal/vulnscan` (curated table, bundle ID
  / uninstall key / name + publisher, product keys, version rules, version
  comparison and ranges), 45 recorded inventory entries in tests.
* NVD matching through `internal/intel` for every product of the table
  with CPEs; ranges kept per CPE (fixes products with several CPEs losing
  CVEs); "running on" macOS / Windows configurations honoured; recorded
  NVD fixture (`internal/intel/testdata/nvd-secure-client.json`).
* OS findings: macOS from SOFA, Windows 10/11 from MSRC with the KB
  (existing feeds, now labelled as Ordinode findings).
* Source `ordinode` + `feed` on findings; merged with CrowdStrike per
  device + CVE; same risk score; Vulnerabilities page, Fix first, device
  page and Explore (`Vulnerability.Source`, `.Feed`, `.App`) show it.
* Comparison with CrowdStrike (above).

## What's left

1. **Java and Office.** Identified, not matched. Java needs NVD's
   `update` CPE field (`jre:1.8.0:update_471`) parsed into a comparable
   version; Office needs the MSRC "Microsoft 365 Apps" / Office products
   mapped from channel build (16.0.19328.20190) to KBs/fixed builds.
2. **Safari.** Fixed with macOS or by its own updates (SOFA lists Safari
   releases and their CVEs); not mapped yet.
3. **More products.** The table covers ~30 apps; extend it from the
   fleet's most common unmatched apps (Explore: apps without findings) and
   the comparison card's "not covered" products. Each new product needs
   its CPE checked on nvd.nist.gov and test entries.
4. **Linux / other OSes.** Not in scope (no agent).
5. **Firefox ESR on macOS**: told apart by version since issue #15
   (ESR point releases); reading the update channel from the agent would
   also catch ESR x.0.
6. **Accuracy run on the live fleet.** The comparison card is ready; the
   numbers need a review with CrowdStrike data from production (QA),
   and agent tests for the inventory fields it relies on.
7. **NVD API key.** Without `MDM_NVD_API_KEY` the first full download of
   ~35 CPEs takes several minutes (NVD's public rate limit); set it on the
   live server.
