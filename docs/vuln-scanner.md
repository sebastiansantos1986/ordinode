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
* A device is affected by a CVE when one of its ranges contains the
  installed version; the fix is the highest `versionEndExcluding` of the
  matching ranges ("Update Google Chrome to 142.0.7444.175 or later").
* OS: macOS -> CVEs of every SOFA release of the same major newer than
  the device's version (critical when exploited or on KEV, else medium);
  Windows 10/11 -> MSRC CVEs whose fixing UBR for the device's build is
  newer than its UBR, with the KB. Majors / builds the feeds do not know
  give no findings ("unknown", not "clean").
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
  Firefox ESR on macOS looks like Firefox (same bundle ID and name).
* Windows: only client builds the MSRC feed covers (12 months by
  default, `MDM_CVE_MSRC_MONTHS`); Office and other MSRC products are not
  mapped to inventory yet.
* The workspace that builds Ordinode cannot reach NVD: the NVD parser is
  tested with recorded responses (internal/intel tests), never live.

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
5. **Firefox ESR on macOS** is matched as Firefox (same bundle ID); read
   `CFBundleShortVersionString` + `Firefox ESR` channel from the agent to
   tell them apart.
6. **Accuracy run on the live fleet.** The comparison card is ready; the
   numbers need a review with CrowdStrike data from production (QA: Echo),
   and agent tests for the inventory fields it relies on (Pilot).
7. **NVD API key.** Without `MDM_NVD_API_KEY` the first full download of
   ~35 CPEs takes several minutes (NVD's public rate limit); set it on the
   live server.
