// Package feeds downloads and indexes the free public vulnerability feeds
// PatchOps used (services/control-plane/src/integrations/cve-feeds.mjs), so
// OS CVEs and OS currency do not depend on any single security vendor:
//
//	Apple      SOFA macOS data feed (sofafeed.macadmins.io, GitHub mirror as
//	           fallback): every macOS release, the CVEs it fixes, which are
//	           actively exploited, and the latest version per major.
//	Microsoft  MSRC CVRF API v3.0: for every CVE the KB and exact Windows
//	           client build (10.0.<build>.<ubr>) that fixes it; the last
//	           Config.MSRCMonths monthly documents are indexed.
//	CISA       Known Exploited Vulnerabilities catalog.
//
// No accounts or keys. *Service implements core.FeedService.
//
// OWNER: module M1 "feeds+posture" (docs/merge-patchops.md).
// Imports allowed: standard library, internal/core.
//
// Behaviour (ported 1:1 unless noted):
//   - Conditional GET (If-None-Match / If-Modified-Since) for SOFA and KEV;
//     304 -> capability SyncMode "unchanged (not downloaded)".
//   - MSRC: GET updates list, keep months released within MSRCMonths*31 days
//     (and not in the future + 1 day), download a month only when new or
//     its CurrentReleaseDate changed; keep the older copy of a month that
//     fails; SyncMode "<n> of <m> months downloaded, others unchanged".
//   - Only Windows 10/11 CLIENT products (no Server) and only Remediations
//     Type 2 with FixedBuild 10.0.<5-digit build>.<ubr>; for each (build,
//     CVE) keep the EARLIEST fixing UBR. Severity: MSRC Critical/Important/
//     Moderate/Low -> critical/high/medium/low; exploited from Threat Type 1
//     "Exploited:Yes".
//   - Refresh is due when never refreshed, older than RefreshInterval, or a
//     feed failed and 30 minutes passed. Feeds refresh concurrently; a
//     failing feed keeps its previous data and records the error.
//   - State (validators + compact parsed data) is persisted through
//     StateStore after every successful feed refresh and loaded by Load at
//     startup (replaces PatchOps' .patchops-cache/ disk cache).
//   - OSVulnerabilities: macOS -> CVEs fixed in releases of the same major
//     newer than the version (fix "Update to <UpdateName>", severity
//     critical when exploited or KEV else medium, product "macOS <ver>");
//     Windows -> CVEs of the same feature build with UBR > device UBR (fix
//     "Install KBxxxx (build B.U)"). KEV hits force severity critical,
//     Exploit "Actively used", KEV true. Majors / builds not in the feed ->
//     nil ("unknown", not "clean").
//   - User-Agent "Ordinode/<version> (+https://github.com/sebastiansantos1986/ordinode)".
//
// Required tests (httptest fakes and testdata only; never the network):
// ParseSOFA on testdata/sofa-macos-sample.json (latest per major, exploited
// CVEs), MacCVEsFor (missing CVEs; none when current; nil for unknown
// major), ParseCVRF (server products ignored, earliest UBR kept, KB
// formatting, exploited flag), WindowsCVEsFor, ParseKEV, Baselines,
// conditional GET reuse after Load (no re-download, SyncMode unchanged),
// MSRC month reuse, per-feed outage (503) reported without breaking the
// others, disabled config never touches the network.
package feeds
