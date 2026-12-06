# internal/feeds — M1 notes

Port of PatchOps `integrations/cve-feeds.mjs` (SOFA, MSRC CVRF, CISA KEV).

## Behaviour choices / deviations

* **Persistence**: one `core.FeedState` per feed, written after each
  *successful* feed refresh (apple: `SOFAData` JSON + ETag/Last-Modified;
  microsoft: `{"<month id>": {"revision", "rows": [MSRCRow]}}`; kev: sorted
  `[]core.KEVEntry` + validators). The capability snapshot is stored too and
  restored by `Load` (shown until the next refresh, like PatchOps `restore`).
  `Load` sets the "refreshed at" time to the oldest `FetchedAt` only when
  all three states exist; otherwise the feeds are due at once.
* **Refresh(force=false)** does nothing unless `Due()`; a call while a
  refresh runs waits for it (PatchOps returned the same promise).
* **Size limits / timeouts** (PatchOps had none for size): SOFA and KEV
  32 MiB, MSRC updates list 8 MiB, one CVRF month 96 MiB; 120 s per request,
  180 s per CVRF document; the default client timeout is 180 s.
* **Ordering**: `WindowsCVEsFor` sorts by fixing build then CVE, `ParseCVRF`
  by build then CVE (PatchOps used Map insertion order). SOFA CVE order is
  kept (ordered JSON decoding).
* Capability state while running is `syncing` (PatchOps `running`).
* KEV `Ransomware` is true when `knownRansomwareCampaignUse` is "Known".
* A failed SOFA parse on the primary URL falls through to the mirror
  (PatchOps: a JSON error did the same).

## Contract notes

None blocking. `core.FeedState.FetchedAt` is the time of the refresh that
produced the state.

## Issue #15 (scanner accuracy)

* `ParseCVRF` keys rows by the product's release (`ProductBuild`), not
  blindly by FixedBuild; keeps the product name and a hotpatch flag.
  `IndexMSRCMonths` applies servicing branches (static pairs + pairs that
  share KB and UBR on >= 3 CVEs) and records `Month`, `Via`,
  `ListedUBR` for diagnostics. Month state carries `parser`
  (`msrcParserVersion`); months parsed by an older parser are downloaded
  again on the next refresh.
* `OSFeedSummary` / `ExplainOS` (explain.go) implement
  `core.OSVulnExplainer` for `GET posture/vulnerabilities/diagnose`.
