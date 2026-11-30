# internal/posture/query — M1 notes

Port of PatchOps `fleet-query.mjs`; grammar, aliases, operators and
descriptions are kept verbatim.

## Deviations

* **Value errors at parse time.** PatchOps threw "is not true or false",
  "is not a number", "is not a date or duration like 7d" and "Operator X is
  not supported for true/false fields" while *evaluating* (and only when a
  device reached the comparison). `Run`/`MatchDevice` cannot return errors,
  so `Parse` reports them, with the value's position.
* Positions are 0-based **rune** offsets (JS used UTF-16 units; equal for
  BMP text).
* `ParseEntityClause` also rejects input that escapes the wrapper
  (`... ) or e/ Device ...`), which PatchOps silently accepted.
* Ordinode fields: `InMDM`, `MDMStatus`; `HasAgent` = Ordinode Agent;
  `DiscoveredBy` values "Ordinode MDM", "Ordinode Agent", "Intune", "Jamf",
  "CrowdStrike Falcon"; "PatchOps Agent" is accepted as an alias.
* Absolute dates accept RFC 3339, `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM[:SS]` and
  `YYYY-MM-DD HH:MM:SS` (JS `Date.parse` accepted more).
* `core.QueryField` has no `label`, so the PatchOps reference labels are not
  exported.
