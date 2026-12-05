# internal/posture — M1 notes

Port of PatchOps `posture-engine.mjs`, `posture-service.mjs` (posture part)
and `fleet-config.mjs`; `posturetest` ports `sample-fleet.mjs`.

## Behaviour choices / deviations

* **Sources**: Ordinode MDM devices (`MDMRecords`) and agents
  (`AgentRecords`) are sources `mdm` / `agent`. Field precedence and app
  inventory precedence follow `doc.go`. A group that contains records of an
  Ordinode Device uses the best key of that device's records (serial >
  hostname > source id), so an agent with a placeholder serial still joins
  its MDM device. `FleetDevice.MDMStatus` comes from `Input.DeviceStatuses`
  (the service passes every Device's status), else from the mdm record's
  raw JSON.
* **App versions** from MDM/agent inventory: `ShortVersion` when set, else
  `Version` (same rule as internal/patching).
* **New check** `agent_not_reporting` (medium): agent last seen longer ago
  than 3 × the policy inventory interval (default 3 × 900 s) while MDM saw
  the device in the last 7 days. No check for "MDM without agent".
* **Value errors in queries** are parse errors (see query/NOTES.md).
* **Service**: no sample mode, no sync/feeds triggering (the server wires
  those, M6). Cache: fingerprint of device count + newest device LastSeenAt
  + agent count + newest agent LastSeenAt + catalog + a generation bumped by
  `Invalidate` and every save; 5 minutes max. History: one posture point per
  day (series `posture`) and one `{"count":n}` per dashboard query per day
  (series `query:<sha256 of Normalize(q)>`); unchanged points are not
  rewritten; 180 kept.
* **Summary / Devices** (`GET posture/summary`, `GET posture/devices`, the
  Home and Posture pages): read the snapshot through `readSnapshot`, which
  serves the cached snapshot for up to 5 minutes even when devices or agents
  checked in since (the full fingerprint changes on nearly every request on
  a large fleet, so `Snapshot` would recompute every time); a catalog
  change, a save, `Invalidate` or `Snapshot(fresh)` (Sync now) is seen at
  once. Concurrent callers share one recompute. `BuildSummary` (plus the
  trend) is cached per snapshot; sources and sync state are live.
  `FilterDevices` mirrors the Posture page's former client-side filter.
  1,600 synthetic devices: summary ≈ 7 KB vs ≈ 2.8 MB for `GET posture`
  (`TestSummaryPayloadSize`).
* `SaveDashboard` returns ErrInvalid when a 51st dashboard would be created
  (PatchOps silently dropped it). Empty/nameless rules and invalid tracked
  KBs are skipped on save, as in PatchOps; invalid rule conditions and
  duplicate names are ErrInvalid.
* Group membership: the service asks `SourceService.UserGroups` for the
  groups referenced by dashboards, rule scopes and recent ad-hoc queries
  (last 20). A query naming a group not fetched yet recomputes the snapshot
  synchronously instead of returning "loading" counts. Warnings: Intune not
  configured, or its `groups` capability is `no_permission`.
* Default dashboards have stable widget IDs (`w_<dashboard>_<n>`).
* Overview `sources` = external statuses + synthesized `mdm` and `agent`
  entries. CSV uses `encoding/csv` quoting (adds a trailing newline).

## Contract problems (resolved at integration)

1. **Legacy rule patterns.** `core.SoftwareRule` now has `MacOS` / `Windows`
   (`core.RulePatterns`, a list or a comma-separated string).
   `SanitizeSoftwareRule` converts them into a Detect condition for a
   platform without one and drops them, so rules sent through the API keep
   them. `UpgradeLegacyRule` / `DecodeSoftwareRules` just decode and
   sanitize.
2. **detect_source.** `core.RuleDetectSource` is a tri-state: unset
   (inferred from the name), `crowdstrike`, `off`. JSON null and the
   pre-integration value `"none"` decode as `off` (`DetectSourceNone` is
   deprecated). An explicit `off` is kept for every rule.
3. **crowdstrike_connected.** `FleetDevice.CrowdStrikeConnected` is set by
   `Compute` from `Input.Connected`; `EvaluateSoftwareRule` and the rule
   preview use it and no longer guess from the device's records.
4. `posture.Input` gained `DeviceStatuses` (optional; owned by this package).
5. **Pending agent links.** `AgentRecords` blanks the serial of an agent
   with `Agent.PendingLink`, so an unconfirmed serial claim never merges the
   agent into the device that owns the serial (integration fix; before, the
   claimed serial merged the placeholder into the real device in posture).
