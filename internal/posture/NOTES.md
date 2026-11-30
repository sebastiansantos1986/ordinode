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

## Contract problems (worked around here)

1. **Legacy rule patterns.** `core.SoftwareRule` has no `macos`/`windows`
   pattern fields, so `SanitizeSoftwareRule` cannot see PatchOps' legacy
   rules. `UpgradeLegacyRule` / `DecodeSoftwareRules` take the raw JSON;
   the service uses them when it loads `SettingSoftwareRules`. Rules arriving
   through the API (already decoded into `core.SoftwareRule` by M6) lose the
   legacy fields; the API should send `detect` conditions.
2. **detect_source null vs absent.** Go "" cannot distinguish them. "" means
   "infer" (CrowdStrike/Falcon-named required rules use the sensor); any
   other value opts out and is stored as `"none"` (`DetectSourceNone`) for
   such rules so the opt-out survives re-sanitising.
3. **crowdstrike_connected.** `FleetDevice` does not record whether
   CrowdStrike is connected. `Compute` and `PreviewSoftwareRule` use the real
   state; the exported `EvaluateSoftwareRule` infers it from the device having
   a CrowdStrike record.
4. `posture.Input` gained `DeviceStatuses` (optional; owned by this package).
