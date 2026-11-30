# internal/patching: implementation notes (M2)

Ported from PatchOps `patch-engine.mjs` (assessDevice), `update-plans.mjs`,
`store.mjs` (catalog and remediations) and the plan glue in
`posture-service.mjs`. Tests port `patch-engine.test.mjs`,
`update-plans.test.mjs` and the "approved baselines" test of
`store.test.mjs`.

## Safety

Remediation is simulation-only, as it is in PatchOps. A draft is a stored
record (`install_approved_package`, `draft`, `simulation`). Nothing in this
package downloads, executes, elevates privileges, installs, restarts,
enqueues MDM commands or calls agents. Update plans only read inventory.

## Behaviour choices and differences from PatchOps

- **Catalog.** Invalid input returns a readable error that wraps `ErrInvalid`
  (PatchOps returned `null`). The identity is computed from the trimmed and
  truncated values. An unknown severity still falls back to `medium`, as in
  PatchOps.
- **Findings.** `Status ""` returns outdated findings only, and `"all"`
  (`core.FindingStatusAll`, accepted by the API) returns every finding. `DeviceID` accepts a FleetDevice.ID or an Ordinode
  Device.ID. Results are sorted by severity, then hostname, then app name.
  (PatchOps only had a mock findings screen.)
- **Remediation.** An app that is not outdated gives `ErrInvalid`; an unknown
  device or catalog entry gives `ErrNotFound` (PatchOps returned `null`). If
  several copies of the app are outdated, the draft uses the oldest one
  (PatchOps used the first copy).
- **Plan days.** `days_left` and ring `upcoming` use calendar days in
  `Config.Location`, as doc.go asks. PatchOps used the UTC date. The
  calculation uses dates, not durations, so a DST change does not shift it.
- **Plan names.** A duplicate name (case-insensitive) gives `ErrConflict` with
  the message `A plan named "x" already exists`. PatchOps returned 400.
- **Plan limit.** A 51st plan is refused with `ErrConflict`. PatchOps
  silently deleted the oldest plan.
- **Plan IDs.** In `SaveUpdatePlan`, an empty ID creates a plan. A non-empty
  ID must name an existing plan, otherwise `ErrNotFound`. PatchOps created a
  plan with the client's ID. New IDs are `plan_` followed by 12 random hex
  characters.
- **Rings.** More than 6 rings are truncated to 6 without an error, as in
  PatchOps. A device belongs to the first ring it matches even when the app
  is not installed on it (so it is in no later ring), as in PatchOps.
- **Unparsable stored plans.** If a stored plan's query no longer parses
  (for example after a language change), it is listed with empty rings and a
  logged warning. The rest of `UpdatePlans` still works.
- **History.** Today's point is written only when it changed, and 120 points
  are kept, as in PatchOps. `UpdatePlan(id)` also records the point.
- **Evidence** is new in Ordinode:
  - "Before" is the plan app's version in the oldest Ordinode inventory
    snapshot collected in the plan window. The snapshot must come from the
    source that feeds the device's apps: agent snapshots for an agent,
    `InstalledApplicationList` snapshots for MDM.
  - The plan window starts at whichever is earlier: the plan's `CreatedAt`,
    or the first ring start at local midnight.
  - External-only devices have no inventory history, so their before version
    is empty.
  - For MDM apps the version is `ShortVersion`, or `Version` when
    `ShortVersion` is empty. M1 should use the same choice in `MDMRecords`.
  - Reading stops after 20 pages of 500 snapshots per device.

## Contract issues (worked around here, for the architect)

1. **Notification counts in evidence** (resolved at integration).
   `patching.Store` has `ListNotifications`. For each plan member with an
   Ordinode device, the report counts the notifications created in the plan
   window: `sent`, `delivered` (delivered or acknowledged) and
   `acknowledged`. It also fills `devices_acted` (members with at least one
   action in the window), `deferred` (the number of `defer` actions) and one
   count per action name. The row evidence lists both.
2. **API mapping.** `CatalogInput` has no ID. `DELETE catalog/{id}` is
   `DeleteCatalogEntry`, and an unknown ID gives `ErrNotFound`. This is not
   a problem, only a note for M6.

## Testing seam

Plans use the package variable `engine`, which is the query language as the
plans use it. In production it is `internal/posture/query`. The tests run
each plan scenario twice:

- with a small fake engine, so the plan logic is tested on its own;
- with the real query package, which is skipped while that package is a stub.
