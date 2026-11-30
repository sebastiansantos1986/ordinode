// Package patching is the patch-management loop of PatchOps
// (patch-engine.mjs, update-plans.mjs, store.mjs catalog/remediations,
// evidence exports): approved-version catalog, per-device findings,
// simulation-only remediation drafts, update plans with deployment rings
// (PatchOps "campaigns" are merged into update plans) and evidence reports.
// *Service implements core.PatchService.
//
// Version comparison and software identity are core.CompareVersions and
// core.SoftwareIdentity (implemented by the architect; do not duplicate).
//
// OWNER: module M2 "patching" (docs/merge-patchops.md).
// Imports allowed: standard library, internal/core, internal/posture/query
// (pure parser/evaluator for plan app clauses and ring queries). Device
// data comes only from core.PostureService.Snapshot.
//
// Safety: remediation stays SIMULATION ONLY exactly as in PatchOps. A draft
// records intent (type install_approved_package, status draft, execution
// mode simulation) and can never download a package, elevate, close apps,
// install or restart. Nothing in this package enqueues MDM commands or
// agent jobs. Update plans never install anything either: devices move
// from pending to updated when inventory reports the target version.
//
// Behaviour (ported):
//   - Catalog: platform macos|windows, name/identifier/approved_version
//     required (trimmed; 120/180/80 chars), severity default medium,
//     identity = core.SoftwareIdentity(platform, name, identifier,
//     identifier); saving an existing identity updates that entry.
//   - Findings (Assess): per installed app of a FleetDevice, identity from
//     the app (bundle id / name); catalog hit -> outdated when
//     CompareVersions(installed, approved) < 0 else compliant; no hit ->
//     unmanaged. Summary highest severity critical > high > medium (any
//     outdated) > none.
//   - Update plans (SanitizeUpdatePlan / EvaluateUpdatePlan): name <= 80
//     unique case-insensitively, app clause must be an App clause with at
//     least one f/ filter, target version must start with a digit, 1..6
//     rings, ring query must parse, deadline >= start, status
//     draft|active|paused|done (default active), ID "plan_" + 12 hex.
//     Each device joins the FIRST ring it matches (empty ring query =
//     everyone else), platform filter applies; devices without app
//     inventory count as no_data; devices without the app are not part of
//     the plan; updated when highest installed version >= target. Ring
//     state empty/done/overdue/upcoming/in_progress; plan state
//     <status> unless active, then complete/overdue/on_track; days left in
//     calendar days of Config.Location. One history point per plan per day
//     (MetricSeriesPlanPrefix, 120 kept); deleting a plan deletes its series.
//   - Evidence (NEW, replaces PatchOps' static sample downloads): "posture"
//     = every FleetDevice with risk level/issues; "update_plan" = every ring
//     member with before version (oldest inventory version in the plan
//     window) / after version (current), status and the notification
//     actions recorded for the device. CSV cells starting with = + - @ TAB
//     CR are prefixed with '.
//
// Required tests: catalog validation + identity upsert, Assess (unmanaged /
// outdated / compliant, vendor-style versions), remediation only for
// outdated apps and always simulation, plan validation messages, first-
// matching-ring assignment, no_data vs not-installed, ring/plan states and
// days_left across a DST change, history points, plan delete removes
// history, evidence JSON + CSV neutralisation (port update-plans.test.mjs,
// patch-engine.test.mjs, store.test.mjs "approved baselines").
package patching
