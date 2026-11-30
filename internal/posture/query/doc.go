// Package query is the Cyclops-style fleet query language of PatchOps
// (services/control-plane/src/fleet-query.mjs), ported to Go:
//
//	e/ Device f/ Platform = windows f/ OSRelease = 11 f/ LastSeenAt < 7d
//	e/ Device f/ Platform = windows r/ ( e/ SecurityPatch f/ UniquePatchId contains_any (KB5032190,KB5033375) )
//	e/ Device f/ Platform = macos not r/ ( e/ SoftwareRule f/ Name = "Okta Verify" f/ Status = installed )
//	e/ Device r/ ( e/ App f/ Name contains chrome f/ Version < 142 )
//	e/ Device f/ LastSeenAt > 30d or e/ Device f/ Encrypted = false
//
// It is pure (no I/O) and safe for concurrent use. Used by internal/posture
// (Explore, dashboards, rules) and by internal/patching (update-plan rings
// and app clauses).
//
// OWNER: module M1 "feeds+posture" (docs/merge-patchops.md).
// Imports allowed: standard library, internal/core.
//
// Grammar and semantics are exactly PatchOps' (see the reference in
// docs/merge-patchops.md and the PatchOps tests in fleet.test.mjs):
// e/ entity, f/ filters (AND), "or" between groups, ( ... ) grouping,
// r/ ( clause ) / !r/ / not r/ relations, top level "and|or e/ Device ..."
// joins; operators = != < > <= >= ~ contains not_contains contains_any
// contains_all in not_in starts_with ends_with exists not_exists; quoted
// values '…', "…", “…”; value lists ( a, b ); types string (case-
// insensitive), number, version (core.CompareVersions), date (durations
// 7d, 12h, 30min, 2w, 3mo, 1y: "< 7d" = within the last 7 days), bool,
// list; Platform aliases win/mac/osx; entity and field aliases (Cyclops /
// CrowdStrike names such as CrowdstrikeFalconHostType, EntityName, KB).
//
// Ordinode changes (documented in docs/merge-patchops.md):
//   - Device fields added: InMDM (Ordinode MDM present), MDMStatus,
//     HasAgent now means Ordinode Agent; DiscoveredBy values are
//     "Ordinode MDM", "Ordinode Agent", "Intune", "Jamf", "CrowdStrike Falcon";
//     the legacy value "PatchOps Agent" is accepted as an alias of
//     "Ordinode Agent" so pasted PatchOps queries keep working.
//   - Errors are *Error (wrapping core.ErrInvalid) with the 0-based
//     character Position.
//
// Required tests: every example above, every operator per type, nested
// relations / negation / OR groups / aliases (port fleet.test.mjs "Cyclops
// queries" tests), error positions ("query errors point at the problem"),
// ParseEntityClause for App and Device, Describe output, ReferencedGroups,
// GroupValue buckets, a fuzz test that Parse never panics.
package query
