// Package connectors runs the READ-ONLY external sources ported from
// PatchOps (services/control-plane/src/integrations/{intune,jamf,
// crowdstrike,http,inspect}.mjs and the sync part of posture-service.mjs)
// and stores what they return. *Service implements core.SourceService;
// the sub-packages intune, jamf and crowdstrike implement
// core.SourceConnector. Shared helpers (HTTP with retries, capability
// inspection, redaction) live here.
//
// OWNER: module M3 "connectors" (docs/merge-patchops.md). Also owns
// contrib/intune and contrib/jamf (the helper scripts admins upload).
// Imports allowed: standard library, internal/core; sub-packages
// additionally internal/connectors.
//
// Rules:
//   - Connectors only READ (GET, plus the OAuth token POST). Nothing ever
//     writes to Intune, Jamf or CrowdStrike. Graph links that are not under
//     graph.microsoft.com/v1.0 or /beta are refused; Jamf/CrowdStrike
//     pagination never follows a host other than the configured one.
//   - File sources (docs/DEMO-DATA.md, file.go and the sub-packages'
//     file.go): jamf.FileConnector, intune.FileConnector and
//     crowdstrike.FileConnector read API-shaped JSON from local files and
//     run the live normalization on it. They make no network request, keep
//     no state and implement none of the write interfaces; config refuses
//     file sources together with any live connector setting.
//   - Credentials come from config (internal/config, module M6) and are
//     never stored in the database, never logged, never returned by the API,
//     never in SourceState.ConnectorState, never in error messages.
//     Raw samples are redacted (Redact: keys matching
//     secret|password|token|recovery_?key|private -> "[redacted]"; the
//     value/values of a {name, value(s)} attribute whose name matches
//     SecretAttributeName, e.g. Jamf "LAPS Password" -> "[redacted]"; arrays
//     cut at 15 items). Field examples come from the redacted record.
//   - Sync scheduling (Service.Start): each configured source syncs when
//     due (Config.Interval, default 30m, min 5m; after a failure retry
//     after 5m), concurrently, one sync per source at a time. A failed
//     sync keeps the previous records (state stale) or error when none.
//     After each successful source sync records are stored with
//     Store.ReplaceSourceRecords and the state with PutSourceState, then
//     Config.OnSynced is called (the server uses it to invalidate posture).
//     On Start, stored records and states are loaded first so the console
//     shows data immediately ("from_cache").
//   - Intune group membership (GroupResolver) is fetched only for the
//     groups referenced by queries (max 25 conditions, 50 groups,
//     transitive members), after each Intune sync and on demand.
//   - HTTP: retries 429/5xx/timeouts/truncated bodies up to 4 times with
//     Retry-After (max 60s) or exponential backoff (max 15s); 401 ->
//     "credentials were rejected", 403 -> "the API client is missing a
//     required permission" (capability state no_permission).
//
// Required tests (httptest fakes only, never real APIs): Graph and Jamf
// paging with app-only tokens; Intune apps re-read only for devices whose
// lastSyncDateTime changed; KB remediation output parsing (ORDINODE_KBS and
// legacy PATCHOPS_KBS markers); Jamf OAuth then basic-auth fallback,
// extension attributes, architecture, FileVault; CrowdStrike cloud
// autodiscovery via x-cs-region, servers skipped, Darwin -> macOS versions,
// apps (libraries/extensions skipped), incremental CVEs with full refresh
// and 400 fallback, missing scopes reported not fatal; HTTP retry and
// truncated-body retry; redaction; service scheduling, stale-on-failure,
// state persistence (port posture.test.mjs / fleet.test.mjs connector tests).
package connectors
