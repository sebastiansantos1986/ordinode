# internal/connectors (module M3) notes

Ported from PatchOps `services/control-plane/src/integrations/{http,inspect,intune,jamf,crowdstrike}.mjs`
and the sync part of `posture-service.mjs`. Standard library only. Tests use
`httptest` fakes and `jamf/testdata/computer.json` only; no test calls a
vendor API.

## Wiring for M6 (config → connector)

| Config key (§5.4) / env | Connector field |
|---|---|
| `intune_tenant_id` / `MDM_INTUNE_TENANT_ID` | `intune.Config.TenantID` |
| `intune_client_id` / `MDM_INTUNE_CLIENT_ID` | `ClientID` |
| `intune_client_secret` (`_file`) / `MDM_INTUNE_CLIENT_SECRET` (`_FILE`) | `ClientSecret` |
| `intune_include_apps` / `MDM_INTUNE_INCLUDE_APPS` (default **true**) | `IncludeApps` |
| `intune_app_concurrency` / `MDM_INTUNE_APP_CONCURRENCY` (4, 1..10) | `AppConcurrency` |
| `intune_kb_script_id` / `MDM_INTUNE_KB_SCRIPT_ID` (GUID) | `KBScriptID` |
| `jamf_url`, `jamf_client_id`, `jamf_client_secret` (`_file`), `jamf_username`, `jamf_password` (`_file`), `jamf_page_size` / `MDM_JAMF_*` | `jamf.Config.URL/ClientID/ClientSecret/Username/Password/PageSize` |
| `crowdstrike_client_id`, `crowdstrike_client_secret` (`_file`), `crowdstrike_cloud`, `crowdstrike_base_url` / `MDM_CROWDSTRIKE_*` | `crowdstrike.Config.ClientID/ClientSecret/Cloud/BaseURL` |
| `crowdstrike_include_servers` (false), `crowdstrike_apps` (**true**), `crowdstrike_vulnerabilities` (**true**), `crowdstrike_full_sync_hours` (24) | `IncludeServers`, `CollectApps`, `CollectVulnerabilities`, `FullSyncInterval` |
| `posture_sync_minutes` / `MDM_POSTURE_SYNC_MINUTES` (30, min 5) | `connectors.Config.Interval` |

File sources (synthetic demo data, `docs/DEMO-DATA.md`):
`demo_data_dir` / `MDM_DEMO_DATA_DIR` builds `jamf.NewFile(<dir>/jamf.json)`,
`intune.NewFile(<dir>/intune.json)` and
`crowdstrike.NewFile({Path: <dir>/crowdstrike.json, IncludeServers})`;
`jamf_file`, `intune_file`, `crowdstrike_file` (`MDM_*_FILE`) set one file
each. In file mode `internal/server` builds no live connector, and config
validation fails when any live connector setting, `jamf_deploy`,
`intune_write` or `app_patching_tools` is also set.

Build a connector only when its `Config.Configured()` is true; `New` returns
`ErrInvalid` otherwise. The Go zero value of `IncludeApps`, `CollectApps` and
`CollectVulnerabilities` is false, so the config layer must apply the
documented `true` defaults. `crowdstrike_cloud` accepts us-1, us-2, eu-1,
us-gov-1, us-gov-2; empty means autodetect from `X-Cs-Region`.

## Behaviour choices

* **Sync is "Sync now".** `core.SyncRequest` has no force flag, so an explicit
  `Service.Sync` runs the selected sources at once, due or not. Only the
  background scheduler applies the due rule (interval, or 5 min back-off after
  a failure). A source that is already syncing is never started twice; with
  `Wait` the call waits for the running sync. After `stop()`, `Sync` returns
  `ErrConflict`.
* **Failures.** A failed sync, or a failed `ReplaceSourceRecords`, sets the
  source to `stale` when records exist and to `error` otherwise. The previous
  records stay. `OnSynced` runs only after success. The status, with its
  capabilities and the connector state, is persisted after every attempt. A
  connector panic becomes an `internal error` failure.
* **Restart.** `Start` loads records and states synchronously, calls
  `ImportState`, and shows the saved capabilities while the live ones are
  still `not_run`. The service does this, not `Capability.Restore`, because
  `core.SourceConnector` has no restore hook. A source saved as `syncing` is
  shown as `ok` (with records) or `pending`. `SourceStatus` has no
  `from_cache` field, so that PatchOps flag is not exposed.
* **Scheduler.** It checks every 30 s and syncs due sources concurrently, one
  sync per source. `Records` reads the store directly.
* **Group membership** (Intune). Caching lives in `intune.Connector`:
  `ResolveGroups` answers from the cache when every condition is known.
  Otherwise it fetches the union with the conditions already known (max 25
  conditions, 50 groups, transitive members). After a failure the same set
  is not retried for 5 min. `Collect` refreshes the known set after each
  sync, and the membership is part of `ExportState`, so a restart keeps it.
  An empty condition list clears the cache (capability `disabled`).
  `Service.UserGroups` only delegates.
* **Serial numbers.** `SourceRecord.SerialNumber` holds
  `core.NormalizeSerial(raw)`. Placeholder serials therefore become `""`; the
  raw value is still in `Raw`.
* **Emails.** `SourceRecord.User.Email` is lower-cased, as the type doc asks.
* **HTTP.** Redirects are never followed, so a bearer token or token form
  cannot leak to another host. The timeout covers the whole request including
  the body (180 s). Bodies are capped at 512 MiB. Retry backoff is
  `2^attempt s`, max 15 s, as in PatchOps. Network errors drop the URL. `Do`
  returns the response with the `*Error` on non-2xx, so CrowdStrike can read
  `X-Cs-Region`. `PostForm` (token requests only), `TokenCache`, `Progress`,
  `Scrub`, `CheckBaseURL` and the JSON helpers in `jsonvalue.go` are
  additions shared by the sub-packages.
* **Credentials.** They are used only in the token POST, never logged and
  never in state. `Connector.String`/`GoString` redact them, because `%+v` on
  the struct would otherwise print `cfg`. As defence in depth, every error and
  capability error goes through `connectors.Scrub(err, secret, password)`,
  since vendor error texts are echoed. Tests check this with token endpoints
  that echo the secret.
* **Capability.** `Begin` sets the state `"running"`, as its doc comment says.
  That is not a `core.SourceState*` constant, so the UI should treat it like
  `syncing`. The doc says the type is not safe for concurrent use, but it is
  mutex-guarded: the service reads `Snapshot` during a sync. PatchOps' `query`
  field (the accepted Spotlight filter and facets) has no slot in
  `core.SourceCapability`. It is kept internally and in the state.
* **Jamf.** OAuth is used when an API client is configured. If it is refused
  with 400/401/404 and a username and password are also configured, the basic
  account is tried. Extension attributes are collected in sorted key order;
  duplicate names keep the last value, and the result is sorted by name. Go
  maps lose the JSON key order that PatchOps relied on. `Raw` leaves out
  `applications` and redacts e.g. `personalRecoveryKey`.
* **CrowdStrike.** A saved base URL in the state is used only when
  autodetecting and only when it is one of the known `Clouds`.
  `MaxApps`/`MaxVulnerabilities` have a floor of 1000 and `FullSyncInterval`
  a floor of 1 h, as in PatchOps. Apps and CVEs are collected concurrently.
  Per-host lists are sorted (apps by name and version, CVEs by ID).
* **Intune KB markers.** `ORDINODE_KBS:` is preferred, and the legacy
  `PATCHOPS_KBS:` is accepted. KBs need 6–8 digits after "KB", and
  `core.NormalizeKB` is applied.

## Contract notes (nothing in core/contract was changed)

* `core.SyncRequest` lacks a force flag (see "Sync is Sync now" above).
* `core.SourceConnector` has no capability-restore hook, so the service
  overlays the saved capabilities.
* `core.SourceStatus` has no `from_cache` field, and
  `core.SourceCapability` has no `query` field.
* The `Capability.Begin` doc says `"running"`, which is not among the
  `core.SourceState*` constants.

## contrib/

`contrib/intune/Detect-InstalledKBs.ps1` prints `ORDINODE_KBS:` and
`contrib/jamf/EA-Java-Versions.sh` is rebranded. Both were checked against
`scripts/{intune,jamf}` in PatchOps; the logic is unchanged.
