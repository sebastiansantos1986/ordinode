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
  those, M6). History: one posture point per day (series `posture`) and one
  `{"count":n}` per dashboard query per day (series
  `query:<sha256 of Normalize(q)>`); unchanged points are not rewritten;
  180 kept.
* **Snapshot cache (issue #12): stale-while-revalidate.** Every read
  (`readSnapshot`: Summary, Devices, Overview, Explore, Vulnerabilities,
  Dashboards, CSV, Config, the device page and other services'
  `Snapshot(ctx, false)`) returns the cached snapshot at once. One
  background build (single flight; concurrent readers share it) replaces
  it when it is `cacheTTL` (5 min) old, the patch catalog changed, or a
  generation bump happened (`Invalidate`: source sync, feed refresh,
  device delete/unenroll; every configuration save). `Run` (started by
  the server) builds at start and every 2 minutes, so check-ins appear
  within ~2 minutes; they no longer trigger a build by themselves. Only
  the very first build ever is waited for.
  * After `Invalidate` readers may get the previous snapshot until the
    rebuild it started ends (~1.5 s on 1,600 devices): a deleted device
    can be listed that long. A rebuild already running when `Invalidate`
    comes read the old data, so another build follows it (`runBuilds`).
  * A configuration save waits (up to 10 s) for its rebuild, so the
    saving admin's next page shows the change.
  * `Snapshot(ctx, true)` (Sync now) and ad-hoc group queries build
    synchronously. "Sync now" also works without external sources.
  * `Device(id)` for a device missing from the cached snapshot (just
    enrolled) builds once synchronously, at most every 30 s.
  * A failed background build (error or panic, which is recovered) is
    logged and the previous snapshot kept; the next background build
    starts 30 s later at the earliest (`buildRetry`), not on every read.
    Without any snapshot yet, reads return the error meanwhile.
  * Background builds use the service's own context; when `Run` ends
    (server shutdown) they are cancelled and waited for, also those a
    reader or `Invalidate` started, and none starts afterwards.
* **Build cost** (`BenchmarkServiceSnapshot`, 1,600 devices with live-size
  feeds): 5.8 s -> 1.4 s. AppKey is memoized; inventory is read with one
  `core.PostureInventoryLister` call instead of one
  `ListInventorySnapshots` per device: the same 100-snapshot window per
  device, so MDMRecords still takes each field from the newest snapshot
  that has it (partial DeviceInformation snapshots: Windows DevInfo,
  macOS custom queries), but app lists only on the two snapshots posture
  reads them from. `TestPostureInventoryMatchesPerDeviceReads` checks
  that both paths give the same snapshot. Postgres, 1,600 devices /
  32,000 snapshots of 140 apps: 5.8 s -> 0.84 s.
* **Summary / Devices** (`GET posture/summary`, `GET posture/devices`, the
  Home and Posture pages) read the snapshot through `readSnapshot`.
  `BuildSummary` (plus the trend) is cached per snapshot; sources and
  sync state are live.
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
6. **Agent-only device + Jamf / Intune / CrowdStrike ("both worlds", #27
   follow-up, Shield).** Before, the agent of an agent-only device always
   kept its own `dev:` group (even with `TrustSerial`, whose `sn:` key the
   `dev:` override discarded), so such a Mac/PC was counted twice
   (devices, posture, macOS updates, scanner comparison, "missing from
   Jamf/Intune"). `joinAgentOnlyDevices` now moves the `dev:` group into
   the `sn:<serial>` group of the serial the agent reports when:
   the target has an external record and no `mdm` record; exactly one
   agent-only device reports that serial; same platform; and the
   hostname (short, case-insensitive) or the model (model / model
   identifier, manufacturer prefix ignored) agrees with an external
   record, or the agent has `TrustSerial` and the external records give
   no hostname and no model to compare. Decision: serial matches but
   hostname AND model both differ -> not joined, also with `TrustSerial`
   (real hardware reports the model the MDM/EDR sees). Refused claims
   add a `serial_claim` conflict (`Reason` ambiguous | uncorroborated) to
   both devices. A joined group keeps the external key, takes the
   agent-only Device.ID as ID, and `mergeGroup(agentFallback)` puts the
   agent last for every field, OS (pickOSSource agent-fallback mode),
   apps, KBs, vulnerabilities and the last check-in. `DeviceKey` of an
   agent is always `src:agent:<id>` now; agents without a Device never
   join. Tests: `agentjoin_test.go`.

   **Round 2 (Echo review, Max's decision).** Model identifiers are shared
   fleet-wide ("MacBookPro18,3"), so an unbound-token agent with a known
   serial could join by model and fill gaps (apps -> hidden app CVEs,
   encryption, firewall, compliance) and receive the real device's popups.
   Now:
   * The model corroborates only with `TrustSerial`; without it only the
     hostname does. Hostnames compare as letters and digits only
     (`hostToken`: "Jane's MacBook Pro" = "Janes-MacBook-Pro").
   * `FleetDevice.AgentJoin`: `trusted` (TrustSerial, behaviour above) or
     `claim` (no TrustSerial). A claim join is counted once, but
     `mergeGroup` uses none of the agent's data (no field, OS, apps,
     vulnerabilities, KBs, encryption, security, compliance EA, agent
     compliance, pending updates), only its presence (without its
     encryption), its raw record, the last reboot and the conflicts list.
     The device keeps the external identity (`ext:sn:<serial>`, no
     DeviceID), so the agent-only device's page and ID are not attached
     to the real record; that agent-only Device.ID has no posture device
     meanwhile. A `serial_claim` conflict with reason `unconfirmed` marks it.
   * `FleetDevice.AgentActionable()` is false for a claim join: popups
     (send, rules, preview, group members' "has agent") skip it. Other
     agent-delivered actions go to an Ordinode Device ID, which a claim
     join does not carry. Link review has no approve path for external
     records (`ApproveLink` needs an Ordinode device), so the full join
     comes only from a serial-matching token.
   * The device page renders every conflict (os_version, hostname,
     serial_number, encrypted, apps, serial_claim with its reason).
