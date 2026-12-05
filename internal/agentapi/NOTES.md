# agentapi — implementation notes (module M4)

## What is here

| File | Content |
|---|---|
| `service.go` | `Service`, `NewService`, shared helpers (settings JSON, audit, revocation) |
| `tokens.go` | `CreateToken`, `ListTokens`, `RevokeToken` |
| `enroll.go` | `ParseCSR`, `Enroll`, `Renew`, `Identify`, device resolution |
| `links.go` | serial-spoofing protection, `PendingLink`, `LinkApprover` (`PendingLinks`, `ApproveLink`) |
| `agents.go` | `Heartbeat`, `Inventory`, `Get/List/Revoke/Delete`, `Policy/SetPolicy` |
| `notifications.go` | `core.NotificationService` (simulation only) |
| `deploy.go` | `AgentDeployer`, `EnrollmentHook`, install tickets |
| `sanitize.go` | `SanitizeHeartbeat`, `SanitizeInventory`, `ClampPolicy`, `SanitizeNotificationSettings` |
| `handler.go` | `/agent/v1/*` HTTP handler, body decoding, enroll rate limits |
| `remotelock.go` | `core.RemoteLockService`: remote lock of Windows PCs through the agent (issue #19) |

Tests use in-test fakes (`fakes_test.go`: a partial `core.FullStore`, an
audit recorder and a `CommandService` that builds payloads with
`internal/agentinstall`) and a real `pki.LocalCA`, so they do not depend on
M5's store. `e2e_test.go` runs the API over real TLS with client
certificates.

## Deviations from the contracts (for the architect)

1. **Serial linking is narrower than `types_agent.go` rule 2** ("newest
   device with the same platform and serial"). Rule 2 lets anyone with an
   unbound token attach an agent (inventory, notifications, and, through
   "one active agent per device", the revocation of the real agent) to any
   device whose serial they know. Implemented rule (see `links.go`):
   bound token -> that device; serial of an agent-only device without an
   active agent -> that device; no match -> new agent-only device; serial of
   an MDM device, or of an agent-only device whose agent is still active ->
   a separate placeholder device (unmanaged, no serial, Identifier
   `agent:<agent ID>`) plus a **pending link** that an admin approves.
   **Resolved at integration:** the state is `core.Agent.PendingLink`
   (migration 0005 moved the old `agent.pending_links` settings document
   onto the agents rows), and the admin routes `GET agents/pending-links`,
   `POST agents/{id}/link {device_id?}` and `DELETE agents/{id}/pending-link`
   are in `api.FleetRoutes`, served through `LinkApprover` (`PendingLinks`,
   `ApproveLink`, `RejectLink`; audited `agent.link_approved` /
   `agent.link_rejected`).
2. **Deploy does not create the enrollment token up front** (contract:
   "Deploy creates a device-bound single-use agent token (TTL
   DeployAgentTokenTTL)"). It creates an *install ticket* instead (next
   section); the device-bound single-use token is created when the ticket is
   redeemed, and its secret never leaves the server. The ticket has the
   DeployAgentTokenTTL lifetime. Tickets live in the settings document
   `agent.install_tickets` (hashes only).
3. `AgentInstallRequest.EnrollmentSecret` carries the ticket
   (`ticket:<base64url>`), not a token secret. Agents send it unchanged in
   `AgentEnrollRequest.Token`.
4. Enroll can answer **409** (`ErrConflict`) for a ticket whose install
   command the device has not acknowledged yet; agents retry. Not listed in
   `paths.go`.
5. JSON bodies: the task asked for "strict JSON", `doc.go` says unknown
   fields are ignored (agents of different versions). Implemented: exactly
   one JSON object, nothing after it, type mismatches rejected,
   Content-Type `application/json` required (415), gzip accepted with the
   8 MiB limit applied after decompression (413), unknown fields ignored.
6. `SanitizeNotificationSettings` overlay: a zero `MaxDeferrals` means
   "keep" (send -1 for zero); booleans are always taken from the input.
7. agentapi may not import `internal/agentinstall`, so package validation
   for `SetDeploymentSettings` is duplicated in `deploy.go`
   (`validatePackage`); the builders validate again at Enqueue.

## Token redaction: install tickets (security review fixes)

- Stored install commands carry only `core.AgentInstallSecretPlaceholder`.
  The ticket is rendered at delivery (`RenderCommandForDelivery`, a
  `core.CommandDeliveryRenderer` that core calls from `NextForDevice` /
  `PendingForDevice` outside the device lock; wired through
  `server.lateHook`). Every delivery gets a fresh ticket; the store keeps
  only hashes (`installTicket.Hashes`, max 8). GET /commands, the deploy
  response and the audit log never show a ticket (the API also redacts
  legacy commands; core redacts `ticket:` values in audit details).
- Possession of a ticket therefore proves receipt over the device's MDM
  channel. Binding the agent CSR key to a device-attested key is not
  feasible (MDM identity key is not reachable by the agent; neither MDM
  protocol attests arbitrary keys).
- Enroll still requires the ACK of the install command (409 before).
- Replay burns the ticket and purges the first agent: certificate revoked,
  its inventory snapshots deleted, its row deleted. The agent it replaced
  is not restored (its certificate is already revoked); redeploy.
- After a macOS ticket enrollment, the config profile is queued again
  without `EnrollmentToken` (`agent.config_scrub_queued`).
- Agents never write MDM device fields; agent-only devices take hostname,
  model and OS version, never a serial change.
- Bodies: `checkJSONBounds` refuses arrays > 20000 elements, strings >
  64 KiB and nesting > 32 before decoding (413). Per agent: 60 calls/min,
  inventory token bucket (burst 3, 1/min). Agent snapshots: newest 10 per
  device (`core.InventorySnapshotPruner`, memory + postgres stores).
- Notification actions: one per notification and agent (repeats answer
  the recorded one, 200). `RejectLink` runs under `s.mu`.

## Other behaviour choices

- Enroll is compensated (integration): until the commit point a failure
  deletes the agent and a device created for it, revokes the issued
  certificate and releases the token use (`rollbackEnroll`). Reading the
  policy and marking an install ticket redeemed happen before the commit
  point, so a client never gets an error for an enrollment that took
  effect. `TestEnrollCompensation` injects store failures.
- Audit actions used: `agent_token.created/revoked`, `agent.enrolled`,
  `agent.enroll_failed` (reason, platform, token_id, serial; never the
  secret), `agent.link_pending`, `agent.link_approved`, `agent.link_rejected` (new),
  `agent.replaced`, `agent.renewed`, `agent.revoked`, `agent.deleted`,
  `agent.policy_updated`, `agent.deployment_updated`, `agent.deploy_queued`,
  `notification.queued`, `notification.settings_updated`.
- Enroll and renew certificates are not bound with
  `Store.BindCertificate` (that row field is used for MDM identities); the
  binding is `Agent.CertFingerprint` / `CertSerial`, and the handler checks
  fingerprint and CN against the agent on every request.
- The handler checks `CA.Verify` and then `VerifyTemplate(agent-identity)`;
  `NewHandler` refuses a CA without `VerifyTemplate` (pki.LocalCA has it).
- Rate limits: enroll 10/min per client IP and 10/min per token hash,
  in-process (single replica).
- Inventory: `CollectedAt` is the server time; the agent's `captured_at` goes
  to `Extra["captured_at"]`. macOS snapshots also set `Manufacturer=Apple`
  and the deprecated `FileVaultEnabled`.
- Heartbeat: empty strings and nil KB lists keep the previous values;
  `SeenAt` from the agent is ignored (server time is authoritative).
- `DeviceEnrolled` does nothing when the device already has an active agent.
- `Delete` deletes an agent-only device once no agent references it.

## Wiring notes for M6

- Mount with `NewHandler(HandlerConfig{Agents: svc, Notifications: svc, CA:
  ca, ClientCerts: extractor, ClientIP: api.ClientIP})`.
- In header mode, the proxy must let `POST /agent/v1/enroll` through without
  a client certificate (as before).
- `ServiceConfig.ServerURL` must be the external https base URL, or Deploy
  answers ErrInvalid.

## Remote lock (issue #19, docs/remote-lock-windows.md)

- State: one settings document per device, `agent.remote_lock.<device id>`
  (`storedLock`: the public `core.RemoteLock` + the unlock code + whether it
  was used). No migration; history capped at `core.MaxRemoteLockHistory`.
- The unlock code (16 chars, ~79 bits, `XXXX-XXXX-XXXX-XXXX`) is generated
  here with crypto/rand and stored in that document in clear text so admins
  can read it to a user (database access = code access; it only unlocks one
  computer once). It leaves the server only through `RevealUnlockCode`
  (admin, audited `remote_lock.code_revealed`) and in `GET /agent/v1/lock`
  while the agent has not applied the lock yet (`?applied=` differs).
- Agent protocol is desired-state: `Instruction(applied)` answers lock /
  unlock / none; the agent converges and reports with `Report`. A lock the
  computer applies but the server no longer tracks (device record deleted,
  lock replaced) is answered with "unlock <that id>" (fail-open). A failed
  lock is terminal (the agent rolled it back); a new request makes a new lock.
- Audit actions: `remote_lock.lock`, `remote_lock.unlock` (reason in details,
  `repeated=true` for idempotent repeats), `remote_lock.code_revealed`,
  `remote_lock.reported`, `remote_lock.break_glass_used`.
