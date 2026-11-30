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

## Token redaction: install tickets

Command payloads are stored verbatim and the admin API shows
`apple_payload` / `windows_ops` to viewers, and the agent needs *some*
credential delivered through MDM. The choice is "a separate exchange keyed by
a nonce", done inside the enroll call:

- The payload carries a ticket. The store keeps only its SHA-256.
- Enroll accepts a ticket only after the device ACKNOWLEDGED the
  `InstallAgent` command through MDM (else 409 retry). So reading the
  payload is not enough while the package has not been installed.
- On redemption, the server creates a device-bound, single-use, 15-minute
  token, consumes it at once, and links the agent to that device.
- Tickets are single-use. A second presentation means the ticket leaked.
  The server cannot tell the genuine agent from the copy, so it burns the
  ticket, revokes the token and the agent enrolled with it, and audits
  `agent.enroll_failed` (`reason=install_ticket_replayed`). The admin
  redeploys. A redeploy supersedes the device's unredeemed tickets; a
  failed or canceled install command invalidates its ticket.
- Residual risk: a viewer who copies the ticket can race the real agent in
  the short window between the device's acknowledgement and the agent's
  first enroll. That race is always detected (one of the two redemptions is
  a replay) and undone. Hiding payloads from viewers entirely is still
  listed as *later* in `docs/merge-patchops.md`.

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
