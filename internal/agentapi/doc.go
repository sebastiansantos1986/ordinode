// Package agentapi is the server side of the Ordinode Agent (formerly the
// PatchOps agent): the agent HTTP API under core.PathAgentPrefix and the
// agent / notification / deployment services.
//
//	*Service implements core.AgentService, core.NotificationService,
//	core.AgentDeployer and core.EnrollmentHook.
//	*Handler serves PathAgent* (Register(mux)).
//
// OWNER: module M4 "agentapi + agents" (docs/merge-patchops.md). M4 also
// owns internal/agentinstall, agents/ and the file-level grants listed in
// the ownership map (apple/commands + windows/omadm routing of the two
// agent command types).
// Imports allowed: standard library, internal/core, internal/pki,
// internal/identity.
//
// Authentication (NO shared secrets, NO bearer tokens):
//   - POST PathAgentEnroll is the only call without a client certificate.
//     It is authenticated by a short-lived AgentEnrollmentToken secret in
//     the JSON body plus proof of possession of the CSR key. Rate limited
//     per client IP (10/min) and per token; failures audited
//     "agent.enroll_failed" without the secret.
//   - Every other path: cert := ClientCerts.ClientCert(r) (mTLS, or the
//     trusted-proxy header mode of internal/identity); CA.Verify(cert) AND
//     the store template must be core.CertTemplateAgentIdentity
//     (pki.LocalCA.VerifyTemplate through a local interface); then
//     Agents.Identify(core.CertFingerprint(cert.Raw)). Any failure -> 401
//     {"error":{"code":"unauthorized",...}} without detail. MDM identity
//     certificates are therefore refused, and agent certificates never
//     identify an MDM device (they are not bound to Device.CertFingerprint).
//   - Context actor: "agent:"+Agent.ID (core.WithActor).
//   - Bodies: JSON, max core.MaxAgentRequestBytes (gzip Content-Encoding
//     accepted), unknown fields ignored (agents of different versions),
//     limits of types_agent.go applied by the service. Errors use the admin
//     API envelope {"error":{"code","message"}}; 401/403/404/405/409/413/415.
//
// Re-enrollment: an agent that gets 401 (revoked, device deleted, CA
// rotated) must not loop: it backs off (1h) and re-enrolls only with a
// token it still holds; tokens are short-lived, so an admin redeploys.
//
// MDM-driven install (AgentDeployer, EnrollmentHook): see core
// services_fleet.go and types_agent.go. Deploy creates a device-bound
// single-use token, then enqueues CommandInstallAgentConfig (macOS only)
// and CommandInstallAgent through core.CommandService. Builders are in
// internal/agentinstall. Packages are configured, not built, here.
//
// Notifications are SIMULATION ONLY (PatchOps PUSH integration): an action
// is recorded and shown as evidence; nothing is installed, scheduled or
// restarted.
//
// Implementation notes (M4, see NOTES.md): an unbound token never links an
// agent to an MDM-managed device by serial alone (pending link + admin
// approval, links.go), and MDM-driven installs carry a single-use install
// ticket instead of a token secret (deploy.go).
//
// Required tests: enroll happy path with a real pki.LocalCA + memory store
// (or fakes when M5 is unfinished: SkipIfNotImplemented), token expired /
// revoked / exhausted / other platform / bound device, bad CSR (RSA 1024,
// bad signature), serial linking to an MDM device and to an unmanaged
// device, replacement of a previous agent, mTLS identification through
// identity.Extractor in TLS and header mode, MDM identity cert refused,
// revoked agent refused, heartbeat/inventory sanitising (NUL, invalid
// UTF-8, limits, KB normalisation), inventory snapshot shape, policy
// bounds, notification queue/ack/action idempotency and allowlist, a
// device's notification invisible to another agent, Deploy for macOS and
// Windows (commands enqueued, token bound, ErrInvalid without package),
// EnrollmentHook only with AutoInstall, renew.
package agentapi
