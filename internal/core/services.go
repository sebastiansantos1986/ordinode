package core

import (
	"context"
	"crypto/x509"
	"log/slog"
	"time"
)

// Services bundles the service layer. Construct with NewServices (in
// service_new.go, owned by implementer #10).
//
// Every method that changes state writes an AuditEvent with the actor from
// ActorFromContext(ctx).
type Services struct {
	Devices     DeviceService
	Enrollments EnrollmentService
	Commands    CommandService
	Profiles    ProfileService
	Audit       AuditService
	APITokens   APITokenService
}

// Deps are the dependencies of NewServices.
type Deps struct {
	Store Store        // required
	Clock Clock        // nil -> SystemClock{}
	IDs   IDGenerator  // nil -> RandomIDs{}
	Log   *slog.Logger // nil -> slog.Default()
	// Platforms maps each supported platform to its command builder/parser.
	// A platform missing here cannot receive commands (Enqueue -> ErrInvalid).
	Platforms map[Platform]PlatformCommands
	// Notifiers maps platforms to a push mechanism. Missing -> no push.
	Notifiers map[Platform]Notifier
	// NotifyTimeout bounds each Notify call (0 -> 10s). Notify errors are
	// logged, never returned to callers of Enqueue.
	NotifyTimeout time.Duration
}

// DeviceService manages devices and serves device identity lookups to the
// protocol front-ends.
type DeviceService interface {
	Get(ctx context.Context, id string) (*Device, error)
	List(ctx context.Context, f DeviceFilter) ([]Device, error)
	// Delete removes the device and everything cascading from it, revokes its
	// certificates, ends its enrollment (reason "deleted"). The device may
	// re-enroll later as a new Device.
	Delete(ctx context.Context, id string) error

	// Identify resolves the device authenticated by an identity certificate.
	// The caller MUST already have verified the certificate with pki.CA.Verify
	// (and, on macOS, the Mdm-Signature). fingerprint = CertFingerprint(cert.Raw).
	// If identifier != "" it must equal Device.Identifier (EqualFold on
	// Windows, exact on macOS) and platform must match; otherwise
	// ErrUnauthorized. Devices with Status unenrolled -> ErrUnauthorized.
	// Unknown fingerprint -> ErrUnauthorized. On success LastSeenAt is set
	// to now.
	Identify(ctx context.Context, platform Platform, fingerprint, identifier string) (*Device, error)

	// Unenroll marks the device unenrolled (Windows unenroll alert, or admin
	// action), ends the active enrollment with reason, cancels its deliverable
	// commands, and revokes its certificates.
	Unenroll(ctx context.Context, id string, reason string) error

	// Inventory returns snapshots, newest first.
	Inventory(ctx context.Context, deviceID string, p Page) ([]InventorySnapshot, error)
	// Enrollments returns the device's enrollment history, newest first.
	Enrollments(ctx context.Context, deviceID string) ([]Enrollment, error)
}

// EnrollmentService manages enrollment tokens and device enrollment.
type EnrollmentService interface {
	// CreateToken creates a token and returns it with its secret (shown once).
	// req.Platform must be "" or valid; MaxUses >= 0.
	CreateToken(ctx context.Context, req CreateEnrollmentTokenRequest) (*EnrollmentToken, string, error)
	GetToken(ctx context.Context, id string) (*EnrollmentToken, error)
	ListTokens(ctx context.Context, p Page) ([]EnrollmentToken, error)
	RevokeToken(ctx context.Context, id string) error

	// CheckToken validates a secret for platform WITHOUT consuming a use.
	// Used by the macOS enrollment-profile download, the SCEP challenge
	// validator and the Windows WSTEP handler (before issuing a cert).
	// Unknown/invalid/other-platform -> ErrTokenInvalid.
	CheckToken(ctx context.Context, secret string, platform Platform) (*EnrollmentToken, error)

	// AppleAuthenticate handles the Authenticate check-in. cert is the
	// verified identity certificate (issued by our SCEP). Steps:
	//  1. Look up Certificate by CertFingerprint(cert.Raw); missing ->
	//     ErrUnauthorized. Its EnrollmentTokenID is the enrolling token.
	//  2. Find device by (macos, msg.Identifier()). If absent, create it
	//     (status pending) and consume the token; if present and its
	//     EnrollmentTokenID differs, consume the token; if present with the
	//     same token, do not consume. Consume failure -> ErrTokenInvalid.
	//  3. Reset Apple push state (Token, PushMagic, UnlockToken cleared;
	//     re-sent by the following TokenUpdate), set Status pending, update
	//     hardware fields, CertFingerprint, EnrollmentTokenID; BindCertificate;
	//     end previous active enrollment ("reenrolled") and create a new one.
	AppleAuthenticate(ctx context.Context, msg AppleAuthenticate, cert *x509.Certificate) (*Device, error)

	// AppleTokenUpdate stores push credentials for an identified device
	// (deviceID from DeviceService.Identify). If the device was not yet
	// enrolled, it becomes enrolled (EnrolledAt = now), the initial inventory
	// commands (DeviceInformation, SecurityInfo, InstalledApplicationList,
	// ProfileList) and InstallProfile commands for existing assignments are
	// enqueued, and the device is notified.
	AppleTokenUpdate(ctx context.Context, deviceID string, msg AppleTokenUpdate) error

	// AppleCheckOut marks the device unenrolled (reason "checkout"); same
	// effects as DeviceService.Unenroll.
	AppleCheckOut(ctx context.Context, deviceID string) error

	// WindowsEnroll completes a WSTEP enrollment after the certificate was
	// issued: re-validates and consumes the token (ErrTokenInvalid), creates
	// or updates the device by (windows, DeviceID) with Status enrolled,
	// binds the certificate (whose Certificate row pki already created),
	// records the enrollment, and enqueues DeviceInformation plus
	// InstallProfile for existing assignments.
	WindowsEnroll(ctx context.Context, e WindowsEnrollment) (*Device, error)

	// RenewCertificate binds newCert (whose Certificate row pki already
	// created) to the enrolled device currently bound to oldFingerprint on
	// the given platform, carrying over the device's EnrollmentTokenID, and
	// revokes the old certificate. It fails with ErrUnauthorized when
	// oldFingerprint is unknown, revoked, unbound, bound to a device that is
	// not enrolled, or belongs to another platform. Used by SCEP RenewalReq
	// (macOS) and WSTEP Renew (Windows).
	RenewCertificate(ctx context.Context, platform Platform, oldFingerprint string, newCert *x509.Certificate) (*Device, error)
}

// CommandService manages the command queue.
type CommandService interface {
	// Enqueue builds (via PlatformCommands.BuildCommand), stores (status
	// queued) and notifies. Device must exist and be enrolled (else
	// ErrConflict). Unknown platform/type -> ErrInvalid.
	Enqueue(ctx context.Context, deviceID string, req CommandRequest) (*Command, error)
	Get(ctx context.Context, id string) (*Command, error)
	List(ctx context.Context, f CommandFilter) ([]Command, error)
	// Cancel sets status canceled if the command is not terminal; ErrConflict
	// if it already is.
	Cancel(ctx context.Context, id string) error

	// NextForDevice (macOS connect endpoint) returns the oldest deliverable
	// command (statuses queued, sent, notnow; notnow excluded when
	// skipNotNow), marks it sent (Attempts++, SentAt = now) and returns the
	// updated command. ErrNotFound if the queue is empty.
	// The connect handler passes skipNotNow = true when the device's current
	// report has Status "NotNow" (Apple: do not resend NotNow'd commands in
	// the same connection; they are retried after the next Idle).
	NextForDevice(ctx context.Context, deviceID string, skipNotNow bool) (*Command, error)

	// PendingForDevice (Windows OMA-DM) returns up to limit (<=0 -> 10)
	// oldest deliverable commands (queued, sent, notnow) and marks them sent.
	// Returns an empty slice (not an error) if none.
	PendingForDevice(ctx context.Context, deviceID string, limit int) ([]Command, error)

	// ReportResult records a device's answer. CommandID must belong to
	// DeviceID (else ErrNotFound). If the command is already terminal the
	// call is a no-op returning nil (duplicate reports). On acknowledged:
	// ParseResult -> inventory snapshot (also copies DeviceName, SerialNumber,
	// Model, OSVersion into the Device when non-empty), and updates the
	// matching Assignment for InstallProfile (installed / InstalledVersion).
	// On error for InstallProfile: assignment status failed. notnow: stored
	// as notnow (redelivered later).
	ReportResult(ctx context.Context, res CommandResult) error
}

// ProfileService manages profiles and assignments.
type ProfileService interface {
	// Create validates via PlatformCommands.ValidateProfile; Version = 1.
	Create(ctx context.Context, in ProfileInput) (*Profile, error)
	Get(ctx context.Context, id string) (*Profile, error)
	List(ctx context.Context, f ProfileFilter) ([]Profile, error)
	// Update replaces Name/Description/content, Version++, and enqueues
	// InstallProfile for every assigned enrolled device.
	Update(ctx context.Context, id string, in ProfileInput) (*Profile, error)
	// Delete enqueues RemoveProfile for every assigned enrolled device, then
	// deletes the profile (and its assignments).
	Delete(ctx context.Context, id string) error

	// Assign creates the assignment (status pending) and, if the device is
	// enrolled, enqueues InstallProfile. Platform mismatch -> ErrInvalid.
	// Already assigned -> ErrConflict.
	Assign(ctx context.Context, profileID, deviceID string) (*Assignment, error)
	// Unassign deletes the assignment and, if the device is enrolled,
	// enqueues RemoveProfile.
	Unassign(ctx context.Context, profileID, deviceID string) error
	ListAssignments(ctx context.Context, f AssignmentFilter) ([]Assignment, error)
}

// AuditService records and lists audit events.
type AuditService interface {
	// Record fills ID, Time (now) and Actor (from ctx) when empty.
	Record(ctx context.Context, e AuditEvent) error
	List(ctx context.Context, f AuditFilter) ([]AuditEvent, error)
}

// APITokenService manages admin API tokens.
type APITokenService interface {
	// Create returns the token and its secret (core.RandomSecret, shown once).
	// Duplicate name -> ErrConflict.
	Create(ctx context.Context, name string, expiresAt *time.Time) (*APIToken, string, error)
	List(ctx context.Context, p Page) ([]APIToken, error)
	Revoke(ctx context.Context, id string) error
	// Authenticate resolves a bearer secret: unknown, revoked or expired ->
	// ErrUnauthorized. Updates LastUsedAt (best effort).
	Authenticate(ctx context.Context, secret string) (*APIToken, error)
}
