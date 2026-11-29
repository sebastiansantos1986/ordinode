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

	// AppleEnrollmentProfileIdentifier is the top-level PayloadIdentifier of
	// the macOS enrollment profile (mdmserver.Config.ProfileIdentifier);
	// CommandUnenroll removes this profile. "" ->
	// DefaultAppleEnrollmentProfileIdentifier.
	AppleEnrollmentProfileIdentifier string
	// UnenrollTimeout: an admin unenroll that the device has not answered
	// within this time is finished by Services.Sweep (0 -> 72h).
	UnenrollTimeout time.Duration
	// ReenrollWindow: how long a ReenrollApprover.AllowReenroll approval
	// stays valid (0 -> 24h).
	ReenrollWindow time.Duration
}

// DefaultAppleEnrollmentProfileIdentifier equals
// mdmserver.DefaultProfileIdentifier.
const DefaultAppleEnrollmentProfileIdentifier = "com.github.mdm.enroll"

// Unenroll reasons reported by the device itself. DeviceService.Unenroll
// with one of these finishes immediately (the device already removed
// management); any other reason (e.g. "admin") first sends CommandUnenroll.
const (
	UnenrollReasonCheckout = "checkout"       // Apple CheckOut
	UnenrollReasonAlert    = "unenroll_alert" // Windows alert 1226
	UnenrollReasonAdmin    = "admin"
)

// ReenrollApprover is implemented by the core DeviceService
// (Services.Devices). Use Services.AllowReenroll.
type ReenrollApprover interface {
	// AllowReenroll lets the device re-enroll once with a new certificate
	// (and any valid token) within Deps.ReenrollWindow, although it is still
	// bound to an unrevoked certificate. Audited "device.reenroll_allowed".
	// ErrNotFound if the device does not exist.
	AllowReenroll(ctx context.Context, deviceID string) (*Device, error)
}

// Sweeper is implemented by the core DeviceService. Use Services.Sweep.
type Sweeper interface {
	// Sweep finishes admin unenrolls (status unenrolling) requested more
	// than Deps.UnenrollTimeout before now. Call it periodically (e.g. every
	// few minutes) from the server.
	Sweep(ctx context.Context, now time.Time) error
}

// WindowsDevInfoUpdater is implemented by the core DeviceService (assert
// it on a core.DeviceService value).
type WindowsDevInfoUpdater interface {
	// UpdateWindowsDevInfo records the DevInfo the Windows device sends in
	// the first OMA-DM message of a session (the Replace of ./DevInfo/*).
	// info maps LocURI (e.g. "./DevInfo/Man", "./DevInfo/Mod",
	// "./DevInfo/DevId", "./DevInfo/DmV", "./DevInfo/Lang") or the bare
	// node name ("Man") to the value. Stores an inventory snapshot (Source
	// DeviceInformation, Extra = info) when something changed since the
	// last DevInfo, and copies the model into the Device. ErrNotFound if
	// absent, ErrInvalid if not a Windows device.
	UpdateWindowsDevInfo(ctx context.Context, deviceID string, info map[string]string) error
}

// AllowReenroll calls ReenrollApprover.AllowReenroll on s.Devices
// (ErrNotImplemented if it does not implement it).
func (s *Services) AllowReenroll(ctx context.Context, deviceID string) (*Device, error) {
	if a, ok := s.Devices.(ReenrollApprover); ok {
		return a.AllowReenroll(ctx, deviceID)
	}
	return nil, ErrNotImplemented
}

// Sweep calls Sweeper.Sweep on s.Devices (no-op if it does not implement it).
func (s *Services) Sweep(ctx context.Context, now time.Time) error {
	if sw, ok := s.Devices.(Sweeper); ok {
		return sw.Sweep(ctx, now)
	}
	return nil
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

	// Unenroll ends management of the device.
	//
	// Device-reported reasons (UnenrollReasonCheckout, UnenrollReasonAlert),
	// devices that are not enrolled, already unenrolling, or whose platform
	// cannot build CommandUnenroll: finish immediately — status unenrolled,
	// active enrollment ended with reason, deliverable commands canceled,
	// certificates revoked, Apple push credentials cleared.
	//
	// Any other reason (admin) on an enrolled device: cancels the queue,
	// enqueues CommandUnenroll (Apple: RemoveProfile of the enrollment
	// profile), notifies, and sets status unenrolling. The unenroll is
	// finished as above when that command is acknowledged or fails, when
	// the device checks out / alerts, on a second Unenroll call, or by
	// Services.Sweep after Deps.UnenrollTimeout.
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
	//  2. Find device by (macos, msg.Identifier()). If it is
	//     pending/enrolled/unenrolling and bound to another unrevoked
	//     certificate, refuse (ErrUnauthorized, audit
	//     "device.takeover_refused") unless an admin approved re-enrollment
	//     (ReenrollApprover); an approved re-enrollment revokes the old
	//     certificate and uses up the approval. The token must be usable
	//     (not revoked/expired, right platform) on every path. If absent, create it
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
	// issued. On any error the certificate (e.CertDER) is revoked, unless it
	// is bound to a device, and nothing else is left behind (a consumed
	// token use is given back). An existing enrolled/pending device bound
	// to another unrevoked certificate is refused with ErrUnauthorized
	// unless an admin approved re-enrollment (ReenrollApprover); on an
	// approved re-enrollment the old certificate is revoked.
	// Re-validates and consumes the token (ErrTokenInvalid), creates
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
	// ErrConflict); a device that is unenrolling only accepts
	// CommandUnenroll (re-send). CommandUnenroll on an enrolled device ->
	// ErrInvalid (use DeviceService.Unenroll). Unknown platform/type,
	// DeviceLock on Windows, PIN/Message/PhoneNumber on Windows, macOS
	// DeviceLock without a 6-digit PIN -> ErrInvalid.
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
