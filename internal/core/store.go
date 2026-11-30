package core

import (
	"context"
	"time"
)

// Store is the persistence contract. Implementations: internal/store/memory
// and internal/store/postgres. Both must pass the same behavioural tests.
//
// General rules for every implementation:
//   - Context first; honour ctx cancellation where practical.
//   - Entities are passed and returned by pointer/value COPIES: callers may
//     mutate returned values without affecting the store, and the store must
//     not retain caller pointers (memory store: deep-copy slices, maps,
//     pointer fields, Apple/Windows sub-structs).
//   - Missing entity -> error wrapping ErrNotFound. Unique-constraint
//     violation -> error wrapping ErrConflict.
//   - Timestamps are stored and returned in UTC with at least microsecond
//     precision (Postgres timestamptz truncates to microseconds; services
//     must not rely on nanoseconds).
//   - Create* methods persist the entity as given (IDs and timestamps are set
//     by the caller/service), except CreateCommand which assigns Seq.
//   - Update* methods replace all mutable columns of the row identified by
//     the entity's primary key; ErrNotFound if absent.
//   - List* methods apply Page.Normalize() and return an empty (non-nil or
//     nil, both fine) slice when nothing matches; never ErrNotFound.
//   - Deleting a device cascades to its commands, assignments, enrollments
//     and inventory snapshots (certificates and audit events are kept).
//   - Deleting a profile cascades to its assignments (commands are kept).
type Store interface {
	// --- Devices ---

	// CreateDevice inserts d. ErrConflict if (Platform, Identifier) exists or
	// a non-empty CertFingerprint is already used by another device.
	CreateDevice(ctx context.Context, d *Device) error
	GetDevice(ctx context.Context, id string) (*Device, error)
	// GetDeviceByIdentifier looks up by (platform, identifier). For
	// PlatformWindows the identifier comparison (and the uniqueness rule of
	// CreateDevice/UpdateDevice) is case-insensitive; for PlatformMacOS both
	// are exact (case-sensitive).
	GetDeviceByIdentifier(ctx context.Context, platform Platform, identifier string) (*Device, error)
	// GetDeviceByCertFingerprint looks up by Device.CertFingerprint (exact).
	GetDeviceByCertFingerprint(ctx context.Context, fingerprint string) (*Device, error)
	// UpdateDevice replaces the device row (same uniqueness rules as Create).
	UpdateDevice(ctx context.Context, d *Device) error
	// TouchDevice sets LastSeenAt = at (and nothing else).
	TouchDevice(ctx context.Context, id string, at time.Time) error
	ListDevices(ctx context.Context, f DeviceFilter) ([]Device, error)
	DeleteDevice(ctx context.Context, id string) error

	// --- Enrollment tokens ---

	CreateEnrollmentToken(ctx context.Context, t *EnrollmentToken) error
	GetEnrollmentToken(ctx context.Context, id string) (*EnrollmentToken, error)
	GetEnrollmentTokenBySecretHash(ctx context.Context, secretHash string) (*EnrollmentToken, error)
	// ListEnrollmentTokens orders by CreatedAt descending.
	ListEnrollmentTokens(ctx context.Context, p Page) ([]EnrollmentToken, error)
	// RevokeEnrollmentToken sets RevokedAt = at if not already revoked.
	RevokeEnrollmentToken(ctx context.Context, id string, at time.Time) error
	// ConsumeEnrollmentToken atomically checks validity at time `at`
	// (not revoked, not expired, MaxUses == 0 || Uses < MaxUses) and, if
	// valid, increments Uses and sets LastUsedAt = at. Returns ErrNotFound if
	// absent, ErrTokenInvalid if not valid. (Platform is checked by the
	// service, not here.)
	ConsumeEnrollmentToken(ctx context.Context, id string, at time.Time) error
	// ReleaseEnrollmentToken gives back one use consumed by
	// ConsumeEnrollmentToken (Uses--, never below 0) when the enrollment
	// that consumed it failed afterwards. ErrNotFound if absent.
	ReleaseEnrollmentToken(ctx context.Context, id string) error

	// --- Enrollments (history) ---

	CreateEnrollment(ctx context.Context, e *Enrollment) error
	// ListEnrollments orders by StartedAt descending.
	ListEnrollments(ctx context.Context, deviceID string) ([]Enrollment, error)
	// EndActiveEnrollments sets EndedAt = at and EndReason = reason on every
	// enrollment of deviceID with EndedAt == nil. No error if none.
	EndActiveEnrollments(ctx context.Context, deviceID string, at time.Time, reason string) error

	// --- Issued certificates ---

	// CreateCertificate: ErrConflict on duplicate Serial or Fingerprint.
	CreateCertificate(ctx context.Context, c *Certificate) error
	GetCertificateBySerial(ctx context.Context, serial string) (*Certificate, error)
	GetCertificateByFingerprint(ctx context.Context, fingerprint string) (*Certificate, error)
	// BindCertificate sets Certificate.DeviceID for the given fingerprint.
	BindCertificate(ctx context.Context, fingerprint, deviceID string) error
	// RevokeCertificate sets RevokedAt = at if not already revoked.
	RevokeCertificate(ctx context.Context, serial string, at time.Time) error
	// ListCertificates returns certificates bound to deviceID, CreatedAt descending.
	ListCertificates(ctx context.Context, deviceID string) ([]Certificate, error)

	// --- Commands ---

	// CreateCommand inserts c and assigns c.Seq (strictly increasing across
	// the whole store). ErrNotFound if c.DeviceID does not exist.
	CreateCommand(ctx context.Context, c *Command) error
	GetCommand(ctx context.Context, id string) (*Command, error)
	// UpdateCommand replaces Status, ApplePayload, WindowsOps, Result,
	// WindowsResults, ErrorMessage, Attempts, UpdatedAt, SentAt, CompletedAt.
	UpdateCommand(ctx context.Context, c *Command) error
	// UpdateCommandIfStatus is UpdateCommand applied only if the stored
	// Status still equals from (compare-and-swap, e.g. so that a command
	// canceled concurrently cannot flip back to sent). ErrNotFound if absent,
	// ErrConflict if the stored status differs.
	UpdateCommandIfStatus(ctx context.Context, c *Command, from CommandStatus) error
	ListCommands(ctx context.Context, f CommandFilter) ([]Command, error)
	// NextCommands returns up to limit commands of deviceID whose Status is
	// in statuses, ordered by Seq ASCENDING (oldest first). limit <= 0 means 1.
	NextCommands(ctx context.Context, deviceID string, statuses []CommandStatus, limit int) ([]Command, error)

	// --- Profiles ---

	// CreateProfile: ErrConflict if (Platform, Name) exists.
	CreateProfile(ctx context.Context, p *Profile) error
	GetProfile(ctx context.Context, id string) (*Profile, error)
	UpdateProfile(ctx context.Context, p *Profile) error
	DeleteProfile(ctx context.Context, id string) error
	ListProfiles(ctx context.Context, f ProfileFilter) ([]Profile, error)

	// --- Assignments ---

	// CreateAssignment: ErrConflict if (ProfileID, DeviceID) exists;
	// ErrNotFound if the profile or device does not exist.
	CreateAssignment(ctx context.Context, a *Assignment) error
	GetAssignment(ctx context.Context, profileID, deviceID string) (*Assignment, error)
	UpdateAssignment(ctx context.Context, a *Assignment) error
	DeleteAssignment(ctx context.Context, profileID, deviceID string) error
	ListAssignments(ctx context.Context, f AssignmentFilter) ([]Assignment, error)

	// --- Inventory ---

	AddInventorySnapshot(ctx context.Context, s *InventorySnapshot) error
	// ListInventorySnapshots orders by CollectedAt descending, then ID.
	ListInventorySnapshots(ctx context.Context, deviceID string, p Page) ([]InventorySnapshot, error)

	// --- Audit ---

	AddAuditEvent(ctx context.Context, e *AuditEvent) error
	ListAuditEvents(ctx context.Context, f AuditFilter) ([]AuditEvent, error)

	// --- API tokens ---

	// CreateAPIToken: ErrConflict on duplicate Name or TokenHash.
	CreateAPIToken(ctx context.Context, t *APIToken) error
	GetAPITokenByHash(ctx context.Context, tokenHash string) (*APIToken, error)
	// ListAPITokens orders by CreatedAt descending.
	ListAPITokens(ctx context.Context, p Page) ([]APIToken, error)
	RevokeAPIToken(ctx context.Context, id string, at time.Time) error
	// TouchAPIToken sets LastUsedAt = at.
	TouchAPIToken(ctx context.Context, id string, at time.Time) error

	// --- Console users ---

	// CreateUser: ErrConflict on duplicate ID or Username (usernames are
	// compared case-insensitively).
	CreateUser(ctx context.Context, u *User) error
	GetUser(ctx context.Context, id string) (*User, error)
	// GetUserByUsername looks up case-insensitively.
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	// ListUsers orders by Username ascending, then ID.
	ListUsers(ctx context.Context, p Page) ([]User, error)
	// CountUsers returns the number of users (disabled ones included).
	CountUsers(ctx context.Context) (int, error)
	// UpdateUser replaces DisplayName, Role, PasswordHash, Disabled,
	// LastLoginAt, FailedAttempts, LockedUntil and PasswordChangedAt.
	// Username and CreatedAt are immutable.
	UpdateUser(ctx context.Context, u *User) error
	// DeleteUser removes the user and all of its sessions.
	DeleteUser(ctx context.Context, id string) error

	// --- Console sessions ---

	// CreateSession: ErrConflict on duplicate ID, ErrNotFound if the user
	// does not exist.
	CreateSession(ctx context.Context, s *Session) error
	GetSession(ctx context.Context, id string) (*Session, error)
	// TouchSession sets LastSeenAt = at.
	TouchSession(ctx context.Context, id string, at time.Time) error
	DeleteSession(ctx context.Context, id string) error
	// DeleteUserSessions deletes every session of userID and returns how
	// many were deleted (0 and no error if none or the user is unknown).
	DeleteUserSessions(ctx context.Context, userID string) (int, error)
	// DeleteExpiredSessions deletes sessions with ExpiresAt <= expiredAt or
	// LastSeenAt <= idleBefore and returns how many were deleted.
	DeleteExpiredSessions(ctx context.Context, expiredAt, idleBefore time.Time) (int, error)

	// --- Lifecycle ---

	Ping(ctx context.Context) error
	Close() error
}
