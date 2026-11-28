// Package memory is an in-process core.Store for development and tests.
// Data is lost on restart.
//
// OWNER: implementer #9 (also owns internal/store/postgres, migrations/,
// and may create internal/store/storetest for a shared conformance suite).
// Imports allowed: standard library, mdm/internal/core.
//
// Must be safe for concurrent use (single sync.RWMutex is fine), must
// deep-copy on every read and write (see core.Store rules), and must
// assign Command.Seq from a monotonically increasing counter.
package memory

import (
	"context"
	"time"

	"mdm/internal/core"
)

// Store implements core.Store in memory.
type Store struct{}

var _ core.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store { return &Store{} }

var errNI = core.ErrNotImplemented

func (s *Store) CreateDevice(ctx context.Context, d *core.Device) error { return errNI }
func (s *Store) GetDevice(ctx context.Context, id string) (*core.Device, error) {
	return nil, errNI
}
func (s *Store) GetDeviceByIdentifier(ctx context.Context, platform core.Platform, identifier string) (*core.Device, error) {
	return nil, errNI
}
func (s *Store) GetDeviceByCertFingerprint(ctx context.Context, fingerprint string) (*core.Device, error) {
	return nil, errNI
}
func (s *Store) UpdateDevice(ctx context.Context, d *core.Device) error         { return errNI }
func (s *Store) TouchDevice(ctx context.Context, id string, at time.Time) error { return errNI }
func (s *Store) ListDevices(ctx context.Context, f core.DeviceFilter) ([]core.Device, error) {
	return nil, errNI
}
func (s *Store) DeleteDevice(ctx context.Context, id string) error { return errNI }

func (s *Store) CreateEnrollmentToken(ctx context.Context, t *core.EnrollmentToken) error {
	return errNI
}
func (s *Store) GetEnrollmentToken(ctx context.Context, id string) (*core.EnrollmentToken, error) {
	return nil, errNI
}
func (s *Store) GetEnrollmentTokenBySecretHash(ctx context.Context, secretHash string) (*core.EnrollmentToken, error) {
	return nil, errNI
}
func (s *Store) ListEnrollmentTokens(ctx context.Context, p core.Page) ([]core.EnrollmentToken, error) {
	return nil, errNI
}
func (s *Store) RevokeEnrollmentToken(ctx context.Context, id string, at time.Time) error {
	return errNI
}
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, id string, at time.Time) error {
	return errNI
}

func (s *Store) CreateEnrollment(ctx context.Context, e *core.Enrollment) error { return errNI }
func (s *Store) ListEnrollments(ctx context.Context, deviceID string) ([]core.Enrollment, error) {
	return nil, errNI
}
func (s *Store) EndActiveEnrollments(ctx context.Context, deviceID string, at time.Time, reason string) error {
	return errNI
}

func (s *Store) CreateCertificate(ctx context.Context, c *core.Certificate) error { return errNI }
func (s *Store) GetCertificateBySerial(ctx context.Context, serial string) (*core.Certificate, error) {
	return nil, errNI
}
func (s *Store) GetCertificateByFingerprint(ctx context.Context, fingerprint string) (*core.Certificate, error) {
	return nil, errNI
}
func (s *Store) BindCertificate(ctx context.Context, fingerprint, deviceID string) error {
	return errNI
}
func (s *Store) RevokeCertificate(ctx context.Context, serial string, at time.Time) error {
	return errNI
}
func (s *Store) ListCertificates(ctx context.Context, deviceID string) ([]core.Certificate, error) {
	return nil, errNI
}

func (s *Store) CreateCommand(ctx context.Context, c *core.Command) error { return errNI }
func (s *Store) GetCommand(ctx context.Context, id string) (*core.Command, error) {
	return nil, errNI
}
func (s *Store) UpdateCommand(ctx context.Context, c *core.Command) error { return errNI }
func (s *Store) ListCommands(ctx context.Context, f core.CommandFilter) ([]core.Command, error) {
	return nil, errNI
}
func (s *Store) NextCommands(ctx context.Context, deviceID string, statuses []core.CommandStatus, limit int) ([]core.Command, error) {
	return nil, errNI
}

func (s *Store) CreateProfile(ctx context.Context, p *core.Profile) error { return errNI }
func (s *Store) GetProfile(ctx context.Context, id string) (*core.Profile, error) {
	return nil, errNI
}
func (s *Store) UpdateProfile(ctx context.Context, p *core.Profile) error { return errNI }
func (s *Store) DeleteProfile(ctx context.Context, id string) error       { return errNI }
func (s *Store) ListProfiles(ctx context.Context, f core.ProfileFilter) ([]core.Profile, error) {
	return nil, errNI
}

func (s *Store) CreateAssignment(ctx context.Context, a *core.Assignment) error { return errNI }
func (s *Store) GetAssignment(ctx context.Context, profileID, deviceID string) (*core.Assignment, error) {
	return nil, errNI
}
func (s *Store) UpdateAssignment(ctx context.Context, a *core.Assignment) error { return errNI }
func (s *Store) DeleteAssignment(ctx context.Context, profileID, deviceID string) error {
	return errNI
}
func (s *Store) ListAssignments(ctx context.Context, f core.AssignmentFilter) ([]core.Assignment, error) {
	return nil, errNI
}

func (s *Store) AddInventorySnapshot(ctx context.Context, snap *core.InventorySnapshot) error {
	return errNI
}
func (s *Store) ListInventorySnapshots(ctx context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error) {
	return nil, errNI
}

func (s *Store) AddAuditEvent(ctx context.Context, e *core.AuditEvent) error { return errNI }
func (s *Store) ListAuditEvents(ctx context.Context, f core.AuditFilter) ([]core.AuditEvent, error) {
	return nil, errNI
}

func (s *Store) CreateAPIToken(ctx context.Context, t *core.APIToken) error { return errNI }
func (s *Store) GetAPITokenByHash(ctx context.Context, tokenHash string) (*core.APIToken, error) {
	return nil, errNI
}
func (s *Store) ListAPITokens(ctx context.Context, p core.Page) ([]core.APIToken, error) {
	return nil, errNI
}
func (s *Store) RevokeAPIToken(ctx context.Context, id string, at time.Time) error { return errNI }
func (s *Store) TouchAPIToken(ctx context.Context, id string, at time.Time) error  { return errNI }

func (s *Store) Ping(ctx context.Context) error { return nil }
func (s *Store) Close() error                   { return nil }
