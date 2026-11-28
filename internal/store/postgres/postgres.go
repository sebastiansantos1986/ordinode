// Package postgres implements core.Store on PostgreSQL via database/sql.
//
// OWNER: implementer #9 (also owns internal/store/memory and migrations/).
// Imports allowed: standard library, mdm/internal/core, mdm/migrations.
// NO third-party imports except in driver_pgx.go (build tag "postgres").
//
// SQL uses $n placeholders. Unique violations (SQLSTATE 23505) map to
// core.ErrConflict and FK violations (23503) to core.ErrNotFound; detect them
// WITHOUT importing the driver (e.g. errors.As to an interface
// { SQLState() string }, which pgconn.PgError implements). sql.ErrNoRows ->
// core.ErrNotFound. JSONB columns are written/read as JSON text ([]byte).
// Integration tests need a live database: read the DSN from env
// MDM_TEST_POSTGRES_DSN and t.Skip when it is unset (and when the "pgx"
// driver is not registered, i.e. default builds).
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"mdm/internal/core"
	"mdm/migrations"
)

// Store implements core.Store on PostgreSQL.
type Store struct {
	db *sql.DB
}

var _ core.Store = (*Store)(nil)

// New wraps an open *sql.DB (driver "pgx" in production builds). It does not
// run migrations; call Migrate.
func New(db *sql.DB) *Store { return &Store{db: db} }

// DriverName is the database/sql driver registered by driver_pgx.go.
const DriverName = "pgx"

// ErrDriverMissing is returned by Open when the binary was built without
// the "postgres" build tag.
var ErrDriverMissing = errors.New("postgres: driver not compiled in; rebuild with -tags postgres")

// Open opens a connection pool for dsn (a libpq/pgx URL such as
// "postgres://user:pass@host:5432/mdm?sslmode=disable"), pings it, and runs
// Migrate. Returns ErrDriverMissing when the driver is not registered.
func Open(ctx context.Context, dsn string) (*Store, error) {
	if !driverRegistered() {
		return nil, ErrDriverMissing
	}
	db, err := sql.Open(DriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres: open: %w", err)
	}
	s := New(db)
	if err := s.Ping(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("postgres: ping: %w", err)
	}
	if err := s.Migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func driverRegistered() bool {
	for _, d := range sql.Drivers() {
		if d == DriverName {
			return true
		}
	}
	return false
}

// Migrate applies every not-yet-applied file of migrations.FS in lexical
// order (each in a transaction), recording it in schema_migrations. Safe to
// call concurrently from several replicas (use pg_advisory_lock).
func (s *Store) Migrate(ctx context.Context) error {
	_ = migrations.FS
	return fmt.Errorf("postgres.Migrate: %w", core.ErrNotImplemented)
}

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

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *Store) Close() error                   { return s.db.Close() }
