package postgres

import (
	"context"
	"database/sql"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// deviceCols lists every devices column (migrations/0001_init.sql) in the
// order used by deviceArgs and scanDevice.
var deviceCols = []string{
	"id", "platform", "status", "identifier", "serial_number", "device_name", "model", "os_version",
	"enrollment_token_id", "cert_fingerprint",
	"apple_udid", "apple_enrollment_id", "apple_topic", "apple_product_name", "apple_build_version",
	"apple_token", "apple_push_magic", "apple_unlock_token", "apple_awaiting_configuration", "apple_token_updated_at",
	"windows_hw_dev_id", "windows_enrollment_type", "windows_device_type", "windows_os_edition", "windows_enrolled_user",
	"reenroll_allowed_until", "unenroll_requested_at", "unenroll_reason", // 0002
	"enrolled_at", "last_seen_at", "created_at", "updated_at",
}

// Positions in deviceCols / deviceArgs.
var (
	deviceCreatedAtIdx = len(deviceCols) - 2
	deviceUpdatedAtIdx = len(deviceCols) - 1
)

// deviceUpdateCols are the columns UpdateDevice replaces (all but id,
// platform and created_at; updated_at is appended last).
var deviceUpdateCols = deviceCols[2:deviceCreatedAtIdx]

var (
	sqlInsertDevice = insertSQL("devices", deviceCols)
	sqlSelectDevice = "SELECT " + selectList(deviceCols) + " FROM devices"
	sqlUpdateDevice = buildUpdateDevice()
)

func buildUpdateDevice() string {
	q := "UPDATE devices SET "
	cs := append(append([]string{}, deviceUpdateCols...), "updated_at")
	for i, c := range cs {
		if i > 0 {
			q += ", "
		}
		q += c + " = " + placeholders(i+2, 1)
	}
	return q + " WHERE id = $1"
}

// deviceArgs returns the values of deviceCols. The sub-struct matching the
// platform is written; the other platform's columns get their defaults.
func deviceArgs(d *core.Device) []any {
	var a core.AppleDeviceState
	if d.Platform == core.PlatformMacOS && d.Apple != nil {
		a = *d.Apple
	}
	var w core.WindowsDeviceState
	if d.Platform == core.PlatformWindows && d.Windows != nil {
		w = *d.Windows
	}
	return []any{
		d.ID, string(d.Platform), string(d.Status), d.Identifier, d.SerialNumber, d.DeviceName, d.Model, d.OSVersion,
		d.EnrollmentTokenID, d.CertFingerprint,
		a.UDID, a.EnrollmentID, a.Topic, a.ProductName, a.BuildVersion,
		nullBytes(a.Token), a.PushMagic, nullBytes(a.UnlockToken), a.AwaitingConfiguration, nullTS(a.TokenUpdatedAt),
		w.HWDevID, w.EnrollmentType, w.DeviceType, w.OSEdition, w.EnrolledUser,
		nullTS(d.ReenrollAllowedUntil), nullTS(d.UnenrollRequestedAt), d.UnenrollReason,
		nullTS(d.EnrolledAt), nullTS(d.LastSeenAt), ts(d.CreatedAt), ts(d.UpdatedAt),
	}
}

type rowScanner interface{ Scan(dest ...any) error }

func scanDevice(r rowScanner) (*core.Device, error) {
	var (
		d                          core.Device
		platform, status           string
		a                          core.AppleDeviceState
		w                          core.WindowsDeviceState
		tokUpd, enrolled, lastSeen sql.NullTime
		reenroll, unenrollReq      sql.NullTime
	)
	err := r.Scan(
		&d.ID, &platform, &status, &d.Identifier, &d.SerialNumber, &d.DeviceName, &d.Model, &d.OSVersion,
		&d.EnrollmentTokenID, &d.CertFingerprint,
		&a.UDID, &a.EnrollmentID, &a.Topic, &a.ProductName, &a.BuildVersion,
		&a.Token, &a.PushMagic, &a.UnlockToken, &a.AwaitingConfiguration, &tokUpd,
		&w.HWDevID, &w.EnrollmentType, &w.DeviceType, &w.OSEdition, &w.EnrolledUser,
		&reenroll, &unenrollReq, &d.UnenrollReason,
		&enrolled, &lastSeen, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	d.Platform = core.Platform(platform)
	d.Status = core.DeviceStatus(status)
	d.ReenrollAllowedUntil = timePtr(reenroll)
	d.UnenrollRequestedAt = timePtr(unenrollReq)
	d.EnrolledAt = timePtr(enrolled)
	d.LastSeenAt = timePtr(lastSeen)
	d.CreatedAt = d.CreatedAt.UTC()
	d.UpdatedAt = d.UpdatedAt.UTC()
	switch d.Platform {
	case core.PlatformMacOS:
		a.TokenUpdatedAt = timePtr(tokUpd)
		d.Apple = &a
	case core.PlatformWindows:
		d.Windows = &w
	}
	return &d, nil
}

func (s *Store) CreateDevice(ctx context.Context, d *core.Device) error {
	_, err := s.db.ExecContext(ctx, sqlInsertDevice, deviceArgs(d)...)
	return mapErr(err, "create device")
}

func (s *Store) getDevice(ctx context.Context, what, cond string, args ...any) (*core.Device, error) {
	d, err := scanDevice(s.db.QueryRowContext(ctx, sqlSelectDevice+" WHERE "+cond, args...))
	if err != nil {
		return nil, mapErr(err, what)
	}
	return d, nil
}

func (s *Store) GetDevice(ctx context.Context, id string) (*core.Device, error) {
	return s.getDevice(ctx, "get device", "id = $1", id)
}

func (s *Store) GetDeviceByIdentifier(ctx context.Context, platform core.Platform, identifier string) (*core.Device, error) {
	if platform == core.PlatformWindows {
		// Matches the unique index devices_windows_identifier_key (lower(identifier)).
		return s.getDevice(ctx, "get device by identifier", "platform = $1 AND lower(identifier) = lower($2)", string(platform), identifier)
	}
	// Exact, like devices_macos_identifier_key.
	return s.getDevice(ctx, "get device by identifier", "platform = $1 AND identifier = $2", string(platform), identifier)
}

func (s *Store) GetDeviceByCertFingerprint(ctx context.Context, fingerprint string) (*core.Device, error) {
	if fingerprint == "" {
		return nil, notFound("get device by fingerprint: empty fingerprint")
	}
	return s.getDevice(ctx, "get device by fingerprint", "cert_fingerprint = $1", fingerprint)
}

func (s *Store) UpdateDevice(ctx context.Context, d *core.Device) error {
	// Sub-struct columns follow the STORED platform (platform is immutable);
	// lock the row and read it first.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mapErr(err, "update device")
	}
	defer tx.Rollback()
	var platform string
	if err := tx.QueryRowContext(ctx, "SELECT platform FROM devices WHERE id = $1 FOR UPDATE", d.ID).Scan(&platform); err != nil {
		return mapErr(err, "update device")
	}
	n := *d
	n.Platform = core.Platform(platform)
	all := deviceArgs(&n)
	args := append([]any{d.ID}, all[2:deviceCreatedAtIdx]...)
	args = append(args, all[deviceUpdatedAtIdx])
	res, err := tx.ExecContext(ctx, sqlUpdateDevice, args...)
	if err != nil {
		return mapErr(err, "update device")
	}
	if c, err := res.RowsAffected(); err != nil {
		return mapErr(err, "update device")
	} else if c == 0 {
		return notFound("update device")
	}
	return mapErr(tx.Commit(), "update device")
}

func (s *Store) TouchDevice(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "touch device", "UPDATE devices SET last_seen_at = $2 WHERE id = $1", id, ts(at))
}

func (s *Store) ListDevices(ctx context.Context, f core.DeviceFilter) ([]core.Device, error) {
	var w where
	if f.Platform != "" {
		w.add("platform = ?", string(f.Platform))
	}
	if f.Status != "" {
		w.add("status = ?", string(f.Status))
	}
	if f.Search != "" {
		// strpos instead of LIKE: no wildcard/escape semantics.
		w.add("(strpos(lower(device_name), lower(?)) > 0 OR strpos(lower(serial_number), lower(?)) > 0 OR strpos(lower(identifier), lower(?)) > 0)",
			f.Search, f.Search, f.Search)
	}
	q := sqlSelectDevice + w.sql() + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list devices")
	}
	defer rows.Close()
	var out []core.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, mapErr(err, "list devices")
		}
		out = append(out, *d)
	}
	return out, mapErr(rows.Err(), "list devices")
}

func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	// commands, assignments, enrollments, inventory_snapshots, agents,
	// agent_notifications and notification_actions cascade via ON DELETE
	// CASCADE; certificates and audit_events have no FK. remediations has
	// no FK (DeviceID may name an external-only FleetDevice), so the
	// FleetStore cascade deletes them here, in the same transaction.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mapErr(err, "delete device")
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "DELETE FROM devices WHERE id = $1", id)
	if err != nil {
		return mapErr(err, "delete device")
	}
	if n, err := res.RowsAffected(); err != nil {
		return mapErr(err, "delete device")
	} else if n == 0 {
		return notFound("delete device")
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM remediations WHERE device_id = $1", id); err != nil {
		return mapErr(err, "delete device")
	}
	return mapErr(tx.Commit(), "delete device")
}
