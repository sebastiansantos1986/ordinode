package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// --- Commands ------------------------------------------------------------------

var commandCols = []string{
	"id", "seq", "device_id", "platform", "type", "status", "profile_id",
	"apple_payload", "windows_ops", "result", "windows_results", "error_message",
	"attempts", "created_at", "updated_at", "sent_at", "completed_at",
}

// commandInsertCols: every column except seq (BIGSERIAL, assigned by the DB).
var commandInsertCols = append(append([]string{}, commandCols[:1]...), commandCols[2:]...)

var commandJSONCols = []string{"windows_ops", "windows_results"}

var (
	sqlInsertCommand = insertSQL("commands", commandInsertCols, commandJSONCols...) + " RETURNING seq"
	sqlSelectCommand = "SELECT " + selectList(commandCols, commandJSONCols...) + " FROM commands"
	sqlUpdateCommand = `UPDATE commands SET
status = $2, apple_payload = $3, windows_ops = $4::text::jsonb, result = $5,
windows_results = $6::text::jsonb, error_message = $7, attempts = $8,
updated_at = $9, sent_at = $10, completed_at = $11
WHERE id = $1`
)

func scanCommand(r rowScanner) (*core.Command, error) {
	var (
		c                     core.Command
		platform, typ, status string
		ops, results          sql.NullString
		sent, completed       sql.NullTime
	)
	if err := r.Scan(&c.ID, &c.Seq, &c.DeviceID, &platform, &typ, &status, &c.ProfileID,
		&c.ApplePayload, &ops, &c.Result, &results, &c.ErrorMessage,
		&c.Attempts, &c.CreatedAt, &c.UpdatedAt, &sent, &completed); err != nil {
		return nil, err
	}
	c.Platform, c.Type, c.Status = core.Platform(platform), core.CommandType(typ), core.CommandStatus(status)
	if err := jsonScan(ops, &c.WindowsOps); err != nil {
		return nil, err
	}
	if err := jsonScan(results, &c.WindowsResults); err != nil {
		return nil, err
	}
	c.CreatedAt, c.UpdatedAt = c.CreatedAt.UTC(), c.UpdatedAt.UTC()
	c.SentAt, c.CompletedAt = timePtr(sent), timePtr(completed)
	return &c, nil
}

func (s *Store) CreateCommand(ctx context.Context, c *core.Command) error {
	ops, err := jsonArg(c.WindowsOps, len(c.WindowsOps) == 0)
	if err != nil {
		return err
	}
	results, err := jsonArg(c.WindowsResults, len(c.WindowsResults) == 0)
	if err != nil {
		return err
	}
	var seq int64
	err = s.db.QueryRowContext(ctx, sqlInsertCommand,
		c.ID, c.DeviceID, string(c.Platform), string(c.Type), string(c.Status), c.ProfileID,
		nullBytes(c.ApplePayload), ops, nullBytes(c.Result), results, c.ErrorMessage,
		c.Attempts, ts(c.CreatedAt), ts(c.UpdatedAt), nullTS(c.SentAt), nullTS(c.CompletedAt),
	).Scan(&seq)
	if err != nil {
		return mapErr(err, "create command")
	}
	c.Seq = seq
	return nil
}

func (s *Store) GetCommand(ctx context.Context, id string) (*core.Command, error) {
	c, err := scanCommand(s.db.QueryRowContext(ctx, sqlSelectCommand+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get command")
	}
	return c, nil
}

func (s *Store) UpdateCommand(ctx context.Context, c *core.Command) error {
	ops, err := jsonArg(c.WindowsOps, len(c.WindowsOps) == 0)
	if err != nil {
		return err
	}
	results, err := jsonArg(c.WindowsResults, len(c.WindowsResults) == 0)
	if err != nil {
		return err
	}
	return s.execOne(ctx, "update command", sqlUpdateCommand,
		c.ID, string(c.Status), nullBytes(c.ApplePayload), ops, nullBytes(c.Result), results,
		c.ErrorMessage, c.Attempts, ts(c.UpdatedAt), nullTS(c.SentAt), nullTS(c.CompletedAt))
}

// UpdateCommandIfStatus is a conditional UPDATE ... WHERE id = $1 AND
// status = $12; when no row matched, a follow-up read tells ErrNotFound
// apart from ErrConflict.
func (s *Store) UpdateCommandIfStatus(ctx context.Context, c *core.Command, from core.CommandStatus) error {
	ops, err := jsonArg(c.WindowsOps, len(c.WindowsOps) == 0)
	if err != nil {
		return err
	}
	results, err := jsonArg(c.WindowsResults, len(c.WindowsResults) == 0)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, sqlUpdateCommand+" AND status = $12",
		c.ID, string(c.Status), nullBytes(c.ApplePayload), ops, nullBytes(c.Result), results,
		c.ErrorMessage, c.Attempts, ts(c.UpdatedAt), nullTS(c.SentAt), nullTS(c.CompletedAt), string(from))
	if err != nil {
		return mapErr(err, "update command")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return mapErr(err, "update command")
	}
	if n > 0 {
		return nil
	}
	var cur string
	if err := s.db.QueryRowContext(ctx, "SELECT status FROM commands WHERE id = $1", c.ID).Scan(&cur); err != nil {
		return mapErr(err, "update command")
	}
	return fmt.Errorf("postgres: update command: status is %s, not %s: %w", cur, from, core.ErrConflict)
}

func (s *Store) queryCommands(ctx context.Context, what, q string, args ...any) ([]core.Command, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, mapErr(err, what)
	}
	defer rows.Close()
	var out []core.Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, mapErr(err, what)
		}
		out = append(out, *c)
	}
	return out, mapErr(rows.Err(), what)
}

func (s *Store) ListCommands(ctx context.Context, f core.CommandFilter) ([]core.Command, error) {
	var w where
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	statusesIn(&w, "status", f.Statuses)
	if f.Type != "" {
		w.add("type = ?", string(f.Type))
	}
	if f.ProfileID != "" {
		w.add("profile_id = ?", f.ProfileID)
	}
	q := sqlSelectCommand + w.sql() + " ORDER BY seq DESC" + w.page(f.Page)
	return s.queryCommands(ctx, "list commands", q, w.args...)
}

// NextCommands is a plain ordered read (index commands_device_status_seq_idx).
// Marking the returned commands sent is the service's job (UpdateCommand); a
// device runs one protocol session at a time, so no row locks are held.
func (s *Store) NextCommands(ctx context.Context, deviceID string, statuses []core.CommandStatus, limit int) ([]core.Command, error) {
	if limit <= 0 {
		limit = 1
	}
	var w where
	w.add("device_id = ?", deviceID)
	statusesIn(&w, "status", statuses)
	w.args = append(w.args, limit)
	q := sqlSelectCommand + w.sql() + " ORDER BY seq ASC LIMIT $" + strconv.Itoa(len(w.args))
	return s.queryCommands(ctx, "next commands", q, w.args...)
}

// --- Profiles --------------------------------------------------------------------

var profileCols = []string{
	"id", "name", "description", "platform", "identifier", "mobileconfig", "windows_items",
	"version", "created_at", "updated_at",
}

var (
	sqlInsertProfile = insertSQL("profiles", profileCols, "windows_items")
	sqlSelectProfile = "SELECT " + selectList(profileCols, "windows_items") + " FROM profiles"
	sqlUpdateProfile = `UPDATE profiles SET
name = $2, description = $3, identifier = $4, mobileconfig = $5, windows_items = $6::text::jsonb,
version = $7, updated_at = $8
WHERE id = $1`
)

func scanProfile(r rowScanner) (*core.Profile, error) {
	var (
		p        core.Profile
		platform string
		items    sql.NullString
	)
	if err := r.Scan(&p.ID, &p.Name, &p.Description, &platform, &p.Identifier, &p.MobileConfig, &items,
		&p.Version, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	p.Platform = core.Platform(platform)
	if err := jsonScan(items, &p.WindowsItems); err != nil {
		return nil, err
	}
	p.CreatedAt, p.UpdatedAt = p.CreatedAt.UTC(), p.UpdatedAt.UTC()
	return &p, nil
}

func (s *Store) CreateProfile(ctx context.Context, p *core.Profile) error {
	items, err := jsonArg(p.WindowsItems, len(p.WindowsItems) == 0)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertProfile,
		p.ID, p.Name, p.Description, string(p.Platform), p.Identifier, nullBytes(p.MobileConfig), items,
		p.Version, ts(p.CreatedAt), ts(p.UpdatedAt))
	return mapErr(err, "create profile")
}

func (s *Store) GetProfile(ctx context.Context, id string) (*core.Profile, error) {
	p, err := scanProfile(s.db.QueryRowContext(ctx, sqlSelectProfile+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get profile")
	}
	return p, nil
}

func (s *Store) UpdateProfile(ctx context.Context, p *core.Profile) error {
	items, err := jsonArg(p.WindowsItems, len(p.WindowsItems) == 0)
	if err != nil {
		return err
	}
	return s.execOne(ctx, "update profile", sqlUpdateProfile,
		p.ID, p.Name, p.Description, p.Identifier, nullBytes(p.MobileConfig), items, p.Version, ts(p.UpdatedAt))
}

func (s *Store) DeleteProfile(ctx context.Context, id string) error {
	// assignments cascade (ON DELETE CASCADE); commands keep profile_id.
	return s.execOne(ctx, "delete profile", "DELETE FROM profiles WHERE id = $1", id)
}

func (s *Store) ListProfiles(ctx context.Context, f core.ProfileFilter) ([]core.Profile, error) {
	var w where
	if f.Platform != "" {
		w.add("platform = ?", string(f.Platform))
	}
	q := sqlSelectProfile + w.sql() + ` ORDER BY name COLLATE "C" ASC, platform COLLATE "C" ASC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list profiles")
	}
	defer rows.Close()
	var out []core.Profile
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, mapErr(err, "list profiles")
		}
		out = append(out, *p)
	}
	return out, mapErr(rows.Err(), "list profiles")
}

// --- Assignments -----------------------------------------------------------------

var assignmentCols = []string{
	"profile_id", "device_id", "status", "installed_version", "last_command_id", "created_at", "updated_at",
}

var (
	sqlInsertAssignment = insertSQL("assignments", assignmentCols)
	sqlSelectAssignment = "SELECT " + selectList(assignmentCols) + " FROM assignments"
)

func scanAssignment(r rowScanner) (*core.Assignment, error) {
	var (
		a      core.Assignment
		status string
	)
	if err := r.Scan(&a.ProfileID, &a.DeviceID, &status, &a.InstalledVersion, &a.LastCommandID, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.Status = core.AssignmentStatus(status)
	a.CreatedAt, a.UpdatedAt = a.CreatedAt.UTC(), a.UpdatedAt.UTC()
	return &a, nil
}

func (s *Store) CreateAssignment(ctx context.Context, a *core.Assignment) error {
	_, err := s.db.ExecContext(ctx, sqlInsertAssignment,
		a.ProfileID, a.DeviceID, string(a.Status), a.InstalledVersion, a.LastCommandID, ts(a.CreatedAt), ts(a.UpdatedAt))
	return mapErr(err, "create assignment")
}

func (s *Store) GetAssignment(ctx context.Context, profileID, deviceID string) (*core.Assignment, error) {
	a, err := scanAssignment(s.db.QueryRowContext(ctx, sqlSelectAssignment+" WHERE profile_id = $1 AND device_id = $2", profileID, deviceID))
	if err != nil {
		return nil, mapErr(err, "get assignment")
	}
	return a, nil
}

func (s *Store) UpdateAssignment(ctx context.Context, a *core.Assignment) error {
	return s.execOne(ctx, "update assignment", `UPDATE assignments SET
status = $3, installed_version = $4, last_command_id = $5, updated_at = $6
WHERE profile_id = $1 AND device_id = $2`,
		a.ProfileID, a.DeviceID, string(a.Status), a.InstalledVersion, a.LastCommandID, ts(a.UpdatedAt))
}

func (s *Store) DeleteAssignment(ctx context.Context, profileID, deviceID string) error {
	return s.execOne(ctx, "delete assignment", "DELETE FROM assignments WHERE profile_id = $1 AND device_id = $2", profileID, deviceID)
}

func (s *Store) ListAssignments(ctx context.Context, f core.AssignmentFilter) ([]core.Assignment, error) {
	var w where
	if f.ProfileID != "" {
		w.add("profile_id = ?", f.ProfileID)
	}
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	q := sqlSelectAssignment + w.sql() + ` ORDER BY created_at ASC, profile_id COLLATE "C" ASC, device_id COLLATE "C" ASC`
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list assignments")
	}
	defer rows.Close()
	var out []core.Assignment
	for rows.Next() {
		a, err := scanAssignment(rows)
		if err != nil {
			return nil, mapErr(err, "list assignments")
		}
		out = append(out, *a)
	}
	return out, mapErr(rows.Err(), "list assignments")
}
