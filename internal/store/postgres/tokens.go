package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// --- Enrollment tokens -------------------------------------------------------

var enrollmentTokenCols = []string{
	"id", "secret_hash", "description", "platform", "max_uses", "uses",
	"expires_at", "revoked_at", "last_used_at", "created_at",
}

var (
	sqlInsertEnrollmentToken = insertSQL("enrollment_tokens", enrollmentTokenCols)
	sqlSelectEnrollmentToken = "SELECT " + selectList(enrollmentTokenCols) + " FROM enrollment_tokens"
)

func scanEnrollmentToken(r rowScanner) (*core.EnrollmentToken, error) {
	var (
		t                         core.EnrollmentToken
		platform                  string
		expires, revoked, lastUse sql.NullTime
	)
	if err := r.Scan(&t.ID, &t.SecretHash, &t.Description, &platform, &t.MaxUses, &t.Uses,
		&expires, &revoked, &lastUse, &t.CreatedAt); err != nil {
		return nil, err
	}
	t.Platform = core.Platform(platform)
	t.ExpiresAt, t.RevokedAt, t.LastUsedAt = timePtr(expires), timePtr(revoked), timePtr(lastUse)
	t.CreatedAt = t.CreatedAt.UTC()
	return &t, nil
}

func (s *Store) CreateEnrollmentToken(ctx context.Context, t *core.EnrollmentToken) error {
	_, err := s.db.ExecContext(ctx, sqlInsertEnrollmentToken,
		t.ID, t.SecretHash, t.Description, string(t.Platform), t.MaxUses, t.Uses,
		nullTS(t.ExpiresAt), nullTS(t.RevokedAt), nullTS(t.LastUsedAt), ts(t.CreatedAt))
	return mapErr(err, "create enrollment token")
}

func (s *Store) GetEnrollmentToken(ctx context.Context, id string) (*core.EnrollmentToken, error) {
	t, err := scanEnrollmentToken(s.db.QueryRowContext(ctx, sqlSelectEnrollmentToken+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get enrollment token")
	}
	return t, nil
}

func (s *Store) GetEnrollmentTokenBySecretHash(ctx context.Context, secretHash string) (*core.EnrollmentToken, error) {
	t, err := scanEnrollmentToken(s.db.QueryRowContext(ctx, sqlSelectEnrollmentToken+" WHERE secret_hash = $1", secretHash))
	if err != nil {
		return nil, mapErr(err, "get enrollment token by secret hash")
	}
	return t, nil
}

func (s *Store) ListEnrollmentTokens(ctx context.Context, p core.Page) ([]core.EnrollmentToken, error) {
	var w where
	q := sqlSelectEnrollmentToken + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(p)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list enrollment tokens")
	}
	defer rows.Close()
	var out []core.EnrollmentToken
	for rows.Next() {
		t, err := scanEnrollmentToken(rows)
		if err != nil {
			return nil, mapErr(err, "list enrollment tokens")
		}
		out = append(out, *t)
	}
	return out, mapErr(rows.Err(), "list enrollment tokens")
}

func (s *Store) RevokeEnrollmentToken(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "revoke enrollment token",
		"UPDATE enrollment_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1", id, ts(at))
}

// ConsumeEnrollmentToken is a single conditional UPDATE ... RETURNING:
// concurrent consumers serialize on the row lock and each re-checks the
// WHERE clause against the latest row version, so Uses never exceeds
// MaxUses.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, id string, at time.Time) error {
	var got string
	err := s.db.QueryRowContext(ctx, `UPDATE enrollment_tokens
SET uses = uses + 1, last_used_at = $2
WHERE id = $1
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > $2)
  AND (max_uses = 0 OR uses < max_uses)
RETURNING id`, id, ts(at)).Scan(&got)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mapErr(err, "consume enrollment token")
	}
	var one int
	err = s.db.QueryRowContext(ctx, "SELECT 1 FROM enrollment_tokens WHERE id = $1", id).Scan(&one)
	if err != nil {
		return mapErr(err, "consume enrollment token")
	}
	return fmt.Errorf("postgres: consume enrollment token %q: %w", id, core.ErrTokenInvalid)
}

// ReleaseEnrollmentToken gives back one consumed use (never below 0).
func (s *Store) ReleaseEnrollmentToken(ctx context.Context, id string) error {
	return s.execOne(ctx, "release enrollment token",
		"UPDATE enrollment_tokens SET uses = GREATEST(uses - 1, 0) WHERE id = $1", id)
}

// --- Enrollments ---------------------------------------------------------------

var enrollmentCols = []string{
	"id", "device_id", "platform", "enrollment_token_id", "cert_fingerprint", "started_at", "ended_at", "end_reason",
}

var (
	sqlInsertEnrollment = insertSQL("enrollments", enrollmentCols)
	sqlSelectEnrollment = "SELECT " + selectList(enrollmentCols) + " FROM enrollments"
)

func (s *Store) CreateEnrollment(ctx context.Context, e *core.Enrollment) error {
	_, err := s.db.ExecContext(ctx, sqlInsertEnrollment,
		e.ID, e.DeviceID, string(e.Platform), e.EnrollmentTokenID, e.CertFingerprint, ts(e.StartedAt), nullTS(e.EndedAt), e.EndReason)
	return mapErr(err, "create enrollment")
}

func (s *Store) ListEnrollments(ctx context.Context, deviceID string) ([]core.Enrollment, error) {
	rows, err := s.db.QueryContext(ctx, sqlSelectEnrollment+` WHERE device_id = $1 ORDER BY started_at DESC, id COLLATE "C" ASC`, deviceID)
	if err != nil {
		return nil, mapErr(err, "list enrollments")
	}
	defer rows.Close()
	var out []core.Enrollment
	for rows.Next() {
		var (
			e        core.Enrollment
			platform string
			ended    sql.NullTime
		)
		if err := rows.Scan(&e.ID, &e.DeviceID, &platform, &e.EnrollmentTokenID, &e.CertFingerprint, &e.StartedAt, &ended, &e.EndReason); err != nil {
			return nil, mapErr(err, "list enrollments")
		}
		e.Platform = core.Platform(platform)
		e.StartedAt = e.StartedAt.UTC()
		e.EndedAt = timePtr(ended)
		out = append(out, e)
	}
	return out, mapErr(rows.Err(), "list enrollments")
}

func (s *Store) EndActiveEnrollments(ctx context.Context, deviceID string, at time.Time, reason string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE enrollments SET ended_at = $2, end_reason = $3 WHERE device_id = $1 AND ended_at IS NULL",
		deviceID, ts(at), reason)
	return mapErr(err, "end active enrollments")
}

// --- Certificates --------------------------------------------------------------

var certificateCols = []string{
	"serial", "fingerprint", "template", "subject", "not_before", "not_after",
	"enrollment_token_id", "device_id", "der", "revoked_at", "created_at",
}

var (
	sqlInsertCertificate = insertSQL("certificates", certificateCols)
	sqlSelectCertificate = "SELECT " + selectList(certificateCols) + " FROM certificates"
)

func scanCertificate(r rowScanner) (*core.Certificate, error) {
	var (
		c        core.Certificate
		template string
		revoked  sql.NullTime
	)
	if err := r.Scan(&c.Serial, &c.Fingerprint, &template, &c.Subject, &c.NotBefore, &c.NotAfter,
		&c.EnrollmentTokenID, &c.DeviceID, &c.DER, &revoked, &c.CreatedAt); err != nil {
		return nil, err
	}
	c.Template = core.CertTemplate(template)
	c.NotBefore, c.NotAfter, c.CreatedAt = c.NotBefore.UTC(), c.NotAfter.UTC(), c.CreatedAt.UTC()
	c.RevokedAt = timePtr(revoked)
	return &c, nil
}

func (s *Store) CreateCertificate(ctx context.Context, c *core.Certificate) error {
	der := c.DER
	if der == nil {
		der = []byte{} // column is NOT NULL
	}
	_, err := s.db.ExecContext(ctx, sqlInsertCertificate,
		c.Serial, c.Fingerprint, string(c.Template), c.Subject, ts(c.NotBefore), ts(c.NotAfter),
		c.EnrollmentTokenID, c.DeviceID, der, nullTS(c.RevokedAt), ts(c.CreatedAt))
	return mapErr(err, "create certificate")
}

func (s *Store) GetCertificateBySerial(ctx context.Context, serial string) (*core.Certificate, error) {
	c, err := scanCertificate(s.db.QueryRowContext(ctx, sqlSelectCertificate+" WHERE serial = $1", serial))
	if err != nil {
		return nil, mapErr(err, "get certificate by serial")
	}
	return c, nil
}

func (s *Store) GetCertificateByFingerprint(ctx context.Context, fingerprint string) (*core.Certificate, error) {
	c, err := scanCertificate(s.db.QueryRowContext(ctx, sqlSelectCertificate+" WHERE fingerprint = $1", fingerprint))
	if err != nil {
		return nil, mapErr(err, "get certificate by fingerprint")
	}
	return c, nil
}

func (s *Store) BindCertificate(ctx context.Context, fingerprint, deviceID string) error {
	return s.execOne(ctx, "bind certificate", "UPDATE certificates SET device_id = $2 WHERE fingerprint = $1", fingerprint, deviceID)
}

func (s *Store) RevokeCertificate(ctx context.Context, serial string, at time.Time) error {
	return s.execOne(ctx, "revoke certificate",
		"UPDATE certificates SET revoked_at = COALESCE(revoked_at, $2) WHERE serial = $1", serial, ts(at))
}

func (s *Store) ListCertificates(ctx context.Context, deviceID string) ([]core.Certificate, error) {
	rows, err := s.db.QueryContext(ctx, sqlSelectCertificate+` WHERE device_id = $1 ORDER BY created_at DESC, serial COLLATE "C" ASC`, deviceID)
	if err != nil {
		return nil, mapErr(err, "list certificates")
	}
	defer rows.Close()
	var out []core.Certificate
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, mapErr(err, "list certificates")
		}
		out = append(out, *c)
	}
	return out, mapErr(rows.Err(), "list certificates")
}

// --- API tokens ----------------------------------------------------------------

var apiTokenCols = []string{
	"id", "name", "token_hash", "prefix", "expires_at", "revoked_at", "last_used_at", "created_at", "read_only",
}

var (
	sqlInsertAPIToken = insertSQL("api_tokens", apiTokenCols)
	sqlSelectAPIToken = "SELECT " + selectList(apiTokenCols) + " FROM api_tokens"
)

func scanAPIToken(r rowScanner) (*core.APIToken, error) {
	var (
		t                         core.APIToken
		expires, revoked, lastUse sql.NullTime
	)
	if err := r.Scan(&t.ID, &t.Name, &t.TokenHash, &t.Prefix, &expires, &revoked, &lastUse, &t.CreatedAt, &t.ReadOnly); err != nil {
		return nil, err
	}
	t.ExpiresAt, t.RevokedAt, t.LastUsedAt = timePtr(expires), timePtr(revoked), timePtr(lastUse)
	t.CreatedAt = t.CreatedAt.UTC()
	return &t, nil
}

func (s *Store) CreateAPIToken(ctx context.Context, t *core.APIToken) error {
	_, err := s.db.ExecContext(ctx, sqlInsertAPIToken,
		t.ID, t.Name, t.TokenHash, t.Prefix, nullTS(t.ExpiresAt), nullTS(t.RevokedAt), nullTS(t.LastUsedAt), ts(t.CreatedAt), t.ReadOnly)
	return mapErr(err, "create api token")
}

func (s *Store) GetAPITokenByHash(ctx context.Context, tokenHash string) (*core.APIToken, error) {
	t, err := scanAPIToken(s.db.QueryRowContext(ctx, sqlSelectAPIToken+" WHERE token_hash = $1", tokenHash))
	if err != nil {
		return nil, mapErr(err, "get api token by hash")
	}
	return t, nil
}

func (s *Store) ListAPITokens(ctx context.Context, p core.Page) ([]core.APIToken, error) {
	var w where
	q := sqlSelectAPIToken + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(p)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list api tokens")
	}
	defer rows.Close()
	var out []core.APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, mapErr(err, "list api tokens")
		}
		out = append(out, *t)
	}
	return out, mapErr(rows.Err(), "list api tokens")
}

func (s *Store) RevokeAPIToken(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "revoke api token",
		"UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1", id, ts(at))
}

func (s *Store) TouchAPIToken(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "touch api token", "UPDATE api_tokens SET last_used_at = $2 WHERE id = $1", id, ts(at))
}
