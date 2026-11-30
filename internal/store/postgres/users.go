package postgres

import (
	"context"
	"database/sql"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// --- Console users -------------------------------------------------------------

var userCols = []string{
	"id", "username", "display_name", "role", "password_hash", "disabled", "created_at",
	"last_login_at", "failed_attempts", "locked_until", "password_changed_at",
}

var (
	sqlInsertUser = insertSQL("users", userCols)
	sqlSelectUser = "SELECT " + selectList(userCols) + " FROM users"
	sqlUpdateUser = `UPDATE users SET display_name = $2, role = $3, password_hash = $4, disabled = $5,
last_login_at = $6, failed_attempts = $7, locked_until = $8, password_changed_at = $9 WHERE id = $1`
)

func scanUser(r rowScanner) (*core.User, error) {
	var (
		u              core.User
		role           string
		attempts       int64
		lastLogin, lck sql.NullTime
	)
	if err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &role, &u.PasswordHash, &u.Disabled, &u.CreatedAt,
		&lastLogin, &attempts, &lck, &u.PasswordChangedAt); err != nil {
		return nil, err
	}
	u.Role = core.Role(role)
	u.FailedAttempts = int(attempts)
	u.LastLoginAt, u.LockedUntil = timePtr(lastLogin), timePtr(lck)
	u.CreatedAt = u.CreatedAt.UTC()
	u.PasswordChangedAt = u.PasswordChangedAt.UTC()
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, u *core.User) error {
	_, err := s.db.ExecContext(ctx, sqlInsertUser,
		u.ID, u.Username, u.DisplayName, string(u.Role), u.PasswordHash, u.Disabled, ts(u.CreatedAt),
		nullTS(u.LastLoginAt), int64(u.FailedAttempts), nullTS(u.LockedUntil), ts(u.PasswordChangedAt))
	return mapErr(err, "create user")
}

func (s *Store) GetUser(ctx context.Context, id string) (*core.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, sqlSelectUser+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get user")
	}
	return u, nil
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*core.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, sqlSelectUser+` WHERE lower(username COLLATE "C") = lower($1::text COLLATE "C")`, username))
	if err != nil {
		return nil, mapErr(err, "get user by username")
	}
	return u, nil
}

func (s *Store) ListUsers(ctx context.Context, p core.Page) ([]core.User, error) {
	var w where
	q := sqlSelectUser + ` ORDER BY username COLLATE "C" ASC, id COLLATE "C" ASC` + w.page(p)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list users")
	}
	defer rows.Close()
	var out []core.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, mapErr(err, "list users")
		}
		out = append(out, *u)
	}
	return out, mapErr(rows.Err(), "list users")
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int64
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n); err != nil {
		return 0, mapErr(err, "count users")
	}
	return int(n), nil
}

func (s *Store) UpdateUser(ctx context.Context, u *core.User) error {
	return s.execOne(ctx, "update user", sqlUpdateUser,
		u.ID, u.DisplayName, string(u.Role), u.PasswordHash, u.Disabled,
		nullTS(u.LastLoginAt), int64(u.FailedAttempts), nullTS(u.LockedUntil), ts(u.PasswordChangedAt))
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	// sessions.user_id is ON DELETE CASCADE.
	return s.execOne(ctx, "delete user", "DELETE FROM users WHERE id = $1", id)
}

// --- Console sessions ----------------------------------------------------------

var sessionCols = []string{"id", "user_id", "created_at", "expires_at", "last_seen_at", "ip", "user_agent"}

var (
	sqlInsertSession = insertSQL("sessions", sessionCols)
	sqlSelectSession = "SELECT " + selectList(sessionCols) + " FROM sessions"
)

func scanSession(r rowScanner) (*core.Session, error) {
	var sess core.Session
	if err := r.Scan(&sess.ID, &sess.UserID, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt, &sess.IP, &sess.UserAgent); err != nil {
		return nil, err
	}
	sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt = sess.CreatedAt.UTC(), sess.ExpiresAt.UTC(), sess.LastSeenAt.UTC()
	return &sess, nil
}

func (s *Store) CreateSession(ctx context.Context, sess *core.Session) error {
	_, err := s.db.ExecContext(ctx, sqlInsertSession,
		sess.ID, sess.UserID, ts(sess.CreatedAt), ts(sess.ExpiresAt), ts(sess.LastSeenAt), sess.IP, sess.UserAgent)
	return mapErr(err, "create session")
}

func (s *Store) GetSession(ctx context.Context, id string) (*core.Session, error) {
	sess, err := scanSession(s.db.QueryRowContext(ctx, sqlSelectSession+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get session")
	}
	return sess, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "touch session", "UPDATE sessions SET last_seen_at = $2 WHERE id = $1", id, ts(at))
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return s.execOne(ctx, "delete session", "DELETE FROM sessions WHERE id = $1", id)
}

func (s *Store) deleteSessionsWhere(ctx context.Context, what, cond string, args ...any) (int, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE "+cond, args...)
	if err != nil {
		return 0, mapErr(err, what)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, mapErr(err, what)
	}
	return int(n), nil
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) (int, error) {
	return s.deleteSessionsWhere(ctx, "delete user sessions", "user_id = $1", userID)
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, expiredAt, idleBefore time.Time) (int, error) {
	return s.deleteSessionsWhere(ctx, "delete expired sessions", "expires_at <= $1 OR last_seen_at <= $2", ts(expiredAt), ts(idleBefore))
}
