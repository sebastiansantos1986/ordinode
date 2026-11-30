package core

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// userService implements UserService.
type userService struct {
	*base

	dummyOnce sync.Once
	dummyHash string
}

// Lock keys: usersLockKey serializes changes that depend on the set of
// users (first admin, last-admin checks); userLockKey serializes the
// read-modify-write of one user row (sign-in counters, password, role).
// Order: usersLockKey before userLockKey.
const usersLockKey = "users"

func userLockKey(id string) string { return "user:" + id }

// sessionTouchInterval: LastSeenAt is written at most this often per
// session (keeps validation mostly read-only; the idle timeout is
// measured with this granularity).
const sessionTouchInterval = 30 * time.Second

// maxDisplayNameLen bounds DisplayName (characters).
const maxDisplayNameLen = 200

var errBadCredentials = fmt.Errorf("invalid username or password: %w", ErrUnauthorized)

func (s *userService) iterations() int {
	if s.passwordIterations > 0 {
		return s.passwordIterations
	}
	return PasswordIterations
}

// dummyVerify burns the same time as a real password check, so that a
// sign-in for an unknown username is not faster than one for a real user.
func (s *userService) dummyVerify(password string) {
	s.dummyOnce.Do(func() {
		h, err := HashPassword(RandomSecret(), s.iterations())
		if err != nil {
			s.log.Error("users: dummy password hash failed", "err", err)
			return
		}
		s.dummyHash = h
	})
	if s.dummyHash != "" {
		_, _ = VerifyPassword(s.dummyHash, password)
	}
}

// auditAs records an event with an explicit actor.
func (s *userService) auditAs(ctx context.Context, actor, action, targetID string, details map[string]string) {
	if ip := ClientIPFromContext(ctx); ip != "" {
		if details == nil {
			details = map[string]string{}
		}
		details["ip"] = ip
	}
	s.audit(WithActor(ctx, actor), action, "user", targetID, details)
}

func (s *userService) auditUser(ctx context.Context, action, targetID string, details map[string]string) {
	s.auditAs(ctx, ActorFromContext(ctx), action, targetID, details)
}

func cleanDisplayName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxDisplayNameLen {
		return "", fmt.Errorf("display name must be at most %d characters: %w", maxDisplayNameLen, ErrInvalid)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("display name must not contain control characters: %w", ErrInvalid)
		}
	}
	return name, nil
}

// newUser validates in and builds the user (hashing the password).
func (s *userService) newUser(in CreateUserInput) (*User, error) {
	username, err := NormalizeUsername(in.Username)
	if err != nil {
		return nil, err
	}
	if !in.Role.Valid() {
		return nil, fmt.Errorf("role must be %q or %q: %w", RoleAdmin, RoleViewer, ErrInvalid)
	}
	display, err := cleanDisplayName(in.DisplayName)
	if err != nil {
		return nil, err
	}
	if display == "" {
		display = username
	}
	if err := ValidatePassword(username, in.Password); err != nil {
		return nil, err
	}
	hash, err := HashPassword(in.Password, s.iterations())
	if err != nil {
		return nil, err
	}
	now := s.now()
	return &User{
		ID: s.newID(), Username: username, DisplayName: display, Role: in.Role,
		PasswordHash: hash, CreatedAt: now, PasswordChangedAt: now,
	}, nil
}

func (s *userService) insert(ctx context.Context, u *User, firstAdmin bool) error {
	if err := s.store.CreateUser(ctx, u); err != nil {
		if errors.Is(err, ErrConflict) {
			return fmt.Errorf("user: username %q already exists: %w", u.Username, ErrConflict)
		}
		return fmt.Errorf("user: create: %w", err)
	}
	d := map[string]string{"username": u.Username, "role": string(u.Role)}
	if firstAdmin {
		d["first_admin"] = "true"
	}
	s.auditUser(ctx, "user.created", u.ID, d)
	return nil
}

// Create implements UserService.
func (s *userService) Create(ctx context.Context, in CreateUserInput) (*User, error) {
	u, err := s.newUser(in)
	if err != nil {
		return nil, err
	}
	unlock := s.locks.lock(usersLockKey)
	defer unlock()
	if err := s.insert(ctx, u, false); err != nil {
		return nil, err
	}
	return u, nil
}

// CreateFirstAdmin implements UserService.
func (s *userService) CreateFirstAdmin(ctx context.Context, in CreateUserInput) (*User, error) {
	in.Role = RoleAdmin
	u, err := s.newUser(in)
	if err != nil {
		return nil, err
	}
	unlock := s.locks.lock(usersLockKey)
	defer unlock()
	n, err := s.store.CountUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("user: count: %w", err)
	}
	if n > 0 {
		return nil, fmt.Errorf("user: setup already done (users exist): %w", ErrConflict)
	}
	if err := s.insert(ctx, u, true); err != nil {
		return nil, err
	}
	return u, nil
}

// Get implements UserService.
func (s *userService) Get(ctx context.Context, id string) (*User, error) {
	if id == "" {
		return nil, fmt.Errorf("user: id required: %w", ErrNotFound)
	}
	return s.store.GetUser(ctx, id)
}

// List implements UserService.
func (s *userService) List(ctx context.Context, p Page) ([]User, error) {
	return s.store.ListUsers(ctx, p.Normalize())
}

// Count implements UserService.
func (s *userService) Count(ctx context.Context) (int, error) {
	return s.store.CountUsers(ctx)
}

// enabledAdmins counts admins that are not disabled.
func (s *userService) enabledAdmins(ctx context.Context) (int, error) {
	n := 0
	for off := 0; ; off += MaxPageLimit {
		l, err := s.store.ListUsers(ctx, Page{Limit: MaxPageLimit, Offset: off})
		if err != nil {
			return 0, fmt.Errorf("user: list: %w", err)
		}
		for _, u := range l {
			if u.Role == RoleAdmin && !u.Disabled {
				n++
			}
		}
		if len(l) < MaxPageLimit {
			return n, nil
		}
	}
}

// isSelf reports whether the request's actor is the user id.
func isSelf(ctx context.Context, id string) bool {
	return ActorFromContext(ctx) == UserActor(id)
}

// Update implements UserService.
func (s *userService) Update(ctx context.Context, id string, in UpdateUserInput) (*User, error) {
	var display string
	if in.DisplayName != nil {
		d, err := cleanDisplayName(*in.DisplayName)
		if err != nil {
			return nil, err
		}
		display = d
	}
	if in.Role != nil && !in.Role.Valid() {
		return nil, fmt.Errorf("role must be %q or %q: %w", RoleAdmin, RoleViewer, ErrInvalid)
	}
	unlockAll := s.locks.lock(usersLockKey)
	defer unlockAll()
	unlock := s.locks.lock(userLockKey(id))
	defer unlock()
	u, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	disable := in.Disabled != nil && *in.Disabled && !u.Disabled
	enable := in.Disabled != nil && !*in.Disabled && u.Disabled
	demote := in.Role != nil && *in.Role != RoleAdmin && u.Role == RoleAdmin
	if disable && isSelf(ctx, id) {
		return nil, fmt.Errorf("user: you cannot disable your own account: %w", ErrConflict)
	}
	if u.Role == RoleAdmin && !u.Disabled && (disable || demote) {
		n, err := s.enabledAdmins(ctx)
		if err != nil {
			return nil, err
		}
		if n <= 1 {
			return nil, fmt.Errorf("user: %s is the last enabled admin and cannot be demoted or disabled: %w", u.Username, ErrConflict)
		}
	}
	changes := map[string]string{}
	if in.DisplayName != nil && display == "" {
		display = u.Username
	}
	if in.DisplayName != nil && display != u.DisplayName {
		changes["display_name"] = display
		u.DisplayName = display
	}
	if in.Role != nil && *in.Role != u.Role {
		changes["role"] = string(*in.Role)
		changes["previous_role"] = string(u.Role)
		u.Role = *in.Role
	}
	if disable {
		u.Disabled = true
	}
	if enable {
		u.Disabled = false
		u.FailedAttempts = 0
		u.LockedUntil = nil
	}
	if len(changes) == 0 && !disable && !enable {
		return u, nil
	}
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return nil, fmt.Errorf("user: update: %w", err)
	}
	if len(changes) > 0 {
		s.auditUser(ctx, "user.updated", u.ID, changes)
	}
	if disable {
		s.revokeAll(ctx, u.ID)
		s.auditUser(ctx, "user.disabled", u.ID, map[string]string{"username": u.Username})
	}
	if enable {
		s.auditUser(ctx, "user.enabled", u.ID, map[string]string{"username": u.Username})
	}
	return u, nil
}

// revokeAll deletes every session of the user; failures are logged (the
// caller's change already happened).
func (s *userService) revokeAll(ctx context.Context, userID string) {
	if _, err := s.store.DeleteUserSessions(ctx, userID); err != nil {
		s.log.Error("users: revoking sessions failed", "user_id", userID, "err", err)
	}
}

// SetPassword implements UserService.
func (s *userService) SetPassword(ctx context.Context, id, newPassword string) error {
	u, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := ValidatePassword(u.Username, newPassword); err != nil {
		return err
	}
	hash, err := HashPassword(newPassword, s.iterations())
	if err != nil {
		return err
	}
	unlock := s.locks.lock(userLockKey(id))
	defer unlock()
	if u, err = s.Get(ctx, id); err != nil {
		return err
	}
	now := s.now()
	u.PasswordHash = hash
	u.PasswordChangedAt = now
	u.FailedAttempts = 0
	u.LockedUntil = nil
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return fmt.Errorf("user: set password: %w", err)
	}
	s.revokeAll(ctx, id)
	s.auditUser(ctx, "user.password_reset", id, map[string]string{"username": u.Username})
	return nil
}

// ChangePassword implements UserService.
func (s *userService) ChangePassword(ctx context.Context, id, currentPassword, newPassword string) error {
	u, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := ValidatePassword(u.Username, newPassword); err != nil {
		return err
	}
	unlock := s.locks.lock(userLockKey(id))
	defer unlock()
	if u, err = s.Get(ctx, id); err != nil {
		return err
	}
	if u.Disabled {
		return errBadCredentials
	}
	now := s.now()
	if u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		return &LockedError{Until: *u.LockedUntil}
	}
	ok, err := VerifyPassword(u.PasswordHash, currentPassword)
	if err != nil {
		s.log.Error("users: stored password hash unusable", "user_id", u.ID, "err", err)
	}
	if !ok {
		s.recordFailure(ctx, u, now, "change_password")
		return fmt.Errorf("current password is incorrect: %w", ErrInvalid)
	}
	hash, err := HashPassword(newPassword, s.iterations())
	if err != nil {
		return err
	}
	u.PasswordHash = hash
	u.PasswordChangedAt = now
	u.FailedAttempts = 0
	u.LockedUntil = nil
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return fmt.Errorf("user: change password: %w", err)
	}
	s.revokeAll(ctx, id)
	s.auditAs(ctx, UserActor(id), "user.password_changed", id, nil)
	return nil
}

// Delete implements UserService.
func (s *userService) Delete(ctx context.Context, id string) error {
	unlockAll := s.locks.lock(usersLockKey)
	defer unlockAll()
	unlock := s.locks.lock(userLockKey(id))
	defer unlock()
	u, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if isSelf(ctx, id) {
		return fmt.Errorf("user: you cannot delete your own account: %w", ErrConflict)
	}
	if u.Role == RoleAdmin && !u.Disabled {
		n, err := s.enabledAdmins(ctx)
		if err != nil {
			return err
		}
		if n <= 1 {
			return fmt.Errorf("user: %s is the last enabled admin and cannot be deleted: %w", u.Username, ErrConflict)
		}
	}
	if err := s.store.DeleteUser(ctx, id); err != nil {
		return fmt.Errorf("user: delete: %w", err)
	}
	s.auditUser(ctx, "user.deleted", id, map[string]string{"username": u.Username})
	return nil
}

// lockDuration is the lock applied after the n-th consecutive failure
// (n >= LockoutThreshold): LockoutBase doubled per extra failure, capped.
func lockDuration(n int) time.Duration {
	shift := n - LockoutThreshold
	if shift < 0 {
		return 0
	}
	if shift > 16 {
		return LockoutMax
	}
	d := LockoutBase << shift
	if d > LockoutMax {
		d = LockoutMax
	}
	return d
}

// recordFailure counts a failed password check (caller holds the user
// lock) and locks the account when the threshold is reached.
func (s *userService) recordFailure(ctx context.Context, u *User, now time.Time, reason string) {
	u.FailedAttempts++
	var until *time.Time
	if d := lockDuration(u.FailedAttempts); d > 0 {
		t := now.Add(d)
		until = &t
		u.LockedUntil = until
	}
	if err := s.store.UpdateUser(ctx, u); err != nil {
		s.log.Error("users: recording failed sign-in", "user_id", u.ID, "err", err)
	}
	actor := UserActor(u.ID)
	s.auditAs(ctx, actor, "user.login_failed", u.ID, map[string]string{
		"username": u.Username, "reason": reason, "failed_attempts": strconv.Itoa(u.FailedAttempts),
	})
	if until != nil {
		s.auditAs(ctx, actor, "user.locked", u.ID, map[string]string{
			"username": u.Username, "until": until.Format(time.RFC3339), "failed_attempts": strconv.Itoa(u.FailedAttempts),
		})
	}
}

// auditUnknown records a failed sign-in for a username that does not exist.
func (s *userService) auditUnknown(ctx context.Context, username string) {
	if len(username) > MaxUsernameLength {
		username = username[:MaxUsernameLength]
	}
	if !utf8.ValidString(username) {
		username = strings.ToValidUTF8(username, "?")
	}
	s.auditAs(ctx, ActorAnonymous, "user.login_failed", "", map[string]string{"username": username, "reason": "unknown_user"})
}

// Authenticate implements UserService.
func (s *userService) Authenticate(ctx context.Context, username, password string) (*User, error) {
	name, nerr := NormalizeUsername(username)
	var u *User
	if nerr == nil {
		var err error
		u, err = s.store.GetUserByUsername(ctx, name)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("user: lookup: %w", err)
		}
	}
	if u == nil {
		s.dummyVerify(password)
		s.auditUnknown(ctx, strings.TrimSpace(username))
		return nil, errBadCredentials
	}
	unlock := s.locks.lock(userLockKey(u.ID))
	defer unlock()
	u, err := s.store.GetUser(ctx, u.ID)
	if errors.Is(err, ErrNotFound) {
		s.dummyVerify(password)
		s.auditUnknown(ctx, name)
		return nil, errBadCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("user: lookup: %w", err)
	}
	now := s.now()
	if u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		s.auditAs(ctx, UserActor(u.ID), "user.login_failed", u.ID, map[string]string{"username": u.Username, "reason": "locked"})
		return nil, &LockedError{Until: *u.LockedUntil}
	}
	ok, verr := VerifyPassword(u.PasswordHash, password)
	if verr != nil {
		s.log.Error("users: stored password hash unusable", "user_id", u.ID, "err", verr)
	}
	if !ok {
		s.recordFailure(ctx, u, now, "bad_password")
		return nil, errBadCredentials
	}
	if u.Disabled {
		s.auditAs(ctx, UserActor(u.ID), "user.login_failed", u.ID, map[string]string{"username": u.Username, "reason": "disabled"})
		return nil, errBadCredentials
	}
	u.FailedAttempts = 0
	u.LockedUntil = nil
	u.LastLoginAt = timePtr(now)
	if err := s.store.UpdateUser(ctx, u); err != nil {
		return nil, fmt.Errorf("user: record sign-in: %w", err)
	}
	s.auditAs(ctx, UserActor(u.ID), "user.login", u.ID, map[string]string{"username": u.Username})
	return u, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// CreateSession implements UserService.
func (s *userService) CreateSession(ctx context.Context, userID, ip, userAgent string) (*Session, string, error) {
	u, err := s.Get(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if u.Disabled {
		return nil, "", fmt.Errorf("user: disabled: %w", ErrUnauthorized)
	}
	token := RandomSecret()
	now := s.now()
	sess := &Session{
		ID: HashSecret(token), UserID: u.ID, CreatedAt: now,
		ExpiresAt: now.Add(s.sessionLifetime), LastSeenAt: now,
		IP: truncate(ip, 64), UserAgent: strings.ToValidUTF8(truncate(userAgent, 256), ""),
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return nil, "", fmt.Errorf("user: create session: %w", err)
	}
	return sess, token, nil
}

var errBadSession = fmt.Errorf("session invalid or expired: %w", ErrUnauthorized)

// ValidateSession implements UserService.
func (s *userService) ValidateSession(ctx context.Context, token string) (*User, *Session, error) {
	if token == "" {
		return nil, nil, errBadSession
	}
	sess, err := s.store.GetSession(ctx, HashSecret(token))
	if errors.Is(err, ErrNotFound) {
		return nil, nil, errBadSession
	}
	if err != nil {
		return nil, nil, fmt.Errorf("user: session lookup: %w", err)
	}
	now := s.now()
	if !now.Before(sess.ExpiresAt) || !now.Before(sess.LastSeenAt.Add(s.sessionIdle)) {
		if err := s.store.DeleteSession(ctx, sess.ID); err != nil && !errors.Is(err, ErrNotFound) {
			s.log.Warn("users: deleting expired session failed", "err", err)
		}
		return nil, nil, errBadSession
	}
	u, err := s.store.GetUser(ctx, sess.UserID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil, errBadSession
	}
	if err != nil {
		return nil, nil, fmt.Errorf("user: lookup: %w", err)
	}
	if u.Disabled {
		return nil, nil, errBadSession
	}
	if now.Sub(sess.LastSeenAt) >= sessionTouchInterval {
		if err := s.store.TouchSession(ctx, sess.ID, now); err != nil {
			s.log.Warn("users: touching session failed", "err", err)
		} else {
			sess.LastSeenAt = now
		}
	}
	return u, sess, nil
}

// RevokeSession implements UserService.
func (s *userService) RevokeSession(ctx context.Context, token string) error {
	if token == "" {
		return fmt.Errorf("user: session: %w", ErrNotFound)
	}
	id := HashSecret(token)
	sess, err := s.store.GetSession(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteSession(ctx, id); err != nil {
		return err
	}
	s.auditAs(ctx, UserActor(sess.UserID), "user.logout", sess.UserID, nil)
	return nil
}

// RevokeUserSessions implements UserService.
func (s *userService) RevokeUserSessions(ctx context.Context, userID string) error {
	_, err := s.store.DeleteUserSessions(ctx, userID)
	return err
}

// PurgeExpiredSessions implements UserService.
func (s *userService) PurgeExpiredSessions(ctx context.Context, now time.Time) (int, error) {
	now = now.UTC().Truncate(time.Microsecond)
	n, err := s.store.DeleteExpiredSessions(ctx, now, now.Add(-s.sessionIdle))
	if err != nil {
		return 0, fmt.Errorf("user: purge sessions: %w", err)
	}
	return n, nil
}
