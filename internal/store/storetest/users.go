package storetest

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func user(id, username string) *core.User {
	return &core.User{
		ID:                id,
		Username:          username,
		DisplayName:       "User " + id,
		Role:              core.RoleAdmin,
		PasswordHash:      "pbkdf2-sha256$600000$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5",
		CreatedAt:         t0,
		PasswordChangedAt: t0,
	}
}

func session(id, userID string) *core.Session {
	return &core.Session{
		ID:         id,
		UserID:     userID,
		CreatedAt:  t0,
		ExpiresAt:  at(12 * time.Hour),
		LastSeenAt: t0,
		IP:         "192.0.2.10",
		UserAgent:  "Mozilla/5.0 (Macintosh)",
	}
}

func userIDs(l []core.User) []string {
	ids := []string{}
	for _, u := range l {
		ids = append(ids, u.ID)
	}
	return ids
}

var userTests = []test{
	{"CreateGetRoundTrip", func(t *testing.T, s core.Store) {
		u := user("u1", "alice")
		u.Role = core.RoleViewer
		u.Disabled = true
		u.LastLoginAt = ptime(at(time.Minute))
		u.LockedUntil = ptime(at(time.Hour))
		u.FailedAttempts = 7
		u.PasswordChangedAt = at(2 * time.Minute)
		must(t, s.CreateUser(ctx, u))
		want := *u
		want.LastLoginAt = ptime(*u.LastLoginAt)
		want.LockedUntil = ptime(*u.LockedUntil)
		u.DisplayName = "mutated after create"
		*u.LastLoginAt = t0
		got, err := s.GetUser(ctx, "u1")
		must(t, err)
		wantEqual(t, got, &want, "GetUser")
		got.DisplayName = "mutated result"
		*got.LockedUntil = t0
		got, _ = s.GetUserByUsername(ctx, "alice")
		wantEqual(t, got, &want, "GetUserByUsername")
		got, err = s.GetUserByUsername(ctx, "ALICE")
		must(t, err)
		if got.ID != "u1" || got.Username != "alice" {
			t.Fatalf("case-insensitive lookup: %+v", got)
		}
		// Optional fields round-trip as nil.
		must(t, s.CreateUser(ctx, user("u2", "bob")))
		got, _ = s.GetUser(ctx, "u2")
		wantEqual(t, got, user("u2", "bob"), "GetUser minimal")
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		_, err := s.GetUser(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetUser")
		_, err = s.GetUserByUsername(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetUserByUsername")
		wantErr(t, s.UpdateUser(ctx, user("nope", "nope")), core.ErrNotFound, "UpdateUser")
		wantErr(t, s.DeleteUser(ctx, "nope"), core.ErrNotFound, "DeleteUser")
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		wantErr(t, s.CreateUser(ctx, user("u1", "other")), core.ErrConflict, "duplicate ID")
		wantErr(t, s.CreateUser(ctx, user("u2", "alice")), core.ErrConflict, "duplicate username")
		wantErr(t, s.CreateUser(ctx, user("u3", "Alice")), core.ErrConflict, "duplicate username, other case")
	}},
	{"ListCount", func(t *testing.T, s core.Store) {
		n, err := s.CountUsers(ctx)
		must(t, err)
		if n != 0 {
			t.Fatalf("CountUsers on empty store = %d", n)
		}
		l, err := s.ListUsers(ctx, core.Page{})
		must(t, err)
		if len(l) != 0 {
			t.Fatalf("ListUsers on empty store: %v", l)
		}
		must(t, s.CreateUser(ctx, user("u3", "carol")))
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		must(t, s.CreateUser(ctx, user("u2", "bob")))
		n, err = s.CountUsers(ctx)
		must(t, err)
		if n != 3 {
			t.Fatalf("CountUsers = %d, want 3", n)
		}
		l, err = s.ListUsers(ctx, core.Page{})
		must(t, err)
		wantIDs(t, userIDs(l), []string{"u1", "u2", "u3"}, "ListUsers")
		l, err = s.ListUsers(ctx, core.Page{Limit: 1, Offset: 1})
		must(t, err)
		wantIDs(t, userIDs(l), []string{"u2"}, "ListUsers page")
	}},
	{"Update", func(t *testing.T, s core.Store) {
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		u := user("u1", "alice")
		u.Username = "renamed"      // immutable
		u.CreatedAt = at(time.Hour) // immutable
		u.DisplayName = "Alice A."
		u.Role = core.RoleViewer
		u.PasswordHash = "pbkdf2-sha256$1000$bmV3c2FsdG5ld3NhbHQ$bmV3a2V5bmV3a2V5bmV3a2V5"
		u.Disabled = true
		u.LastLoginAt = ptime(at(time.Minute))
		u.FailedAttempts = 3
		u.LockedUntil = ptime(at(15 * time.Minute))
		u.PasswordChangedAt = at(time.Minute)
		must(t, s.UpdateUser(ctx, u))
		got, err := s.GetUser(ctx, "u1")
		must(t, err)
		want := *u
		want.Username = "alice"
		want.CreatedAt = t0
		wantEqual(t, got, &want, "after UpdateUser")
		// Clearing optional fields.
		want.LastLoginAt, want.LockedUntil, want.FailedAttempts = nil, nil, 0
		must(t, s.UpdateUser(ctx, &want))
		got, _ = s.GetUser(ctx, "u1")
		wantEqual(t, got, &want, "after clearing")
	}},
	{"DeleteCascadesSessions", func(t *testing.T, s core.Store) {
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		must(t, s.CreateUser(ctx, user("u2", "bob")))
		must(t, s.CreateSession(ctx, session("s1", "u1")))
		must(t, s.CreateSession(ctx, session("s2", "u2")))
		must(t, s.DeleteUser(ctx, "u1"))
		_, err := s.GetUser(ctx, "u1")
		wantErr(t, err, core.ErrNotFound, "deleted user")
		_, err = s.GetSession(ctx, "s1")
		wantErr(t, err, core.ErrNotFound, "session of deleted user")
		_, err = s.GetSession(ctx, "s2")
		must(t, err)
		// The username is free again.
		must(t, s.CreateUser(ctx, user("u3", "alice")))
	}},
}

var sessionTests = []test{
	{"CreateGetTouchDelete", func(t *testing.T, s core.Store) {
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		sess := session("s1", "u1")
		must(t, s.CreateSession(ctx, sess))
		want := *sess
		sess.IP = "mutated"
		got, err := s.GetSession(ctx, "s1")
		must(t, err)
		wantEqual(t, got, &want, "GetSession")
		must(t, s.TouchSession(ctx, "s1", at(time.Hour)))
		got, _ = s.GetSession(ctx, "s1")
		want.LastSeenAt = at(time.Hour)
		wantEqual(t, got, &want, "after TouchSession")
		must(t, s.DeleteSession(ctx, "s1"))
		_, err = s.GetSession(ctx, "s1")
		wantErr(t, err, core.ErrNotFound, "after DeleteSession")
	}},
	{"Errors", func(t *testing.T, s core.Store) {
		_, err := s.GetSession(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "GetSession")
		wantErr(t, s.TouchSession(ctx, "nope", t0), core.ErrNotFound, "TouchSession")
		wantErr(t, s.DeleteSession(ctx, "nope"), core.ErrNotFound, "DeleteSession")
		wantErr(t, s.CreateSession(ctx, session("s1", "nouser")), core.ErrNotFound, "CreateSession unknown user")
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		must(t, s.CreateSession(ctx, session("s1", "u1")))
		wantErr(t, s.CreateSession(ctx, session("s1", "u1")), core.ErrConflict, "duplicate session ID")
		n, err := s.DeleteUserSessions(ctx, "nouser")
		must(t, err)
		if n != 0 {
			t.Fatalf("DeleteUserSessions(unknown) = %d", n)
		}
	}},
	{"DeleteUserSessions", func(t *testing.T, s core.Store) {
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		must(t, s.CreateUser(ctx, user("u2", "bob")))
		must(t, s.CreateSession(ctx, session("s1", "u1")))
		must(t, s.CreateSession(ctx, session("s2", "u1")))
		must(t, s.CreateSession(ctx, session("s3", "u2")))
		n, err := s.DeleteUserSessions(ctx, "u1")
		must(t, err)
		if n != 2 {
			t.Fatalf("DeleteUserSessions = %d, want 2", n)
		}
		_, err = s.GetSession(ctx, "s2")
		wantErr(t, err, core.ErrNotFound, "s2")
		_, err = s.GetSession(ctx, "s3")
		must(t, err)
	}},
	{"DeleteExpired", func(t *testing.T, s core.Store) {
		must(t, s.CreateUser(ctx, user("u1", "alice")))
		mk := func(id string, expires, seen time.Duration) {
			x := session(id, "u1")
			x.ExpiresAt = at(expires)
			x.LastSeenAt = at(seen)
			must(t, s.CreateSession(ctx, x))
		}
		now := at(10 * time.Hour)
		idle := at(8 * time.Hour) // idle timeout 2h
		mk("live", 12*time.Hour, 9*time.Hour)
		mk("expired", 10*time.Hour, 9*time.Hour) // ExpiresAt == now
		mk("idle", 12*time.Hour, 8*time.Hour)    // LastSeenAt == idleBefore
		mk("both", 5*time.Hour, 1*time.Hour)     // both
		mk("edge", 10*time.Hour+time.Microsecond, 8*time.Hour+time.Microsecond)
		n, err := s.DeleteExpiredSessions(ctx, now, idle)
		must(t, err)
		if n != 3 {
			t.Fatalf("DeleteExpiredSessions = %d, want 3", n)
		}
		for _, id := range []string{"live", "edge"} {
			if _, err := s.GetSession(ctx, id); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
		}
		for _, id := range []string{"expired", "idle", "both"} {
			_, err := s.GetSession(ctx, id)
			wantErr(t, err, core.ErrNotFound, id)
		}
		n, err = s.DeleteExpiredSessions(ctx, now, idle)
		must(t, err)
		if n != 0 {
			t.Fatalf("second DeleteExpiredSessions = %d", n)
		}
	}},
}
