package core

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// testIterations keeps PBKDF2 cheap in tests (production: 600,000).
const testIterations = 1000

const goodPassword = "correct horse battery"

type userEnv struct {
	t     *testing.T
	store *fakeStore
	clock *FixedClock
	svc   *Services
	users UserService
}

func newUserEnv(t *testing.T, iterations int) *userEnv {
	t.Helper()
	e := &userEnv{t: t, store: newFakeStore(), clock: NewFixedClock(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))}
	svc, err := NewServices(Deps{
		Store: e.store, Clock: e.clock, IDs: &seqIDs{},
		Log:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		PasswordIterations: iterations,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc, e.users = svc, svc.Users
	return e
}

func (e *userEnv) create(username string, role Role) *User {
	e.t.Helper()
	u, err := e.users.Create(ctx, CreateUserInput{Username: username, DisplayName: strings.ToUpper(username), Role: role, Password: goodPassword})
	if err != nil {
		e.t.Fatalf("create %s: %v", username, err)
	}
	return u
}

func (e *userEnv) auditActions(action string) []AuditEvent {
	l, _ := e.store.ListAuditEvents(ctx, AuditFilter{Action: action, Page: Page{Limit: 500}})
	return l
}

// ---------------------------------------------------------------------------
// Password hashing

func TestHashPasswordFormat(t *testing.T) {
	h, err := HashPassword("s3cret passphrase", 0)
	noErr(t, err)
	parts := strings.Split(h, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" || parts[1] != "600000" {
		t.Fatalf("hash %q: want pbkdf2-sha256$600000$<salt>$<key>", h)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	noErr(t, err)
	key, err := base64.RawStdEncoding.DecodeString(parts[3])
	noErr(t, err)
	if len(salt) != 16 || len(key) != 32 {
		t.Fatalf("salt %d bytes, key %d bytes; want 16 and 32", len(salt), len(key))
	}
	// Independent derivation: PBKDF2-HMAC-SHA256, 600000 iterations.
	want, err := pbkdf2.Key(sha256.New, "s3cret passphrase", salt, 600000, 32)
	noErr(t, err)
	if string(want) != string(key) {
		t.Fatal("stored key is not PBKDF2-HMAC-SHA256(password, salt, 600000, 32)")
	}
	// Verification (at a cheaper cost; same code path).
	low, err := HashPassword("s3cret passphrase", testIterations)
	noErr(t, err)
	ok, err := VerifyPassword(low, "s3cret passphrase")
	if err != nil || !ok {
		t.Fatalf("VerifyPassword(correct) = %v, %v", ok, err)
	}
	ok, err = VerifyPassword(low, "s3cret passphrasE")
	if err != nil || ok {
		t.Fatalf("VerifyPassword(wrong) = %v, %v", ok, err)
	}
	low2, err := HashPassword("s3cret passphrase", testIterations)
	noErr(t, err)
	if low2 == low {
		t.Fatal("two hashes of the same password are equal (salt not random)")
	}
}

func TestVerifyPasswordMalformed(t *testing.T) {
	good, err := HashPassword("whatever password", testIterations)
	noErr(t, err)
	parts := strings.Split(good, "$")
	for _, bad := range []string{
		"",
		"plain",
		"bcrypt$10$abc$def",
		"pbkdf2-sha256$0$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$-5$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$0100$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$99999999$" + parts[2] + "$" + parts[3],
		"pbkdf2-sha256$1000$!!!$" + parts[3],
		"pbkdf2-sha256$1000$" + parts[2] + "$short",
		good + "$extra",
	} {
		ok, err := VerifyPassword(bad, "whatever password")
		if ok || !errors.Is(err, ErrInvalid) {
			t.Errorf("VerifyPassword(%q) = %v, %v; want false, ErrInvalid", bad, ok, err)
		}
	}
}

func TestPasswordAndUsernamePolicy(t *testing.T) {
	for _, tc := range []struct {
		user, pw string
		ok       bool
	}{
		{"alice", "twelve chars", true},
		{"alice", "eleven char", false},
		{"alice", strings.Repeat("ü", 12), true}, // characters, not bytes
		{"alice", strings.Repeat("x", 256), true},
		{"alice", strings.Repeat("x", 257), false},
		{"alice.long.name", "alice.long.name", false},
		{"alice.long.name", "ALICE.LONG.NAME", false},
		{"alice", "\xff\xfe invalid utf8 x", false},
	} {
		err := ValidatePassword(tc.user, tc.pw)
		if (err == nil) != tc.ok {
			t.Errorf("ValidatePassword(%q, %q) = %v, want ok=%v", tc.user, tc.pw, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("error %v does not wrap ErrInvalid", err)
		}
	}
	for in, want := range map[string]string{
		"Alice": "alice", " bob@example.com ": "bob@example.com", "a.b_c-d": "a.b_c-d",
		"ab": "", strings.Repeat("a", 65): "", "with space": "", "ünï": "", "semi;colon": "",
	} {
		got, err := NormalizeUsername(in)
		if want == "" {
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("NormalizeUsername(%q) = %q, %v; want ErrInvalid", in, got, err)
			}
		} else if err != nil || got != want {
			t.Errorf("NormalizeUsername(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Users

func TestUserCreate(t *testing.T) {
	e := newUserEnv(t, testIterations)
	u, err := e.users.Create(WithActor(ctx, "api:bootstrap"), CreateUserInput{Username: " Alice ", Role: RoleViewer, Password: goodPassword})
	noErr(t, err)
	if u.Username != "alice" || u.DisplayName != "alice" || u.Role != RoleViewer || u.PasswordChangedAt.IsZero() {
		t.Fatalf("created user %+v", u)
	}
	if !strings.HasPrefix(u.PasswordHash, "pbkdf2-sha256$1000$") {
		t.Fatalf("hash %q", u.PasswordHash)
	}
	_, err = e.users.Create(ctx, CreateUserInput{Username: "ALICE", Role: RoleAdmin, Password: goodPassword})
	wantErr(t, err, ErrConflict)
	_, err = e.users.Create(ctx, CreateUserInput{Username: "bob", Role: "root", Password: goodPassword})
	wantErr(t, err, ErrInvalid)
	_, err = e.users.Create(ctx, CreateUserInput{Username: "bob", Role: RoleAdmin, Password: "short"})
	wantErr(t, err, ErrInvalid)
	_, err = e.users.Create(ctx, CreateUserInput{Username: "bob.the.builder", Role: RoleAdmin, Password: "Bob.The.Builder"})
	wantErr(t, err, ErrInvalid)
	ev := e.auditActions("user.created")
	if len(ev) != 1 || ev[0].Actor != "api:bootstrap" || ev[0].TargetID != u.ID || ev[0].TargetType != "user" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestCreateFirstAdminOnlyOnce(t *testing.T) {
	e := newUserEnv(t, testIterations)
	n, err := e.users.Count(ctx)
	if err != nil || n != 0 {
		t.Fatalf("Count = %d, %v", n, err)
	}
	u, err := e.users.CreateFirstAdmin(ctx, CreateUserInput{Username: "root", Role: RoleViewer, Password: goodPassword})
	noErr(t, err)
	if u.Role != RoleAdmin {
		t.Fatalf("first user role %q, want admin", u.Role)
	}
	_, err = e.users.CreateFirstAdmin(ctx, CreateUserInput{Username: "second", Password: goodPassword})
	wantErr(t, err, ErrConflict)
	if n, _ := e.users.Count(ctx); n != 1 {
		t.Fatalf("Count = %d after a refused second setup", n)
	}
}

func TestLastAdminProtection(t *testing.T) {
	e := newUserEnv(t, testIterations)
	admin := e.create("admin1", RoleAdmin)
	viewer := e.create("viewer1", RoleViewer)
	viewerRole, adminRole := RoleViewer, RoleAdmin
	yes := true

	// The only admin cannot be demoted, disabled or deleted (by anyone).
	_, err := e.users.Update(ctx, admin.ID, UpdateUserInput{Role: &viewerRole})
	wantErr(t, err, ErrConflict)
	_, err = e.users.Update(ctx, admin.ID, UpdateUserInput{Disabled: &yes})
	wantErr(t, err, ErrConflict)
	wantErr(t, e.users.Delete(ctx, admin.ID), ErrConflict)

	// A disabled admin does not count.
	admin2 := e.create("admin2", RoleAdmin)
	_, err = e.users.Update(ctx, admin2.ID, UpdateUserInput{Disabled: &yes})
	noErr(t, err)
	_, err = e.users.Update(ctx, admin.ID, UpdateUserInput{Role: &viewerRole})
	wantErr(t, err, ErrConflict)

	// With a second enabled admin, demotion works.
	_, err = e.users.Update(ctx, viewer.ID, UpdateUserInput{Role: &adminRole})
	noErr(t, err)
	got, err := e.users.Update(ctx, admin.ID, UpdateUserInput{Role: &viewerRole})
	noErr(t, err)
	if got.Role != RoleViewer {
		t.Fatalf("role %q", got.Role)
	}
	// Now viewer1 (admin) is the last enabled admin again.
	wantErr(t, e.users.Delete(ctx, viewer.ID), ErrConflict)

	// Nobody can disable or delete themselves.
	self := WithActor(ctx, UserActor(admin.ID))
	_, err = e.users.Update(self, admin.ID, UpdateUserInput{Disabled: &yes})
	wantErr(t, err, ErrConflict)
	wantErr(t, e.users.Delete(self, admin.ID), ErrConflict)
	// ...but can delete others.
	noErr(t, e.users.Delete(WithActor(ctx, UserActor(viewer.ID)), admin.ID))
	_, err = e.users.Get(ctx, admin.ID)
	wantErr(t, err, ErrNotFound)
}

func TestUpdateUserAudit(t *testing.T) {
	e := newUserEnv(t, testIterations)
	e.create("admin1", RoleAdmin)
	u := e.create("bob", RoleViewer)
	actx := WithActor(ctx, "user:someone")
	name := "Robert"
	yes, no := true, false
	_, err := e.users.Update(actx, u.ID, UpdateUserInput{DisplayName: &name})
	noErr(t, err)
	_, err = e.users.Update(actx, u.ID, UpdateUserInput{Disabled: &yes})
	noErr(t, err)
	_, err = e.users.Update(actx, u.ID, UpdateUserInput{Disabled: &no})
	noErr(t, err)
	for _, a := range []string{"user.updated", "user.disabled", "user.enabled"} {
		ev := e.auditActions(a)
		if len(ev) != 1 || ev[0].Actor != "user:someone" || ev[0].TargetID != u.ID {
			t.Errorf("%s audit: %+v", a, ev)
		}
	}
	bad := strings.Repeat("x", 201)
	_, err = e.users.Update(actx, u.ID, UpdateUserInput{DisplayName: &bad})
	wantErr(t, err, ErrInvalid)
}

// ---------------------------------------------------------------------------
// Authentication

func TestAuthenticate(t *testing.T) {
	e := newUserEnv(t, testIterations)
	u := e.create("alice", RoleAdmin)
	ipctx := WithClientIP(ctx, "198.51.100.7")

	got, err := e.users.Authenticate(ipctx, "ALICE", goodPassword)
	noErr(t, err)
	if got.ID != u.ID || got.LastLoginAt == nil || got.PasswordHash == "" {
		t.Fatalf("authenticated user %+v", got)
	}
	ev := e.auditActions("user.login")
	if len(ev) != 1 || ev[0].Actor != UserActor(u.ID) || ev[0].Details["ip"] != "198.51.100.7" {
		t.Fatalf("login audit %+v", ev)
	}

	_, errWrong := e.users.Authenticate(ipctx, "alice", "wrong password!")
	_, errUnknown := e.users.Authenticate(ipctx, "mallory", goodPassword)
	_, errInvalidName := e.users.Authenticate(ipctx, "x", goodPassword)
	for _, err := range []error{errWrong, errUnknown, errInvalidName} {
		if !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrLocked) {
			t.Fatalf("err %v", err)
		}
	}
	// Unknown and wrong-password failures are indistinguishable.
	if errWrong.Error() != errUnknown.Error() || errWrong.Error() != errInvalidName.Error() {
		t.Fatalf("error texts differ: %q / %q / %q", errWrong, errUnknown, errInvalidName)
	}
	failed := e.auditActions("user.login_failed")
	if len(failed) != 3 {
		t.Fatalf("login_failed events %+v", failed)
	}
	actors := map[string]bool{}
	for _, f := range failed {
		actors[f.Actor] = true
	}
	if !actors[UserActor(u.ID)] || !actors[ActorAnonymous] {
		t.Fatalf("failed-login actors %v", actors)
	}

	// Disabled users cannot sign in (generic error, not counted).
	e.create("admin2", RoleAdmin)
	yes := true
	_, err = e.users.Update(ctx, u.ID, UpdateUserInput{Disabled: &yes})
	noErr(t, err)
	_, err = e.users.Authenticate(ctx, "alice", goodPassword)
	if !errors.Is(err, ErrUnauthorized) || err.Error() != errUnknown.Error() {
		t.Fatalf("disabled: %v", err)
	}
}

// TestAuthenticateUnknownUserTiming checks that a sign-in for an unknown
// username does the same PBKDF2 work as one for an existing user (a dummy
// hash), so response times do not reveal which usernames exist.
func TestAuthenticateUnknownUserTiming(t *testing.T) {
	const iter = 60000
	e := newUserEnv(t, iter)
	alice := e.create("alice", RoleAdmin)
	measure := func(name string) time.Duration {
		best := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			start := time.Now()
			_, _ = e.users.Authenticate(ctx, name, "wrong password!")
			if d := time.Since(start); d < best {
				best = d
			}
			// Keep alice below the lockout threshold.
			e.store.mu.Lock()
			for _, u := range e.store.users {
				u.FailedAttempts, u.LockedUntil = 0, nil
			}
			e.store.mu.Unlock()
		}
		return best
	}
	_, _ = e.users.Authenticate(ctx, "warmup", "x") // builds the dummy hash
	known := measure("alice")
	unknown := measure("nobody")
	// One PBKDF2 at this cost takes milliseconds; skipping it would make
	// the unknown path orders of magnitude faster.
	if unknown < known/3 {
		t.Fatalf("unknown user took %v, existing user %v: the dummy hash is not computed", unknown, known)
	}
	base := time.Now()
	_, _ = VerifyPassword(alice.PasswordHash, "x")
	if one := time.Since(base); unknown < one/3 {
		t.Fatalf("unknown user took %v, one hash %v", unknown, one)
	}
}

func TestLockout(t *testing.T) {
	e := newUserEnv(t, testIterations)
	u := e.create("alice", RoleViewer)
	start := e.clock.Now()
	fail := func() error {
		_, err := e.users.Authenticate(ctx, "alice", "not the password")
		return err
	}
	for i := 1; i <= LockoutThreshold; i++ {
		err := fail()
		if !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrLocked) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// Locked for 15 minutes, even with the right password.
	_, err := e.users.Authenticate(ctx, "alice", goodPassword)
	var le *LockedError
	if !errors.As(err, &le) || !errors.Is(err, ErrUnauthorized) || !errors.Is(err, ErrLocked) {
		t.Fatalf("after %d failures: %v", LockoutThreshold, err)
	}
	if !le.Until.Equal(start.Add(15 * time.Minute)) {
		t.Fatalf("locked until %v, want +15m", le.Until)
	}
	if ev := e.auditActions("user.locked"); len(ev) != 1 || ev[0].Actor != UserActor(u.ID) {
		t.Fatalf("lock audit %+v", ev)
	}
	e.clock.Advance(14 * time.Minute)
	if err := fail(); !errors.As(err, &le) {
		t.Fatalf("still locked expected: %v", err)
	}
	// After the lock: each further failure doubles the lock.
	want := 30 * time.Minute
	for i := 0; i < 8; i++ {
		e.clock.Set(le.Until)
		if err := fail(); errors.Is(err, ErrLocked) {
			t.Fatalf("failure %d: locked too early: %v", i, err)
		}
		_, err := e.users.Authenticate(ctx, "alice", goodPassword)
		if !errors.As(err, &le) {
			t.Fatalf("failure %d: not locked: %v", i, err)
		}
		if d := le.Until.Sub(e.clock.Now()); d != want {
			t.Fatalf("failure %d: lock %v, want %v", i, d, want)
		}
		want *= 2
		if want > LockoutMax {
			want = LockoutMax
		}
	}
	if lockDuration(1000) != LockoutMax || lockDuration(LockoutThreshold-1) != 0 {
		t.Fatal("lockDuration bounds")
	}
	// Success after the lock resets the counter.
	e.clock.Set(le.Until)
	_, err = e.users.Authenticate(ctx, "alice", goodPassword)
	noErr(t, err)
	got, _ := e.users.Get(ctx, u.ID)
	if got.FailedAttempts != 0 || got.LockedUntil != nil {
		t.Fatalf("after success: %+v", got)
	}
	// An admin password reset also unlocks.
	for i := 0; i < LockoutThreshold; i++ {
		_ = fail()
	}
	noErr(t, e.users.SetPassword(ctx, u.ID, "a brand new password"))
	_, err = e.users.Authenticate(ctx, "alice", "a brand new password")
	noErr(t, err)
}

// ---------------------------------------------------------------------------
// Sessions

func TestSessionLifetimeAndIdle(t *testing.T) {
	e := newUserEnv(t, testIterations)
	u := e.create("alice", RoleAdmin)
	sess, token, err := e.users.CreateSession(ctx, u.ID, "203.0.113.9", "Mozilla/5.0")
	noErr(t, err)
	if sess.ID != HashSecret(token) || len(token) != 43 {
		t.Fatalf("session id must be SHA-256 of the 32-byte token: %+v %q", sess, token)
	}
	stored := e.store.sessions[sess.ID]
	if stored == nil || strings.Contains(stored.ID, token) || stored.IP != "203.0.113.9" {
		t.Fatalf("stored session %+v", stored)
	}
	if !sess.ExpiresAt.Equal(sess.CreatedAt.Add(12 * time.Hour)) {
		t.Fatalf("expires %v", sess.ExpiresAt)
	}
	vu, _, err := e.users.ValidateSession(ctx, token)
	noErr(t, err)
	if vu.ID != u.ID {
		t.Fatal("wrong user")
	}
	// Sliding idle timeout: activity every 1h59m keeps it alive...
	for i := 0; i < 5; i++ {
		e.clock.Advance(time.Hour + 59*time.Minute)
		_, _, err = e.users.ValidateSession(ctx, token)
		noErr(t, err)
	}
	// ...until the 12h absolute lifetime (now 9h55m).
	e.clock.Advance(time.Hour + 59*time.Minute) // 11h54m
	_, _, err = e.users.ValidateSession(ctx, token)
	noErr(t, err)
	e.clock.Advance(6 * time.Minute) // 12h00m
	_, _, err = e.users.ValidateSession(ctx, token)
	wantErr(t, err, ErrUnauthorized)
	if _, ok := e.store.sessions[sess.ID]; ok {
		t.Fatal("expired session not deleted")
	}

	// Idle timeout: 2h without activity ends the session.
	_, token2, err := e.users.CreateSession(ctx, u.ID, "", "")
	noErr(t, err)
	e.clock.Advance(2 * time.Hour)
	_, _, err = e.users.ValidateSession(ctx, token2)
	wantErr(t, err, ErrUnauthorized)

	// Unknown / empty tokens.
	_, _, err = e.users.ValidateSession(ctx, "")
	wantErr(t, err, ErrUnauthorized)
	_, _, err = e.users.ValidateSession(ctx, RandomSecret())
	wantErr(t, err, ErrUnauthorized)
}

func TestSessionRevocation(t *testing.T) {
	e := newUserEnv(t, testIterations)
	e.create("admin0", RoleAdmin)
	u := e.create("alice", RoleAdmin)
	newSession := func() string {
		_, tok, err := e.users.CreateSession(ctx, u.ID, "", "")
		noErr(t, err)
		return tok
	}
	valid := func(tok string) bool {
		_, _, err := e.users.ValidateSession(ctx, tok)
		return err == nil
	}

	// Sign-out.
	a := newSession()
	noErr(t, e.users.RevokeSession(ctx, a))
	if valid(a) {
		t.Fatal("revoked session still valid")
	}
	wantErr(t, e.users.RevokeSession(ctx, a), ErrNotFound)
	if ev := e.auditActions("user.logout"); len(ev) != 1 || ev[0].Actor != UserActor(u.ID) {
		t.Fatalf("logout audit %+v", ev)
	}

	// Own password change revokes every session.
	a, b := newSession(), newSession()
	err := e.users.ChangePassword(ctx, u.ID, "wrong current pw", "another good password")
	wantErr(t, err, ErrInvalid)
	if !valid(a) || !valid(b) {
		t.Fatal("failed change revoked sessions")
	}
	noErr(t, e.users.ChangePassword(ctx, u.ID, goodPassword, "another good password"))
	if valid(a) || valid(b) || e.store.sessionCount(u.ID) != 0 {
		t.Fatal("sessions survive a password change")
	}
	if ev := e.auditActions("user.password_changed"); len(ev) != 1 || ev[0].Actor != UserActor(u.ID) {
		t.Fatalf("password_changed audit %+v", ev)
	}
	_, err = e.users.Authenticate(ctx, "alice", "another good password")
	noErr(t, err)
	wantErr(t, e.users.ChangePassword(ctx, u.ID, "another good password", "short"), ErrInvalid)

	// Admin reset revokes too.
	a = newSession()
	noErr(t, e.users.SetPassword(ctx, u.ID, "reset by the admin"))
	if valid(a) {
		t.Fatal("session survives a password reset")
	}

	// Disabling revokes, and disabled users cannot get sessions.
	a = newSession()
	yes := true
	_, err = e.users.Update(ctx, u.ID, UpdateUserInput{Disabled: &yes})
	noErr(t, err)
	if valid(a) || e.store.sessionCount(u.ID) != 0 {
		t.Fatal("session survives disabling")
	}
	_, _, err = e.users.CreateSession(ctx, u.ID, "", "")
	wantErr(t, err, ErrUnauthorized)

	// Deleting removes sessions.
	no := false
	_, err = e.users.Update(ctx, u.ID, UpdateUserInput{Disabled: &no})
	noErr(t, err)
	a = newSession()
	noErr(t, e.users.Delete(ctx, u.ID))
	if valid(a) {
		t.Fatal("session survives deletion")
	}
}

func TestSweepPurgesSessions(t *testing.T) {
	e := newUserEnv(t, testIterations)
	u := e.create("alice", RoleAdmin)
	_, old, err := e.users.CreateSession(ctx, u.ID, "", "")
	noErr(t, err)
	e.clock.Advance(90 * time.Minute)
	_, fresh, err := e.users.CreateSession(ctx, u.ID, "", "")
	noErr(t, err)
	e.clock.Advance(31 * time.Minute) // old idle 2h01m, fresh 31m
	noErr(t, e.svc.Sweep(ctx, e.clock.Now()))
	if _, ok := e.store.sessions[HashSecret(old)]; ok {
		t.Fatal("idle session not purged")
	}
	if _, ok := e.store.sessions[HashSecret(fresh)]; !ok {
		t.Fatal("live session purged")
	}
}
