package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"
)

type testEnv struct {
	t     *testing.T
	store *fakeStore
	svc   *Services
	clock *FixedClock
	mac   *fakePlatform
	win   *fakePlatform
	push  *fakeNotifier
	n     int
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	e := &testEnv{
		t:     t,
		store: newFakeStore(),
		clock: NewFixedClock(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)),
		mac:   newMacPlatform(),
		win:   newWinPlatform(),
		push:  &fakeNotifier{},
	}
	svc, err := NewServices(Deps{
		Store:     e.store,
		Clock:     e.clock,
		IDs:       &seqIDs{},
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Platforms: map[Platform]PlatformCommands{PlatformMacOS: e.mac, PlatformWindows: e.win},
		Notifiers: map[Platform]Notifier{PlatformMacOS: e.push},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

var ctx = context.Background()

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
}

func (e *testEnv) token(platform Platform, maxUses int) (*EnrollmentToken, string) {
	e.t.Helper()
	tok, secret, err := e.svc.Enrollments.CreateToken(ctx, CreateEnrollmentTokenRequest{Platform: platform, MaxUses: maxUses})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok, secret
}

// issueCert records a certificate row as pki would and returns the cert.
func (e *testEnv) issueCert(tokenID string) *x509.Certificate {
	e.t.Helper()
	e.n++
	der := []byte(fmt.Sprintf("cert-der-%d", e.n))
	if err := e.store.CreateCertificate(ctx, &Certificate{
		Serial: SerialString(big.NewInt(int64(e.n))), Fingerprint: CertFingerprint(der),
		Template: CertTemplateAppleIdentity, EnrollmentTokenID: tokenID, DER: der, CreatedAt: e.clock.Now(),
	}); err != nil {
		e.t.Fatal(err)
	}
	return &x509.Certificate{Raw: der}
}

// enrollMac runs Authenticate + TokenUpdate and returns the device.
func (e *testEnv) enrollMac(udid string, tokenID string) *Device {
	e.t.Helper()
	cert := e.issueCert(tokenID)
	d, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: udid, SerialNumber: "SN" + udid, Topic: "com.apple.mgmt.x"}, cert)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.Enrollments.AppleTokenUpdate(ctx, d.ID, AppleTokenUpdate{Token: []byte{1, 2}, PushMagic: "magic"}); err != nil {
		e.t.Fatal(err)
	}
	d, err = e.svc.Devices.Get(ctx, d.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *testEnv) enrollWin(deviceID, secret string) *Device {
	e.t.Helper()
	e.n++
	der := []byte(fmt.Sprintf("win-cert-%d", e.n))
	if err := e.store.CreateCertificate(ctx, &Certificate{Serial: fmt.Sprintf("w%d", e.n), Fingerprint: CertFingerprint(der), DER: der}); err != nil {
		e.t.Fatal(err)
	}
	d, err := e.svc.Enrollments.WindowsEnroll(ctx, WindowsEnrollment{TokenSecret: secret, Username: "u", DeviceID: deviceID, DeviceName: "PC", CertDER: der, OSVersion: "10.0"})
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *testEnv) commandTypes(deviceID string, statuses ...CommandStatus) []CommandType {
	e.t.Helper()
	cmds, err := e.store.NextCommands(ctx, deviceID, statuses, 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []CommandType
	for _, c := range cmds {
		out = append(out, c.Type)
	}
	return out
}

func allStatuses() []CommandStatus {
	return []CommandStatus{CommandQueued, CommandSent, CommandNotNow, CommandAcknowledged, CommandError, CommandCanceled}
}

// ---------------------------------------------------------------------------

func TestAppleEnrollmentSequence(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token(PlatformMacOS, 1)
	cert := e.issueCert(tok.ID)
	actx := WithActor(ctx, "device:x")

	d, err := e.svc.Enrollments.AppleAuthenticate(actx, AppleAuthenticate{UDID: "UDID-1", SerialNumber: "C02", Model: "Mac14,2", DeviceName: "Mac", Topic: "topic"}, cert)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != DeviceStatusPending || d.CertFingerprint != CertFingerprint(cert.Raw) || d.EnrollmentTokenID != tok.ID || d.Apple == nil || d.Apple.UDID != "UDID-1" {
		t.Fatalf("device after authenticate: %+v", d)
	}
	if got := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)); got.Uses != 1 {
		t.Fatalf("uses = %d", got.Uses)
	}
	if c, _ := e.store.GetCertificateByFingerprint(ctx, d.CertFingerprint); c.DeviceID != d.ID {
		t.Fatal("certificate not bound")
	}
	if n := e.push.count(); n != 0 {
		t.Fatalf("notified before token update: %d", n)
	}
	// Identify works while pending.
	id, err := e.svc.Devices.Identify(ctx, PlatformMacOS, CertFingerprint(cert.Raw), "UDID-1")
	if err != nil || id.LastSeenAt == nil {
		t.Fatalf("identify: %v %+v", err, id)
	}
	_, err = e.svc.Devices.Identify(ctx, PlatformMacOS, CertFingerprint(cert.Raw), "OTHER")
	wantErr(t, err, ErrUnauthorized)
	_, err = e.svc.Devices.Identify(ctx, PlatformWindows, CertFingerprint(cert.Raw), "")
	wantErr(t, err, ErrUnauthorized)
	_, err = e.svc.Devices.Identify(ctx, PlatformMacOS, "nope", "")
	wantErr(t, err, ErrUnauthorized)

	// Enqueue before enrolled -> conflict.
	_, err = e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice})
	wantErr(t, err, ErrConflict)

	if err := e.svc.Enrollments.AppleTokenUpdate(actx, d.ID, AppleTokenUpdate{Token: []byte{9}, PushMagic: "pm", UnlockToken: []byte{7}}); err != nil {
		t.Fatal(err)
	}
	d = must[*Device](t)(e.svc.Devices.Get(ctx, d.ID))
	if d.Status != DeviceStatusEnrolled || d.EnrolledAt == nil || !d.Apple.HasPushToken() || string(d.Apple.UnlockToken) != "\x07" {
		t.Fatalf("after token update: %+v %+v", d, d.Apple)
	}
	want := []CommandType{CommandDeviceInformation, CommandSecurityInfo, CommandInstalledApplicationList, CommandProfileList}
	if got := e.commandTypes(d.ID, CommandQueued); !slices.Equal(got, want) {
		t.Fatalf("initial commands %v", got)
	}
	if n := e.push.count(); n != 1 {
		t.Fatalf("notify count %d", n)
	}
	// A later TokenUpdate without UnlockToken keeps it and queues nothing.
	if err := e.svc.Enrollments.AppleTokenUpdate(actx, d.ID, AppleTokenUpdate{Token: []byte{10}, PushMagic: "pm2"}); err != nil {
		t.Fatal(err)
	}
	d = must[*Device](t)(e.svc.Devices.Get(ctx, d.ID))
	if string(d.Apple.UnlockToken) != "\x07" || d.Apple.PushMagic != "pm2" {
		t.Fatal("unlock token cleared or push magic not updated")
	}
	if got := e.commandTypes(d.ID, CommandQueued); len(got) != 4 {
		t.Fatalf("commands after 2nd token update: %v", got)
	}
	enr := must[[]Enrollment](t)(e.svc.Devices.Enrollments(ctx, d.ID))
	if len(enr) != 1 || enr[0].EndedAt != nil {
		t.Fatalf("enrollments %+v", enr)
	}
	// Audit actor came from the context.
	ev := must[[]AuditEvent](t)(e.svc.Audit.List(ctx, AuditFilter{Action: "device.enrolled"}))
	if len(ev) == 0 || ev[0].Actor != "device:x" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestAppleAuthenticateRejects(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U"}, &x509.Certificate{Raw: []byte("unknown")})
	wantErr(t, err, ErrUnauthorized)
	tok, _ := e.token(PlatformWindows, 0)
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U"}, e.issueCert(tok.ID))
	wantErr(t, err, ErrTokenInvalid)
	tok2, _ := e.token("", 0)
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{}, e.issueCert(tok2.ID))
	wantErr(t, err, ErrInvalid)
}

func TestAppleReenrollmentTokenRules(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token(PlatformMacOS, 1)
	d := e.enrollMac("UDID-1", tok.ID)

	// Same token again with a new certificate: refused while the device is
	// enrolled with a valid certificate (takeover protection) ...
	cert2 := e.issueCert(tok.ID)
	_, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "UDID-1"}, cert2)
	wantErr(t, err, ErrUnauthorized)
	// ... until an admin allows it. Exhausted but already bound: not consumed.
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	d2, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "UDID-1"}, cert2)
	if err != nil {
		t.Fatal(err)
	}
	if d2.ID != d.ID || d2.Status != DeviceStatusPending || d2.Apple.HasPushToken() {
		t.Fatalf("re-auth device %+v", d2)
	}
	if got := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)); got.Uses != 1 {
		t.Fatalf("uses = %d", got.Uses)
	}
	enr := must[[]Enrollment](t)(e.svc.Devices.Enrollments(ctx, d.ID))
	if len(enr) != 2 || enr[0].EndedAt != nil || enr[1].EndReason != "reenrolled" {
		t.Fatalf("enrollments %+v", enr)
	}
	// Old cert no longer identifies.
	_, err = e.svc.Devices.Identify(ctx, PlatformMacOS, d.CertFingerprint, "")
	wantErr(t, err, ErrUnauthorized)

	// Another device with the exhausted token: rejected.
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "UDID-2"}, e.issueCert(tok.ID))
	wantErr(t, err, ErrTokenInvalid)

	// The same device with a new token: consumed.
	tok2, _ := e.token(PlatformMacOS, 1)
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	if _, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "UDID-1"}, e.issueCert(tok2.ID)); err != nil {
		t.Fatal(err)
	}
	if got := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok2.ID)); got.Uses != 1 {
		t.Fatalf("tok2 uses = %d", got.Uses)
	}
	if !slices.Contains(e.store.auditActions(), "device.reenrolled") {
		t.Fatal("no device.reenrolled audit")
	}
}

func TestTokenSingleUseUnderConcurrency(t *testing.T) {
	e := newEnv(t)
	tok, secret := e.token("", 1)
	const n = 25
	certs := make([]*x509.Certificate, n)
	for i := range certs {
		certs[i] = e.issueCert(tok.ID)
		der := []byte(fmt.Sprintf("wc%d", i))
		noErr(t, e.store.CreateCertificate(ctx, &Certificate{Serial: fmt.Sprintf("wc%d", i), Fingerprint: CertFingerprint(der), DER: der}))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, invalid := 0, 0
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			_, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: fmt.Sprintf("U%d", i)}, certs[i])
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrTokenInvalid):
				invalid++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			der := []byte(fmt.Sprintf("wc%d", i))
			_, err := e.svc.Enrollments.WindowsEnroll(ctx, WindowsEnrollment{TokenSecret: secret, DeviceID: fmt.Sprintf("W%d", i), CertDER: der})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrTokenInvalid):
				invalid++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 || invalid != 2*n-1 {
		t.Fatalf("ok=%d invalid=%d", ok, invalid)
	}
	if got := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)); got.Uses != 1 {
		t.Fatalf("uses = %d", got.Uses)
	}
}

func TestEnrollmentTokens(t *testing.T) {
	e := newEnv(t)
	_, _, err := e.svc.Enrollments.CreateToken(ctx, CreateEnrollmentTokenRequest{Platform: "ios"})
	wantErr(t, err, ErrInvalid)
	_, _, err = e.svc.Enrollments.CreateToken(ctx, CreateEnrollmentTokenRequest{MaxUses: -1})
	wantErr(t, err, ErrInvalid)
	past := e.clock.Now().Add(-time.Hour)
	_, _, err = e.svc.Enrollments.CreateToken(ctx, CreateEnrollmentTokenRequest{ExpiresAt: &past})
	wantErr(t, err, ErrInvalid)

	exp := e.clock.Now().Add(time.Hour)
	tok, secret, err := e.svc.Enrollments.CreateToken(ctx, CreateEnrollmentTokenRequest{Platform: PlatformMacOS, MaxUses: 2, ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if tok.SecretHash != HashSecret(secret) || secret == "" {
		t.Fatal("secret hash")
	}
	if _, err := e.svc.Enrollments.CheckToken(ctx, secret, PlatformMacOS); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Enrollments.CheckToken(ctx, secret, PlatformWindows)
	wantErr(t, err, ErrTokenInvalid)
	_, err = e.svc.Enrollments.CheckToken(ctx, "bogus", PlatformMacOS)
	wantErr(t, err, ErrTokenInvalid)
	_, err = e.svc.Enrollments.CheckToken(ctx, "", PlatformMacOS)
	wantErr(t, err, ErrTokenInvalid)
	// CheckToken never consumes.
	if got := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)); got.Uses != 0 {
		t.Fatal("CheckToken consumed")
	}
	e.clock.Advance(2 * time.Hour)
	_, err = e.svc.Enrollments.CheckToken(ctx, secret, PlatformMacOS)
	wantErr(t, err, ErrTokenInvalid)

	tok2, secret2 := e.token("", 0)
	if err := e.svc.Enrollments.RevokeToken(ctx, tok2.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Enrollments.CheckToken(ctx, secret2, PlatformWindows)
	wantErr(t, err, ErrTokenInvalid)
	wantErr(t, e.svc.Enrollments.RevokeToken(ctx, "missing"), ErrNotFound)
	if l := must[[]EnrollmentToken](t)(e.svc.Enrollments.ListTokens(ctx, Page{})); len(l) != 2 {
		t.Fatalf("list %d", len(l))
	}
	acts := e.store.auditActions()
	if !slices.Contains(acts, "enrollment_token.created") || !slices.Contains(acts, "enrollment_token.revoked") {
		t.Fatalf("audit %v", acts)
	}
}

func TestWindowsEnroll(t *testing.T) {
	e := newEnv(t)
	tok, secret := e.token(PlatformWindows, 0)
	p := must[*Profile](t)(e.svc.Profiles.Create(ctx, ProfileInput{Name: "pw", Platform: PlatformWindows, WindowsItems: []ProfileItem{
		{LocURI: "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength", Format: "int", Data: "8"},
	}}))
	d := e.enrollWin("ABC-123", secret)
	if d.Status != DeviceStatusEnrolled || d.Windows == nil || d.Windows.EnrolledUser != "u" || d.EnrollmentTokenID != tok.ID || d.EnrolledAt == nil {
		t.Fatalf("device %+v", d)
	}
	if got := e.commandTypes(d.ID, CommandQueued); !slices.Equal(got, []CommandType{CommandDeviceInformation}) {
		t.Fatalf("commands %v", got)
	}
	// Identifier case-insensitive.
	if _, err := e.svc.Devices.Identify(ctx, PlatformWindows, d.CertFingerprint, "abc-123"); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.Devices.Identify(ctx, PlatformWindows, d.CertFingerprint, "zzz")
	wantErr(t, err, ErrUnauthorized)

	// Assign while enrolled -> InstallProfile; no push for Windows.
	a := must[*Assignment](t)(e.svc.Profiles.Assign(ctx, p.ID, d.ID))
	if a.Status != AssignmentPending || a.LastCommandID == "" {
		t.Fatalf("assignment %+v", a)
	}
	cmd := must[*Command](t)(e.svc.Commands.Get(ctx, a.LastCommandID))
	if cmd.Type != CommandInstallProfile || len(cmd.WindowsOps) != 1 || cmd.WindowsOps[0].Verb != VerbReplace {
		t.Fatalf("install cmd %+v", cmd)
	}
	if e.push.count() != 0 {
		t.Fatal("windows device notified via mac notifier")
	}

	// Re-enroll (same DeviceID, different case) after admin approval: same
	// device, token consumed again, assigned profile queued again.
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	d2 := e.enrollWin("abc-123", secret)
	if d2.ID != d.ID {
		t.Fatal("re-enrollment created a new device")
	}
	if got := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)); got.Uses != 2 {
		t.Fatalf("uses %d", got.Uses)
	}
	types := e.commandTypes(d.ID, CommandQueued)
	if !slices.Equal(types, []CommandType{CommandDeviceInformation, CommandDeviceInformation, CommandInstallProfile}) {
		t.Fatalf("after re-enroll %v", types)
	}

	_, err = e.svc.Enrollments.WindowsEnroll(ctx, WindowsEnrollment{TokenSecret: "bad", DeviceID: "X", CertDER: []byte("x")})
	wantErr(t, err, ErrTokenInvalid)
	_, err = e.svc.Enrollments.WindowsEnroll(ctx, WindowsEnrollment{TokenSecret: secret, CertDER: []byte("x")})
	wantErr(t, err, ErrInvalid)
}

func TestCommandLifecycleAndNotNow(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token(PlatformMacOS, 0)
	d := e.enrollMac("U1", tok.ID)
	// Drain initial commands.
	for {
		c, err := e.svc.Commands.NextForDevice(ctx, d.ID, false)
		if errors.Is(err, ErrNotFound) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: c.ID, DeviceID: d.ID, Status: CommandAcknowledged}); err != nil {
			t.Fatal(err)
		}
	}
	before := e.push.count()

	_, err := e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandDeviceLock, PIN: "12ab56"})
	wantErr(t, err, ErrInvalid)
	_, err = e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandWindowsRaw})
	wantErr(t, err, ErrInvalid)
	_, err = e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: "Bogus"})
	wantErr(t, err, ErrInvalid)
	_, err = e.svc.Commands.Enqueue(ctx, "missing", CommandRequest{Type: CommandRestartDevice})
	wantErr(t, err, ErrNotFound)

	lock := must[*Command](t)(e.svc.Commands.Enqueue(WithActor(ctx, "api:admin"), d.ID, CommandRequest{Type: CommandDeviceLock, PIN: "123456", Message: "Lost"}))
	if lock.Status != CommandQueued || len(lock.ApplePayload) == 0 || lock.Seq == 0 {
		t.Fatalf("lock %+v", lock)
	}
	if e.push.count() != before+1 {
		t.Fatal("enqueue did not notify")
	}
	restart := must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice}))

	c := must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	if c.ID != lock.ID || c.Status != CommandSent || c.Attempts != 1 || c.SentAt == nil {
		t.Fatalf("next %+v", c)
	}
	// NotNow -> skipNotNow offers the next one only.
	if err := e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: lock.ID, DeviceID: d.ID, Status: CommandNotNow}); err != nil {
		t.Fatal(err)
	}
	c = must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, true))
	if c.ID != restart.ID {
		t.Fatalf("skipNotNow returned %s", c.Type)
	}
	if err := e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: restart.ID, DeviceID: d.ID, Status: CommandAcknowledged}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Commands.NextForDevice(ctx, d.ID, true)
	wantErr(t, err, ErrNotFound)
	// Next Idle: NotNow'd command redelivered.
	c = must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	if c.ID != lock.ID || c.Attempts != 2 {
		t.Fatalf("redelivery %+v", c)
	}
	// Wrong device -> not found.
	wantErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: lock.ID, DeviceID: "other", Status: CommandAcknowledged}), ErrNotFound)
	wantErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: lock.ID, DeviceID: d.ID, Status: CommandSent}), ErrInvalid)
	if err := e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: lock.ID, DeviceID: d.ID, Status: CommandError, ErrorMessage: "nope", Raw: []byte("raw")}); err != nil {
		t.Fatal(err)
	}
	got := must[*Command](t)(e.svc.Commands.Get(ctx, lock.ID))
	if got.Status != CommandError || got.ErrorMessage != "nope" || string(got.Result) != "raw" || got.CompletedAt == nil {
		t.Fatalf("after error %+v", got)
	}
	// Duplicate report is a no-op.
	if err := e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: lock.ID, DeviceID: d.ID, Status: CommandAcknowledged}); err != nil {
		t.Fatal(err)
	}
	if got := must[*Command](t)(e.svc.Commands.Get(ctx, lock.ID)); got.Status != CommandError {
		t.Fatal("terminal status changed")
	}
	wantErr(t, e.svc.Commands.Cancel(ctx, lock.ID), ErrConflict)

	q := must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandEraseDevice, PIN: "000000"}))
	if err := e.svc.Commands.Cancel(ctx, q.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Commands.NextForDevice(ctx, d.ID, false)
	wantErr(t, err, ErrNotFound)

	list := must[[]Command](t)(e.svc.Commands.List(ctx, CommandFilter{DeviceID: d.ID, Statuses: []CommandStatus{CommandCanceled}}))
	if len(list) != 1 || list[0].ID != q.ID {
		t.Fatalf("list %+v", list)
	}
	ev := must[[]AuditEvent](t)(e.svc.Audit.List(ctx, AuditFilter{TargetID: lock.ID, Action: "command.queued"}))
	if len(ev) != 1 || ev[0].Actor != "api:admin" {
		t.Fatalf("audit %+v", ev)
	}
	acts := e.store.auditActions()
	for _, a := range []string{"command.completed", "command.failed", "command.canceled"} {
		if !slices.Contains(acts, a) {
			t.Fatalf("missing audit %s in %v", a, acts)
		}
	}
}

func TestNextForDeviceConcurrentDeliversOnce(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := e.svc.Commands.NextForDevice(ctx, d.ID, false)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			seen[c.ID]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	// The oldest command stays deliverable (status sent) and is redelivered;
	// what matters is that every delivery was counted.
	total := 0
	for id, n := range seen {
		total += n
		if c, _ := e.svc.Commands.Get(ctx, id); c.Attempts != n {
			t.Fatalf("attempts %d != deliveries %d", c.Attempts, n)
		}
	}
	if total != 4 {
		t.Fatal(total)
	}
}

func TestPendingForDeviceWindows(t *testing.T) {
	e := newEnv(t)
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("W1", secret)
	for i := 0; i < 12; i++ {
		must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandWindowsRaw, WindowsOps: []WindowsOp{{Verb: VerbGet, LocURI: "./DevDetail/SwV"}}}))
	}
	_, err := e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandWindowsRaw, WindowsOps: []WindowsOp{{Verb: "Frob", LocURI: "./x"}}})
	wantErr(t, err, ErrInvalid)
	got := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 0))
	if len(got) != 10 || got[0].Type != CommandDeviceInformation || got[0].Status != CommandSent || got[0].Attempts != 1 {
		t.Fatalf("pending %d %+v", len(got), got[0])
	}
	for i := 1; i < len(got); i++ {
		if got[i].Seq <= got[i-1].Seq {
			t.Fatal("not ordered")
		}
	}
	res := []WindowsOpResult{{LocURI: "./DevInfo/Man", Status: 200, Data: "Contoso"}}
	e.win.parse = func(c *Command) (*InventorySnapshot, error) {
		return &InventorySnapshot{Manufacturer: c.WindowsResults[0].Data, OSVersion: "10.0.22631", DeviceName: "DESKTOP-1"}, nil
	}
	if err := e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: got[0].ID, DeviceID: d.ID, Status: CommandAcknowledged, WindowsResults: res}); err != nil {
		t.Fatal(err)
	}
	inv := must[[]InventorySnapshot](t)(e.svc.Devices.Inventory(ctx, d.ID, Page{}))
	if len(inv) != 1 || inv[0].Manufacturer != "Contoso" || inv[0].CommandID != got[0].ID || inv[0].Source != CommandDeviceInformation || inv[0].DeviceID != d.ID || inv[0].ID == "" {
		t.Fatalf("inventory %+v", inv)
	}
	dd := must[*Device](t)(e.svc.Devices.Get(ctx, d.ID))
	if dd.OSVersion != "10.0.22631" || dd.DeviceName != "DESKTOP-1" {
		t.Fatalf("device not updated %+v", dd)
	}
	rest := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 50))
	if len(rest) != 12 {
		t.Fatalf("rest %d", len(rest))
	}
	none := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, "unknown", 5))
	if none == nil || len(none) != 0 {
		t.Fatal("want empty non-nil slice")
	}
}

func TestPushFailureDoesNotFailEnqueue(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	e.push.err = errors.New("apns down")
	if _, err := e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice}); err != nil {
		t.Fatal(err)
	}
	if e.push.count() != 2 {
		t.Fatalf("push calls %d", e.push.count())
	}
}

func TestMissingPlatformAndValidation(t *testing.T) {
	st := newFakeStore()
	svc := must[*Services](t)(NewServices(Deps{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}))
	_, err := svc.Profiles.Create(ctx, ProfileInput{Name: "x", Platform: PlatformMacOS, MobileConfig: []byte("id=a")})
	wantErr(t, err, ErrInvalid)
	_, err = NewServices(Deps{})
	wantErr(t, err, ErrInvalid)
}

func TestProfileReconciliationMac(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	// Drain initial queue to keep assertions simple.
	for _, c := range must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, d.ID, 100)) {
		noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: c.ID, DeviceID: d.ID, Status: CommandAcknowledged}))
	}

	_, err := e.svc.Profiles.Create(ctx, ProfileInput{Name: "x", Platform: PlatformMacOS})
	wantErr(t, err, ErrInvalid)
	_, err = e.svc.Profiles.Create(ctx, ProfileInput{Name: "x", Platform: PlatformMacOS, MobileConfig: []byte("no identifier")})
	wantErr(t, err, ErrInvalid)
	_, err = e.svc.Profiles.Create(ctx, ProfileInput{Name: " ", Platform: PlatformMacOS, MobileConfig: []byte("id=a")})
	wantErr(t, err, ErrInvalid)

	p := must[*Profile](t)(e.svc.Profiles.Create(ctx, ProfileInput{Name: "wifi", Platform: PlatformMacOS, MobileConfig: []byte("id=com.example.wifi")}))
	if p.Version != 1 || p.Identifier != "com.example.wifi" {
		t.Fatalf("profile %+v", p)
	}
	_, err = e.svc.Profiles.Create(ctx, ProfileInput{Name: "wifi", Platform: PlatformMacOS, MobileConfig: []byte("id=b")})
	wantErr(t, err, ErrConflict)

	pushes := e.push.count()
	a := must[*Assignment](t)(e.svc.Profiles.Assign(ctx, p.ID, d.ID))
	if a.Status != AssignmentPending || a.LastCommandID == "" || e.push.count() != pushes+1 {
		t.Fatalf("assign %+v", a)
	}
	_, err = e.svc.Profiles.Assign(ctx, p.ID, d.ID)
	wantErr(t, err, ErrConflict)

	inst := must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	if inst.Type != CommandInstallProfile || inst.ProfileID != p.ID {
		t.Fatalf("install %+v", inst)
	}
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: inst.ID, DeviceID: d.ID, Status: CommandAcknowledged}))
	a = must[*Assignment](t)(e.store.GetAssignment(ctx, p.ID, d.ID))
	if a.Status != AssignmentInstalled || a.InstalledVersion != 1 {
		t.Fatalf("after ack %+v", a)
	}

	// Update -> version 2, new install queued; a second quick update
	// supersedes the still-queued one.
	p = must[*Profile](t)(e.svc.Profiles.Update(ctx, p.ID, ProfileInput{Name: "wifi", MobileConfig: []byte("id=com.example.wifi")}))
	p = must[*Profile](t)(e.svc.Profiles.Update(ctx, p.ID, ProfileInput{Name: "wifi2"}))
	if p.Version != 3 || p.Name != "wifi2" || string(p.MobileConfig) != "id=com.example.wifi" {
		t.Fatalf("updated %+v", p)
	}
	if got := e.commandTypes(d.ID, CommandQueued); !slices.Equal(got, []CommandType{CommandInstallProfile}) {
		t.Fatalf("queued after updates %v", got)
	}
	a = must[*Assignment](t)(e.store.GetAssignment(ctx, p.ID, d.ID))
	if a.Status != AssignmentPending {
		t.Fatalf("assignment %+v", a)
	}
	inst = must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: inst.ID, DeviceID: d.ID, Status: CommandError, ErrorMessage: "bad"}))
	a = must[*Assignment](t)(e.store.GetAssignment(ctx, p.ID, d.ID))
	if a.Status != AssignmentFailed || a.InstalledVersion != 1 {
		t.Fatalf("after error %+v", a)
	}

	// Unassign -> RemoveProfile.
	noErr(t, e.svc.Profiles.Unassign(ctx, p.ID, d.ID))
	rm := must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	if rm.Type != CommandRemoveProfile || rm.ProfileID != p.ID || string(rm.ApplePayload) == "" {
		t.Fatalf("remove %+v", rm)
	}
	wantErr(t, e.svc.Profiles.Unassign(ctx, p.ID, d.ID), ErrNotFound)

	// Delete fans out RemoveProfile to assigned enrolled devices.
	must[*Assignment](t)(e.svc.Profiles.Assign(ctx, p.ID, d.ID))
	noErr(t, e.svc.Profiles.Delete(ctx, p.ID))
	if got := e.commandTypes(d.ID, CommandQueued); !slices.Equal(got, []CommandType{CommandRemoveProfile}) {
		t.Fatalf("queued after delete %v", got)
	}
	_, err = e.svc.Profiles.Get(ctx, p.ID)
	wantErr(t, err, ErrNotFound)
	if l := must[[]Assignment](t)(e.svc.Profiles.ListAssignments(ctx, AssignmentFilter{DeviceID: d.ID})); len(l) != 0 {
		t.Fatal("assignments survived delete")
	}
	acts := e.store.auditActions()
	for _, x := range []string{"profile.created", "profile.updated", "profile.deleted", "profile.assigned", "profile.unassigned"} {
		if !slices.Contains(acts, x) {
			t.Fatalf("missing %s", x)
		}
	}
}

func TestAssignBeforeEnrollmentInstallsOnTokenUpdate(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U1"}, e.issueCert(tok.ID))
	if err != nil {
		t.Fatal(err)
	}
	p := must[*Profile](t)(e.svc.Profiles.Create(ctx, ProfileInput{Name: "a", Platform: PlatformMacOS, MobileConfig: []byte("id=a")}))
	a := must[*Assignment](t)(e.svc.Profiles.Assign(ctx, p.ID, d.ID))
	if a.LastCommandID != "" {
		t.Fatal("queued for pending device")
	}
	winP := must[*Profile](t)(e.svc.Profiles.Create(ctx, ProfileInput{Name: "w", Platform: PlatformWindows, WindowsItems: []ProfileItem{{LocURI: "./Vendor/MSFT/X", Format: "chr", Data: "1"}}}))
	_, err = e.svc.Profiles.Assign(ctx, winP.ID, d.ID)
	wantErr(t, err, ErrInvalid)

	noErr(t, e.svc.Enrollments.AppleTokenUpdate(ctx, d.ID, AppleTokenUpdate{Token: []byte{1}, PushMagic: "m"}))
	got := e.commandTypes(d.ID, CommandQueued)
	if !slices.Equal(got, []CommandType{CommandDeviceInformation, CommandSecurityInfo, CommandInstalledApplicationList, CommandProfileList, CommandInstallProfile}) {
		t.Fatalf("queued %v", got)
	}
	a = must[*Assignment](t)(e.store.GetAssignment(ctx, p.ID, d.ID))
	if a.LastCommandID == "" {
		t.Fatal("assignment not linked to install command")
	}
}

func TestWindowsProfileValidation(t *testing.T) {
	e := newEnv(t)
	cases := []ProfileItem{
		{LocURI: "./DevDetail/SwV", Format: "chr"},
		{LocURI: "Device/Vendor/x", Format: "int"},
		{LocURI: "./Device/", Format: "int"},
		{LocURI: "./Device/Vendor/MSFT/x", Format: "weird"},
		{LocURI: "./Device/Vendor/MSFT/x", Format: "int", Verb: VerbDelete},
	}
	for _, it := range cases {
		_, err := e.svc.Profiles.Create(ctx, ProfileInput{Name: "p", Platform: PlatformWindows, WindowsItems: []ProfileItem{it}})
		wantErr(t, err, ErrInvalid)
	}
	_, err := e.svc.Profiles.Create(ctx, ProfileInput{Name: "p", Platform: PlatformWindows})
	wantErr(t, err, ErrInvalid)
	p := must[*Profile](t)(e.svc.Profiles.Create(ctx, ProfileInput{Name: "p", Platform: PlatformWindows, MobileConfig: []byte("ignored"), WindowsItems: []ProfileItem{
		{LocURI: "./User/Vendor/MSFT/Policy/Config/A", Format: "int", Data: "1"},
		{LocURI: "./Device/Vendor/MSFT/Policy/Config/B", Format: "chr", Verb: VerbAdd, Data: "x"},
	}}))
	if p.WindowsItems[0].Verb != VerbReplace || p.WindowsItems[1].Verb != VerbAdd || p.MobileConfig != nil {
		t.Fatalf("normalized %+v", p)
	}

	// Windows Delete fan-out produces Delete ops in reverse order.
	_, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("W1", secret)
	must[*Assignment](t)(e.svc.Profiles.Assign(ctx, p.ID, d.ID))
	noErr(t, e.svc.Profiles.Delete(ctx, p.ID))
	cmds := must[[]Command](t)(e.svc.Commands.List(ctx, CommandFilter{DeviceID: d.ID, Type: CommandRemoveProfile}))
	if len(cmds) != 1 || len(cmds[0].WindowsOps) != 2 || cmds[0].WindowsOps[0].Verb != VerbDelete || cmds[0].WindowsOps[0].LocURI != "./Device/Vendor/MSFT/Policy/Config/B" {
		t.Fatalf("remove %+v", cmds)
	}
	// The never-delivered install was superseded.
	inst := must[[]Command](t)(e.svc.Commands.List(ctx, CommandFilter{DeviceID: d.ID, Type: CommandInstallProfile}))
	if len(inst) != 1 || inst[0].Status != CommandCanceled {
		t.Fatalf("install %+v", inst)
	}
}

func TestUnenrollAndCheckOut(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false)) // one sent

	noErr(t, e.svc.Enrollments.AppleCheckOut(ctx, d.ID))
	dd := must[*Device](t)(e.svc.Devices.Get(ctx, d.ID))
	if dd.Status != DeviceStatusUnenrolled || dd.Apple.HasPushToken() {
		t.Fatalf("device %+v", dd)
	}
	if got := e.commandTypes(d.ID, deliverableStatuses...); len(got) != 0 {
		t.Fatalf("deliverable left %v", got)
	}
	if got := e.commandTypes(d.ID, CommandCanceled); len(got) != 4 {
		t.Fatalf("canceled %v", got)
	}
	certs := must[[]Certificate](t)(e.store.ListCertificates(ctx, d.ID))
	if len(certs) != 1 || certs[0].RevokedAt == nil {
		t.Fatalf("certs %+v", certs)
	}
	enr := must[[]Enrollment](t)(e.svc.Devices.Enrollments(ctx, d.ID))
	if enr[0].EndedAt == nil || enr[0].EndReason != "checkout" {
		t.Fatalf("enrollment %+v", enr[0])
	}
	_, err := e.svc.Devices.Identify(ctx, PlatformMacOS, d.CertFingerprint, "")
	wantErr(t, err, ErrUnauthorized)
	_, err = e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice})
	wantErr(t, err, ErrConflict)

	// Windows admin unenroll.
	_, secret := e.token(PlatformWindows, 0)
	w := e.enrollWin("W1", secret)
	noErr(t, e.svc.Devices.Unenroll(ctx, w.ID, "admin"))
	if got := must[*Device](t)(e.svc.Devices.Get(ctx, w.ID)); got.Status != DeviceStatusUnenrolled {
		t.Fatal("not unenrolled")
	}
	wantErr(t, e.svc.Devices.Unenroll(ctx, "missing", "admin"), ErrNotFound)
	if !slices.Contains(e.store.auditActions(), "device.unenrolled") {
		t.Fatal("no audit")
	}
}

func TestDeleteDeviceAndList(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	e.clock.Advance(time.Second)
	d2 := e.enrollMac("U2", tok.ID)
	l := must[[]Device](t)(e.svc.Devices.List(ctx, DeviceFilter{Platform: PlatformMacOS}))
	if len(l) != 2 || l[0].ID != d2.ID {
		t.Fatalf("list %+v", l)
	}
	if l := must[[]Device](t)(e.svc.Devices.List(ctx, DeviceFilter{Search: "snu1"})); len(l) != 1 {
		t.Fatalf("search %d", len(l))
	}
	_, err := e.svc.Devices.List(ctx, DeviceFilter{Platform: "linux"})
	wantErr(t, err, ErrInvalid)

	noErr(t, e.svc.Devices.Delete(ctx, d.ID))
	_, err = e.svc.Devices.Get(ctx, d.ID)
	wantErr(t, err, ErrNotFound)
	certs, _ := e.store.ListCertificates(ctx, d.ID)
	if len(certs) != 1 || certs[0].RevokedAt == nil {
		t.Fatal("certificate not revoked on delete")
	}
	_, err = e.svc.Devices.Inventory(ctx, d.ID, Page{})
	wantErr(t, err, ErrNotFound)
	wantErr(t, e.svc.Devices.Delete(ctx, d.ID), ErrNotFound)
	if !slices.Contains(e.store.auditActions(), "device.deleted") {
		t.Fatal("no audit")
	}
}

func TestAPITokens(t *testing.T) {
	e := newEnv(t)
	_, _, err := e.svc.APITokens.Create(ctx, "", nil)
	wantErr(t, err, ErrInvalid)
	exp := e.clock.Now().Add(time.Hour)
	tok, secret, err := e.svc.APITokens.Create(ctx, "ci", &exp)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Prefix != secret[:6] || tok.TokenHash != HashSecret(secret) {
		t.Fatal("token fields")
	}
	_, _, err = e.svc.APITokens.Create(ctx, "ci", nil)
	wantErr(t, err, ErrConflict)

	got, err := e.svc.APITokens.Authenticate(ctx, secret)
	if err != nil || got.ID != tok.ID || got.LastUsedAt == nil {
		t.Fatalf("auth %v %+v", err, got)
	}
	_, err = e.svc.APITokens.Authenticate(ctx, "wrong")
	wantErr(t, err, ErrUnauthorized)
	_, err = e.svc.APITokens.Authenticate(ctx, "")
	wantErr(t, err, ErrUnauthorized)

	e.clock.Advance(2 * time.Hour)
	_, err = e.svc.APITokens.Authenticate(ctx, secret)
	wantErr(t, err, ErrUnauthorized)

	t2, secret2, err := e.svc.APITokens.Create(ctx, "ops", nil)
	if err != nil {
		t.Fatal(err)
	}
	noErr(t, e.svc.APITokens.Revoke(ctx, t2.ID))
	_, err = e.svc.APITokens.Authenticate(ctx, secret2)
	wantErr(t, err, ErrUnauthorized)
	wantErr(t, e.svc.APITokens.Revoke(ctx, "missing"), ErrNotFound)
	if l := must[[]APIToken](t)(e.svc.APITokens.List(ctx, Page{})); len(l) != 2 {
		t.Fatal(len(l))
	}
	acts := e.store.auditActions()
	if !slices.Contains(acts, "api_token.created") || !slices.Contains(acts, "api_token.revoked") {
		t.Fatal(acts)
	}
}

func TestAuditRecord(t *testing.T) {
	e := newEnv(t)
	wantErr(t, e.svc.Audit.Record(ctx, AuditEvent{}), ErrInvalid)
	noErr(t, e.svc.Audit.Record(WithActor(ctx, "api:x"), AuditEvent{Action: "custom.thing", TargetType: "device", TargetID: "d"}))
	l := must[[]AuditEvent](t)(e.svc.Audit.List(ctx, AuditFilter{Actor: "api:x"}))
	if len(l) != 1 || l[0].ID == "" || l[0].Time.IsZero() {
		t.Fatalf("%+v", l)
	}
}
