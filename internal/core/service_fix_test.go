package core

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func (e *testEnv) winCert() []byte {
	e.t.Helper()
	e.n++
	der := []byte(fmt.Sprintf("win-cert-%d", e.n))
	noErr(e.t, e.store.CreateCertificate(ctx, &Certificate{Serial: fmt.Sprintf("w%d", e.n), Fingerprint: CertFingerprint(der), DER: der}))
	return der
}

func (e *testEnv) cert(fp string) *Certificate {
	e.t.Helper()
	return must[*Certificate](e.t)(e.store.GetCertificateByFingerprint(ctx, fp))
}

func (e *testEnv) device(id string) *Device {
	e.t.Helper()
	return must[*Device](e.t)(e.svc.Devices.Get(ctx, id))
}

func TestAppleTakeoverRefused(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token(PlatformMacOS, 0)
	d := e.enrollMac("VICTIM", tok.ID)

	// An attacker with any valid token and the victim's UDID.
	evil, _ := e.token(PlatformMacOS, 1)
	_, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, e.issueCert(evil.ID))
	wantErr(t, err, ErrUnauthorized)
	got := e.device(d.ID)
	if got.CertFingerprint != d.CertFingerprint || got.Status != DeviceStatusEnrolled || !got.Apple.HasPushToken() {
		t.Fatalf("victim changed: %+v", got)
	}
	if u := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, evil.ID)).Uses; u != 0 {
		t.Fatalf("refused takeover consumed the token: %d", u)
	}
	if !slices.Contains(e.store.auditActions(), "device.takeover_refused") {
		t.Fatal("no takeover_refused audit")
	}
	// Same token, new cert: refused too.
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, e.issueCert(tok.ID))
	wantErr(t, err, ErrUnauthorized)
	// Same cert again (Authenticate retry) is fine.
	if _, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, &x509.Certificate{Raw: e.cert(d.CertFingerprint).DER}); err != nil {
		t.Fatal(err)
	}

	// Expired approval does not help.
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	e.clock.Advance(25 * time.Hour)
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, e.issueCert(tok.ID))
	wantErr(t, err, ErrUnauthorized)

	// Approved: re-enrolls, old cert revoked, approval used up.
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	newCert := e.issueCert(tok.ID)
	d2, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, newCert)
	noErr(t, err)
	if d2.ID != d.ID || d2.ReenrollAllowedUntil != nil || e.cert(d.CertFingerprint).RevokedAt == nil {
		t.Fatalf("approved re-enroll: %+v", d2)
	}
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, e.issueCert(tok.ID))
	wantErr(t, err, ErrUnauthorized)

	// Unenrolled devices re-enroll without approval.
	noErr(t, e.svc.Enrollments.AppleCheckOut(ctx, d.ID))
	if _, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "VICTIM"}, e.issueCert(tok.ID)); err != nil {
		t.Fatal(err)
	}
	wantErr(t, func() error { _, err := e.svc.AllowReenroll(ctx, "missing"); return err }(), ErrNotFound)
}

func TestAppleSameTokenPathValidatesToken(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token(PlatformMacOS, 1)
	cert := e.issueCert(tok.ID)
	d := must[*Device](t)(e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U"}, cert))
	noErr(t, e.svc.Enrollments.RevokeToken(ctx, tok.ID))
	_, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U"}, cert)
	wantErr(t, err, ErrTokenInvalid)

	exp := e.clock.Now().Add(time.Hour)
	tok2, _, _ := e.svc.Enrollments.CreateToken(ctx, CreateEnrollmentTokenRequest{Platform: PlatformMacOS, ExpiresAt: &exp})
	noErr(t, e.svc.Devices.Delete(ctx, d.ID))
	cert2 := e.issueCert(tok2.ID)
	must[*Device](t)(e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U"}, cert2))
	e.clock.Advance(2 * time.Hour)
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "U"}, cert2)
	wantErr(t, err, ErrTokenInvalid)
}

func TestWindowsTakeoverRefused(t *testing.T) {
	e := newEnv(t)
	tok, secret := e.token(PlatformWindows, 0)
	d := e.enrollWin("PC-1", secret)
	der := e.winCert()
	_, err := e.svc.Enrollments.WindowsEnroll(ctx, WindowsEnrollment{TokenSecret: secret, DeviceID: "pc-1", CertDER: der})
	wantErr(t, err, ErrUnauthorized)
	if got := e.device(d.ID); got.CertFingerprint != d.CertFingerprint {
		t.Fatal("device rebound")
	}
	if e.cert(CertFingerprint(der)).RevokedAt == nil {
		t.Fatal("certificate of refused enrollment not revoked")
	}
	if u := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)).Uses; u != 1 {
		t.Fatalf("uses %d", u)
	}
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	d2 := e.enrollWin("PC-1", secret)
	if d2.ID != d.ID || e.cert(d.CertFingerprint).RevokedAt == nil || e.cert(d2.CertFingerprint).RevokedAt != nil {
		t.Fatal("approved re-enroll: old cert not revoked or new one revoked")
	}
}

func TestEnrollFailureCompensation(t *testing.T) {
	e := newEnv(t)
	tok, secret := e.token("", 1)
	e.store.failEnroll = true

	// Windows: no device, token use given back, certificate revoked.
	der := e.winCert()
	_, err := e.svc.Enrollments.WindowsEnroll(ctx, WindowsEnrollment{TokenSecret: secret, DeviceID: "W", CertDER: der})
	if err == nil {
		t.Fatal("expected failure")
	}
	if _, err := e.store.GetDeviceByIdentifier(ctx, PlatformWindows, "W"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("half-created device left: %v", err)
	}
	if u := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)).Uses; u != 0 {
		t.Fatalf("token burned: %d", u)
	}
	if e.cert(CertFingerprint(der)).RevokedAt == nil {
		t.Fatal("certificate of failed enrollment not revoked")
	}

	// Apple: same.
	cert := e.issueCert(tok.ID)
	if _, err := e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "M"}, cert); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := e.store.GetDeviceByIdentifier(ctx, PlatformMacOS, "M"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("half-created device left: %v", err)
	}
	if u := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)).Uses; u != 0 {
		t.Fatalf("token burned: %d", u)
	}
	// The single-use token still works afterwards.
	e.store.failEnroll = false
	must[*Device](t)(e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "M"}, cert))

	// Existing device: restored on failure.
	tok2, _ := e.token(PlatformMacOS, 0)
	d := e.enrollMac("M2", tok2.ID)
	must[*Device](t)(e.svc.AllowReenroll(ctx, d.ID))
	e.store.failEnroll = true
	_, err = e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "M2"}, e.issueCert(tok2.ID))
	if err == nil {
		t.Fatal("expected failure")
	}
	if got := e.device(d.ID); got.CertFingerprint != d.CertFingerprint || got.Status != DeviceStatusEnrolled || e.cert(d.CertFingerprint).RevokedAt != nil {
		t.Fatalf("existing device not restored: %+v", got)
	}
}

func macUnenrollEnv(t *testing.T) *testEnv {
	e := newEnv(t)
	e.mac.supported = append(e.mac.supported, CommandUnenroll)
	e.win.supported = append(e.win.supported, CommandUnenroll)
	return e
}

func TestAdminUnenrollSendsUnenrollCommand(t *testing.T) {
	e := macUnenrollEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	pushes := e.push.count()

	noErr(t, e.svc.Devices.Unenroll(ctx, d.ID, "admin"))
	got := e.device(d.ID)
	if got.Status != DeviceStatusUnenrolling || got.UnenrollRequestedAt == nil || !got.Apple.HasPushToken() {
		t.Fatalf("after admin unenroll: %+v", got)
	}
	if q := e.commandTypes(d.ID, deliverableStatuses...); !slices.Equal(q, []CommandType{CommandUnenroll}) {
		t.Fatalf("queue %v", q)
	}
	if e.push.count() != pushes+1 {
		t.Fatal("not notified")
	}
	_, err := e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice})
	wantErr(t, err, ErrConflict)
	// TokenUpdate while unenrolling keeps the status.
	noErr(t, e.svc.Enrollments.AppleTokenUpdate(ctx, d.ID, AppleTokenUpdate{Token: []byte{3}, PushMagic: "m"}))
	if e.device(d.ID).Status != DeviceStatusUnenrolling {
		t.Fatal("TokenUpdate flipped unenrolling back")
	}
	// The device still authenticates and gets the command.
	must[*Device](t)(e.svc.Devices.Identify(ctx, PlatformMacOS, d.CertFingerprint, "U1"))
	c := must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	if c.Type != CommandUnenroll || string(c.ApplePayload) != "uuid="+c.ID+" type=Unenroll pin= ident="+DefaultAppleEnrollmentProfileIdentifier {
		t.Fatalf("command %+v %s", c, c.ApplePayload)
	}
	// Re-send is allowed while unenrolling.
	must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandUnenroll}))
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: c.ID, DeviceID: d.ID, Status: CommandAcknowledged}))

	got = e.device(d.ID)
	if got.Status != DeviceStatusUnenrolled || got.Apple.HasPushToken() {
		t.Fatalf("after ack: %+v", got)
	}
	if q := e.commandTypes(d.ID, deliverableStatuses...); len(q) != 0 {
		t.Fatalf("left in queue %v", q)
	}
	if e.cert(d.CertFingerprint).RevokedAt == nil {
		t.Fatal("cert not revoked")
	}
	enr := must[[]Enrollment](t)(e.svc.Devices.Enrollments(ctx, d.ID))
	if enr[0].EndReason != "admin" {
		t.Fatalf("enrollment %+v", enr[0])
	}
	acts := e.store.auditActions()
	if !slices.Contains(acts, "device.unenrolling") || !slices.Contains(acts, "device.unenrolled") {
		t.Fatalf("audit %v", acts)
	}
}

func TestAdminUnenrollErrorTimeoutAndCheckout(t *testing.T) {
	e := macUnenrollEnv(t)
	tok, secret := e.token("", 0)

	// Windows, error answer finishes too.
	w := e.enrollWin("W1", secret)
	noErr(t, e.svc.Devices.Unenroll(ctx, w.ID, ""))
	cmds := must[[]Command](t)(e.svc.Commands.PendingForDevice(ctx, w.ID, 0))
	if len(cmds) != 1 || cmds[0].Type != CommandUnenroll {
		t.Fatalf("pending %+v", cmds)
	}
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: cmds[0].ID, DeviceID: w.ID, Status: CommandError}))
	if e.device(w.ID).Status != DeviceStatusUnenrolled {
		t.Fatal("error answer did not finish")
	}

	// Timeout via Sweep.
	d := e.enrollMac("U1", tok.ID)
	noErr(t, e.svc.Devices.Unenroll(ctx, d.ID, "admin"))
	noErr(t, e.svc.Sweep(ctx, e.clock.Now().Add(time.Hour)))
	if e.device(d.ID).Status != DeviceStatusUnenrolling {
		t.Fatal("swept too early")
	}
	noErr(t, e.svc.Sweep(ctx, e.clock.Now().Add(73*time.Hour)))
	if got := e.device(d.ID); got.Status != DeviceStatusUnenrolled || e.cert(d.CertFingerprint).RevokedAt == nil {
		t.Fatalf("not swept: %+v", got)
	}

	// CheckOut while unenrolling finishes immediately; a NotNow does not.
	d2 := e.enrollMac("U2", tok.ID)
	noErr(t, e.svc.Devices.Unenroll(ctx, d2.ID, "admin"))
	c := must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d2.ID, false))
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: c.ID, DeviceID: d2.ID, Status: CommandNotNow}))
	if e.device(d2.ID).Status != DeviceStatusUnenrolling {
		t.Fatal("NotNow finished unenroll")
	}
	noErr(t, e.svc.Enrollments.AppleCheckOut(ctx, d2.ID))
	if e.device(d2.ID).Status != DeviceStatusUnenrolled {
		t.Fatal("checkout did not finish")
	}

	// Second admin unenroll forces it.
	d3 := e.enrollMac("U3", tok.ID)
	noErr(t, e.svc.Devices.Unenroll(ctx, d3.ID, "admin"))
	noErr(t, e.svc.Devices.Unenroll(ctx, d3.ID, "admin"))
	if e.device(d3.ID).Status != DeviceStatusUnenrolled {
		t.Fatal("second unenroll did not force")
	}
	// Enqueue(Unenroll) on an enrolled device is refused.
	d4 := e.enrollMac("U4", tok.ID)
	_, err := e.svc.Commands.Enqueue(ctx, d4.ID, CommandRequest{Type: CommandUnenroll})
	wantErr(t, err, ErrInvalid)
	if l := must[[]Device](t)(e.svc.Devices.List(ctx, DeviceFilter{Status: DeviceStatusUnenrolling})); len(l) != 0 {
		t.Fatalf("unenrolling list %d", len(l))
	}
}

func TestCommandArgumentValidation(t *testing.T) {
	e := newEnv(t)
	tok, secret := e.token("", 0)
	m := e.enrollMac("U1", tok.ID)
	w := e.enrollWin("W1", secret)
	cases := []struct {
		dev *Device
		req CommandRequest
		ok  bool
	}{
		{w, CommandRequest{Type: CommandDeviceLock}, false},
		{w, CommandRequest{Type: CommandRestartDevice, PIN: "123456"}, false},
		{w, CommandRequest{Type: CommandEraseDevice, Message: "bye"}, false},
		{w, CommandRequest{Type: CommandEraseDevice, PhoneNumber: "1"}, false},
		{w, CommandRequest{Type: CommandEraseDevice}, true},
		{m, CommandRequest{Type: CommandDeviceLock}, false},
		{m, CommandRequest{Type: CommandDeviceLock, PIN: "12345"}, false},
		{m, CommandRequest{Type: CommandDeviceLock, PIN: "+12345"}, false},
		{m, CommandRequest{Type: CommandDeviceLock, PIN: "123456", Message: "x"}, true},
		{m, CommandRequest{Type: CommandEraseDevice}, true},
		{m, CommandRequest{Type: CommandEraseDevice, PIN: "12a456"}, false},
		{m, CommandRequest{Type: CommandEraseDevice, PIN: "000000"}, true},
	}
	for i, c := range cases {
		_, err := e.svc.Commands.Enqueue(ctx, c.dev.ID, c.req)
		if c.ok && err != nil {
			t.Errorf("case %d: %v", i, err)
		}
		if !c.ok && !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: got %v, want ErrInvalid", i, err)
		}
	}
}

type tokenInvalidErr struct{}

func (tokenInvalidErr) Error() string      { return "BadDeviceToken" }
func (tokenInvalidErr) TokenInvalid() bool { return true }

func TestInvalidPushTokenCleared(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	e.push.err = fmt.Errorf("apns: %w", tokenInvalidErr{})
	must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice}))
	got := e.device(d.ID)
	if got.Apple.HasPushToken() || got.Status != DeviceStatusEnrolled {
		t.Fatalf("push token kept: %+v", got.Apple)
	}
	if !slices.Contains(e.store.auditActions(), "device.push_token_invalid") {
		t.Fatal("no audit")
	}
	// Other errors keep the token.
	e.push.err = errors.New("timeout")
	noErr(t, e.svc.Enrollments.AppleTokenUpdate(ctx, d.ID, AppleTokenUpdate{Token: []byte{5}, PushMagic: "p"}))
	must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice}))
	if !e.device(d.ID).Apple.HasPushToken() {
		t.Fatal("token cleared on a transient error")
	}
}

func TestSupersedeFindsProfileCommandsBeyondPage(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	for i := 0; i < MaxPageLimit+10; i++ {
		must[*Command](t)(e.svc.Commands.Enqueue(ctx, d.ID, CommandRequest{Type: CommandRestartDevice}))
	}
	p := must[*Profile](t)(e.svc.Profiles.Create(ctx, ProfileInput{Name: "p", Platform: PlatformMacOS, MobileConfig: []byte("id=x")}))
	a := must[*Assignment](t)(e.svc.Profiles.Assign(ctx, p.ID, d.ID))
	must[*Profile](t)(e.svc.Profiles.Update(ctx, p.ID, ProfileInput{Name: "p"}))
	if st := must[*Command](t)(e.svc.Commands.Get(ctx, a.LastCommandID)).Status; st != CommandCanceled {
		t.Fatalf("old install %s, want canceled (superseded)", st)
	}
}

func TestReportResultAfterCancelIsNoop(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)
	c := must[*Command](t)(e.svc.Commands.NextForDevice(ctx, d.ID, false))
	noErr(t, e.svc.Commands.Cancel(ctx, c.ID))
	noErr(t, e.svc.Commands.ReportResult(ctx, CommandResult{CommandID: c.ID, DeviceID: d.ID, Status: CommandNotNow}))
	if st := must[*Command](t)(e.svc.Commands.Get(ctx, c.ID)).Status; st != CommandCanceled {
		t.Fatalf("status %s", st)
	}
	// A stale copy cannot be marked sent over the canceled state.
	stale := *c
	stale.Status = CommandSent
	wantErr(t, e.store.UpdateCommandIfStatus(ctx, &stale, CommandQueued), ErrConflict)
}

func TestRenewCertificate(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 1)
	d := e.enrollMac("U1", tok.ID)
	newCert := e.issueCert("")
	got, err := e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, d.CertFingerprint, newCert)
	noErr(t, err)
	nfp := CertFingerprint(newCert.Raw)
	if got.CertFingerprint != nfp || got.EnrollmentTokenID != tok.ID || got.Status != DeviceStatusEnrolled {
		t.Fatalf("renewed %+v", got)
	}
	if e.cert(d.CertFingerprint).RevokedAt == nil || e.cert(nfp).DeviceID != d.ID {
		t.Fatal("old not revoked / new not bound")
	}
	must[*Device](t)(e.svc.Devices.Identify(ctx, PlatformMacOS, nfp, "U1"))
	if u := must[*EnrollmentToken](t)(e.svc.Enrollments.GetToken(ctx, tok.ID)).Uses; u != 1 {
		t.Fatalf("uses %d", u)
	}
	// Old (revoked), unknown, wrong platform, unbound, not enrolled.
	_, err = e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, d.CertFingerprint, e.issueCert(""))
	wantErr(t, err, ErrUnauthorized)
	_, err = e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, "nope", e.issueCert(""))
	wantErr(t, err, ErrUnauthorized)
	_, err = e.svc.Enrollments.RenewCertificate(ctx, PlatformWindows, nfp, e.issueCert(""))
	wantErr(t, err, ErrUnauthorized)
	unbound := e.issueCert("")
	_, err = e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, CertFingerprint(unbound.Raw), e.issueCert(""))
	wantErr(t, err, ErrUnauthorized)
}

func TestRenewCertificatePendingRefused(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	cert := e.issueCert(tok.ID)
	d := must[*Device](t)(e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "P"}, cert))
	_, err := e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, d.CertFingerprint, e.issueCert(""))
	wantErr(t, err, ErrUnauthorized)
}

func TestUpdateWindowsDevInfo(t *testing.T) {
	e := newEnv(t)
	_, secret := e.token("", 0)
	w := e.enrollWin("W1", secret)
	u, ok := e.svc.Devices.(WindowsDevInfoUpdater)
	if !ok {
		t.Fatal("not implemented")
	}
	info := map[string]string{"./DevInfo/Man": "Contoso", "./DevInfo/Mod": "Surface", "DmV": "1.3"}
	noErr(t, u.UpdateWindowsDevInfo(ctx, w.ID, info))
	noErr(t, u.UpdateWindowsDevInfo(ctx, w.ID, info)) // repeat: no new snapshot
	snaps := must[[]InventorySnapshot](t)(e.svc.Devices.Inventory(ctx, w.ID, Page{}))
	if len(snaps) != 1 || snaps[0].Manufacturer != "Contoso" || snaps[0].Extra["./DevInfo/DmV"] != "1.3" {
		t.Fatalf("snapshots %+v", snaps)
	}
	if e.device(w.ID).Model != "Surface" {
		t.Fatal("model not copied")
	}
	tok, _ := e.token("", 0)
	m := e.enrollMac("M", tok.ID)
	wantErr(t, u.UpdateWindowsDevInfo(ctx, m.ID, info), ErrInvalid)
	wantErr(t, u.UpdateWindowsDevInfo(ctx, "missing", info), ErrNotFound)
}

func TestDiskEncryptionNormalized(t *testing.T) {
	yes := true
	mac := &InventorySnapshot{FileVaultEnabled: &yes}
	normalizeDiskEncryption(PlatformMacOS, mac)
	if mac.DiskEncryptionEnabled == nil || !*mac.DiskEncryptionEnabled {
		t.Fatal("mac: disk encryption not filled from FileVault")
	}
	mac2 := &InventorySnapshot{DiskEncryptionEnabled: &yes}
	normalizeDiskEncryption(PlatformMacOS, mac2)
	if mac2.FileVaultEnabled == nil {
		t.Fatal("mac: deprecated FileVault alias not filled")
	}
	win := &InventorySnapshot{FileVaultEnabled: &yes}
	normalizeDiskEncryption(PlatformWindows, win)
	if win.FileVaultEnabled != nil || win.DiskEncryptionEnabled == nil {
		t.Fatalf("windows: %+v", win)
	}
}

// A failed renewal revokes the certificate issued for it (as WindowsEnroll
// does), but never a certificate a device currently uses.
func TestRenewCertificateFailureRevokesNewCert(t *testing.T) {
	e := newEnv(t)
	tok, _ := e.token("", 0)
	d := e.enrollMac("U1", tok.ID)

	// Unknown old fingerprint, wrong platform, device not enrolled.
	for _, tc := range []struct {
		name     string
		platform Platform
		oldFP    string
	}{
		{"unknown", PlatformMacOS, "nope"},
		{"wrong platform", PlatformWindows, d.CertFingerprint},
	} {
		nc := e.issueCert("")
		_, err := e.svc.Enrollments.RenewCertificate(ctx, tc.platform, tc.oldFP, nc)
		wantErr(t, err, ErrUnauthorized)
		if e.cert(CertFingerprint(nc.Raw)).RevokedAt == nil {
			t.Errorf("%s: new certificate of a failed renewal not revoked", tc.name)
		}
	}
	pending := must[*Device](t)(e.svc.Enrollments.AppleAuthenticate(ctx, AppleAuthenticate{UDID: "P"}, e.issueCert(tok.ID)))
	nc := e.issueCert("")
	_, err := e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, pending.CertFingerprint, nc)
	wantErr(t, err, ErrUnauthorized)
	if e.cert(CertFingerprint(nc.Raw)).RevokedAt == nil {
		t.Error("pending: new certificate of a failed renewal not revoked")
	}

	// "New" cert == the device's current cert: refused, but not revoked.
	cur := &x509.Certificate{Raw: e.cert(d.CertFingerprint).DER}
	_, err = e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, d.CertFingerprint, cur)
	wantErr(t, err, ErrInvalid)
	if e.cert(d.CertFingerprint).RevokedAt != nil {
		t.Fatal("device's current certificate revoked by a failed renewal")
	}
	// A cert used by another device is not revoked either.
	_, err = e.svc.Enrollments.RenewCertificate(ctx, PlatformMacOS, d.CertFingerprint, &x509.Certificate{Raw: e.cert(pending.CertFingerprint).DER})
	if err == nil {
		t.Fatal("renewal onto another device's certificate accepted")
	}
	if e.cert(pending.CertFingerprint).RevokedAt != nil {
		t.Fatal("another device's certificate revoked by a failed renewal")
	}
	must[*Device](t)(e.svc.Devices.Identify(ctx, PlatformMacOS, d.CertFingerprint, "U1"))
}
