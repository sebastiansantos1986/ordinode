package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
)

type enrollmentService struct {
	*base
	devices *deviceService
}

// CreateToken implements EnrollmentService.
func (s *enrollmentService) CreateToken(ctx context.Context, req CreateEnrollmentTokenRequest) (*EnrollmentToken, string, error) {
	if req.Platform != "" && !req.Platform.Valid() {
		return nil, "", fmt.Errorf("enrollment token: unknown platform %q: %w", req.Platform, ErrInvalid)
	}
	if req.MaxUses < 0 {
		return nil, "", fmt.Errorf("enrollment token: max_uses must be >= 0: %w", ErrInvalid)
	}
	now := s.now()
	var exp *time.Time
	if req.ExpiresAt != nil {
		e := req.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !e.After(now) {
			return nil, "", fmt.Errorf("enrollment token: expires_at must be in the future: %w", ErrInvalid)
		}
		exp = &e
	}
	secret := RandomSecret()
	t := &EnrollmentToken{
		ID:          s.newID(),
		SecretHash:  HashSecret(secret),
		Description: strings.TrimSpace(req.Description),
		Platform:    req.Platform,
		MaxUses:     req.MaxUses,
		ExpiresAt:   exp,
		CreatedAt:   now,
	}
	if err := s.store.CreateEnrollmentToken(ctx, t); err != nil {
		return nil, "", fmt.Errorf("enrollment token: create: %w", err)
	}
	s.audit(ctx, "enrollment_token.created", "enrollment_token", t.ID, map[string]string{
		"platform": string(t.Platform), "max_uses": fmt.Sprint(t.MaxUses), "description": t.Description,
	})
	return t, secret, nil
}

// GetToken implements EnrollmentService.
func (s *enrollmentService) GetToken(ctx context.Context, id string) (*EnrollmentToken, error) {
	return s.store.GetEnrollmentToken(ctx, id)
}

// ListTokens implements EnrollmentService.
func (s *enrollmentService) ListTokens(ctx context.Context, p Page) ([]EnrollmentToken, error) {
	return s.store.ListEnrollmentTokens(ctx, p.Normalize())
}

// RevokeToken implements EnrollmentService.
func (s *enrollmentService) RevokeToken(ctx context.Context, id string) error {
	if _, err := s.store.GetEnrollmentToken(ctx, id); err != nil {
		return err
	}
	if err := s.store.RevokeEnrollmentToken(ctx, id, s.now()); err != nil {
		return fmt.Errorf("enrollment token: revoke: %w", err)
	}
	s.audit(ctx, "enrollment_token.revoked", "enrollment_token", id, nil)
	return nil
}

// tokenUsable reports why t cannot be used for platform at now ("" = usable).
func tokenUsable(t *EnrollmentToken, platform Platform, now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.ExpiresAt != nil && !now.Before(*t.ExpiresAt):
		return "expired"
	case t.MaxUses > 0 && t.Uses >= t.MaxUses:
		return "exhausted"
	case t.Platform != "" && t.Platform != platform:
		return "wrong platform"
	}
	return ""
}

// CheckToken implements EnrollmentService.
func (s *enrollmentService) CheckToken(ctx context.Context, secret string, platform Platform) (*EnrollmentToken, error) {
	if secret == "" {
		return nil, ErrTokenInvalid
	}
	t, err := s.store.GetEnrollmentTokenBySecretHash(ctx, HashSecret(secret))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrTokenInvalid
		}
		return nil, fmt.Errorf("enrollment token: lookup: %w", err)
	}
	if why := tokenUsable(t, platform, s.now()); why != "" {
		return nil, fmt.Errorf("enrollment token %s %s: %w", t.ID, why, ErrTokenInvalid)
	}
	return t, nil
}

// consumeToken checks the token's platform and atomically consumes one use.
func (s *enrollmentService) consumeToken(ctx context.Context, tokenID string, platform Platform) error {
	t, err := s.store.GetEnrollmentToken(ctx, tokenID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrTokenInvalid
		}
		return fmt.Errorf("enrollment token: lookup: %w", err)
	}
	if t.Platform != "" && t.Platform != platform {
		return fmt.Errorf("enrollment token %s is for %s: %w", t.ID, t.Platform, ErrTokenInvalid)
	}
	if err := s.store.ConsumeEnrollmentToken(ctx, tokenID, s.now()); err != nil {
		if errors.Is(err, ErrTokenInvalid) || errors.Is(err, ErrNotFound) {
			return fmt.Errorf("enrollment token %s: %w", tokenID, ErrTokenInvalid)
		}
		return fmt.Errorf("enrollment token: consume: %w", err)
	}
	return nil
}

// AppleAuthenticate implements EnrollmentService.
func (s *enrollmentService) AppleAuthenticate(ctx context.Context, msg AppleAuthenticate, cert *x509.Certificate) (*Device, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return nil, fmt.Errorf("authenticate: no identity certificate: %w", ErrUnauthorized)
	}
	identifier := msg.Identifier()
	if identifier == "" {
		return nil, fmt.Errorf("authenticate: UDID or EnrollmentID required: %w", ErrInvalid)
	}
	fp := CertFingerprint(cert.Raw)
	certRow, err := s.store.GetCertificateByFingerprint(ctx, fp)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("authenticate: certificate not issued by us: %w", ErrUnauthorized)
		}
		return nil, fmt.Errorf("authenticate: certificate lookup: %w", err)
	}
	if certRow.RevokedAt != nil {
		return nil, fmt.Errorf("authenticate: certificate revoked: %w", ErrUnauthorized)
	}
	tokenID := certRow.EnrollmentTokenID
	if tokenID == "" {
		return nil, fmt.Errorf("authenticate: certificate has no enrollment token: %w", ErrTokenInvalid)
	}
	// The token must still be usable (not revoked/expired, right platform)
	// even when no use is consumed (re-authentication with the same token).
	if err := s.checkTokenStillValid(ctx, tokenID, PlatformMacOS); err != nil {
		return nil, fmt.Errorf("authenticate: %w", err)
	}

	unlockIdent := s.locks.lock("ident:" + string(PlatformMacOS) + ":" + identifier)
	defer unlockIdent()

	dev, err := s.store.GetDeviceByIdentifier(ctx, PlatformMacOS, identifier)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("authenticate: device lookup: %w", err)
	}
	existing := err == nil
	if existing {
		unlock := s.locks.lock(deviceLockKey(dev.ID))
		defer unlock()
		if dev, err = s.store.GetDevice(ctx, dev.ID); err != nil {
			return nil, fmt.Errorf("authenticate: device lookup: %w", err)
		}
	}
	// The certificate must not identify a different device.
	if other, err := s.store.GetDeviceByCertFingerprint(ctx, fp); err == nil {
		if !existing || other.ID != dev.ID {
			return nil, fmt.Errorf("authenticate: certificate belongs to another device: %w", ErrUnauthorized)
		}
	} else if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("authenticate: device lookup: %w", err)
	}
	now := s.now()
	var oldCert *Certificate
	var prev *Device
	if existing {
		if oldCert, err = s.checkRebind(ctx, dev, fp, now); err != nil {
			return nil, err
		}
		prev = clonePrev(dev)
	}
	// Adoption of an agent-only device with the same serial (service_fleet.go).
	adopted := false
	if !existing {
		cand, err := s.adoptionCandidate(ctx, PlatformMacOS, msg.SerialNumber, "", now)
		if err != nil {
			return nil, fmt.Errorf("authenticate: %w", err)
		}
		if cand != nil {
			unlock := s.locks.lock(deviceLockKey(cand.ID))
			defer unlock()
			if cur, err := s.store.GetDevice(ctx, cand.ID); err == nil && cur.Status == DeviceStatusUnmanaged {
				dev, prev, adopted = cur, clonePrev(cur), true
			}
		}
	}

	consumed := false
	if !existing || dev.EnrollmentTokenID != tokenID {
		if err := s.consumeToken(ctx, tokenID, PlatformMacOS); err != nil {
			return nil, err
		}
		consumed = true
	}

	if !existing && !adopted {
		dev = &Device{ID: s.newID(), Platform: PlatformMacOS, CreatedAt: now}
	}
	prevStatus := dev.Status
	dev.Status = DeviceStatusPending
	dev.Identifier = identifier
	setIf(&dev.SerialNumber, msg.SerialNumber)
	setIf(&dev.DeviceName, msg.DeviceName)
	setIf(&dev.Model, msg.Model)
	setIf(&dev.OSVersion, msg.OSVersion)
	dev.EnrollmentTokenID = tokenID
	dev.CertFingerprint = fp
	dev.ReenrollAllowedUntil = nil
	dev.UnenrollRequestedAt, dev.UnenrollReason = nil, ""
	if dev.Apple == nil {
		dev.Apple = &AppleDeviceState{}
	}
	dev.Windows = nil
	a := dev.Apple
	a.UDID = msg.UDID
	a.EnrollmentID = msg.EnrollmentID
	setIf(&a.Topic, msg.Topic)
	setIf(&a.ProductName, msg.ProductName)
	setIf(&a.BuildVersion, msg.BuildVersion)
	a.Token, a.PushMagic, a.UnlockToken = nil, "", nil
	a.AwaitingConfiguration = false
	a.TokenUpdatedAt = nil
	dev.UpdatedAt = now

	if err := s.storeEnrollment(ctx, dev, prev, fp, now); err != nil {
		if consumed {
			s.releaseToken(ctx, tokenID)
		}
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	s.revokeOldCert(ctx, dev.ID, oldCert)
	action := "device.enrolled"
	if existing {
		action = "device.reenrolled"
	}
	details := map[string]string{
		"platform": string(PlatformMacOS), "stage": "authenticate", "status": string(DeviceStatusPending),
		"previous_status": string(prevStatus), "enrollment_token_id": tokenID,
	}
	if oldCert != nil {
		details["revoked_certificate"] = oldCert.Serial
	}
	s.audit(ctx, action, "device", dev.ID, details)
	if adopted {
		s.audit(ctx, "device.adopted", "device", dev.ID, map[string]string{
			"from": "agent", "platform": string(PlatformMacOS), "stage": "authenticate",
			"serial": NormalizeSerial(dev.SerialNumber),
		})
	}
	return dev, nil
}

// checkTokenStillValid checks that the token exists, is not revoked or
// expired and fits platform. Exhaustion is not checked (consumeToken does
// that when a use is taken).
func (s *enrollmentService) checkTokenStillValid(ctx context.Context, tokenID string, platform Platform) error {
	t, err := s.store.GetEnrollmentToken(ctx, tokenID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrTokenInvalid
		}
		return fmt.Errorf("enrollment token: lookup: %w", err)
	}
	now := s.now()
	switch {
	case t.RevokedAt != nil:
		return fmt.Errorf("enrollment token %s revoked: %w", t.ID, ErrTokenInvalid)
	case t.ExpiresAt != nil && !now.Before(*t.ExpiresAt):
		return fmt.Errorf("enrollment token %s expired: %w", t.ID, ErrTokenInvalid)
	case t.Platform != "" && t.Platform != platform:
		return fmt.Errorf("enrollment token %s is for %s: %w", t.ID, t.Platform, ErrTokenInvalid)
	}
	return nil
}

// releaseToken gives back a use consumed by a failed enrollment.
func (b *base) releaseToken(ctx context.Context, tokenID string) {
	if err := b.store.ReleaseEnrollmentToken(context.WithoutCancel(ctx), tokenID); err != nil {
		b.log.Error("enrollment failed and the consumed token use could not be given back", "enrollment_token_id", tokenID, "err", err)
	}
}

// checkRebind decides whether the existing device dev may be bound to the
// new certificate newFP. A device that is pending/enrolled/unenrolling and
// bound to another certificate that is still valid (issued by us, not
// revoked, not expired) is only rebound with an unexpired admin approval
// (AllowReenroll); otherwise ErrUnauthorized (device takeover protection).
// Returns the old certificate to revoke once the rebind succeeded (nil if
// none). Caller holds the device lock.
func (b *base) checkRebind(ctx context.Context, dev *Device, newFP string, now time.Time) (*Certificate, error) {
	if dev.CertFingerprint == "" || dev.CertFingerprint == newFP {
		return nil, nil
	}
	switch dev.Status {
	case DeviceStatusPending, DeviceStatusEnrolled, DeviceStatusUnenrolling:
	default:
		return nil, nil
	}
	old, err := b.store.GetCertificateByFingerprint(ctx, dev.CertFingerprint)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("enroll: certificate lookup: %w", err)
	}
	if old.RevokedAt != nil || (!old.NotAfter.IsZero() && !now.Before(old.NotAfter)) {
		return nil, nil
	}
	if dev.ReenrollAllowedUntil != nil && now.Before(*dev.ReenrollAllowedUntil) {
		return old, nil
	}
	b.log.Warn("re-enrollment of a device bound to another valid certificate refused (possible device takeover)",
		"device_id", dev.ID, "platform", dev.Platform, "identifier", dev.Identifier, "status", dev.Status)
	b.audit(ctx, "device.takeover_refused", "device", dev.ID, map[string]string{
		"platform": string(dev.Platform), "identifier": dev.Identifier, "status": string(dev.Status),
		"new_cert_fingerprint": newFP,
	})
	return nil, fmt.Errorf("enroll: device %s is %s with another valid certificate; an admin must allow re-enrollment: %w",
		dev.ID, dev.Status, ErrUnauthorized)
}

// revokeOldCert revokes the certificate a re-enrolled device used before.
// Failures are logged: the enrollment itself succeeded.
func (b *base) revokeOldCert(ctx context.Context, deviceID string, c *Certificate) {
	if c == nil {
		return
	}
	if err := b.store.RevokeCertificate(ctx, c.Serial, b.now()); err != nil && !errors.Is(err, ErrNotFound) {
		b.log.Error("old certificate of re-enrolled device not revoked", "device_id", deviceID, "serial", c.Serial, "err", err)
	}
}

// clonePrev copies the device row so that a failed enrollment can restore it.
func clonePrev(d *Device) *Device {
	n := *d
	if d.Apple != nil {
		a := *d.Apple
		a.Token = append([]byte(nil), d.Apple.Token...)
		a.UnlockToken = append([]byte(nil), d.Apple.UnlockToken...)
		n.Apple = &a
	}
	if d.Windows != nil {
		w := *d.Windows
		n.Windows = &w
	}
	return &n
}

// storeEnrollment writes dev (create when prev == nil, else update), binds
// the certificate and records the enrollment. On failure it undoes what it
// can: a new device is deleted, an existing one is restored to prev.
func (s *enrollmentService) storeEnrollment(ctx context.Context, dev, prev *Device, fp string, now time.Time) error {
	var err error
	if prev != nil {
		err = s.store.UpdateDevice(ctx, dev)
	} else {
		err = s.store.CreateDevice(ctx, dev)
	}
	if err != nil {
		return fmt.Errorf("store device: %w", err)
	}
	if err := s.startEnrollment(ctx, dev, fp, now); err != nil {
		cctx := context.WithoutCancel(ctx)
		var uerr error
		if prev != nil {
			prev.UpdatedAt = now
			uerr = s.store.UpdateDevice(cctx, prev)
		} else {
			uerr = s.store.DeleteDevice(cctx, dev.ID)
		}
		if uerr != nil {
			s.log.Error("failed enrollment not rolled back", "device_id", dev.ID, "err", uerr)
		}
		return err
	}
	return nil
}

// startEnrollment binds the certificate, ends previous enrollments and
// records a new one.
func (s *enrollmentService) startEnrollment(ctx context.Context, dev *Device, fp string, now time.Time) error {
	if err := s.store.BindCertificate(ctx, fp, dev.ID); err != nil {
		return fmt.Errorf("enroll: bind certificate: %w", err)
	}
	if err := s.store.EndActiveEnrollments(ctx, dev.ID, now, "reenrolled"); err != nil {
		return fmt.Errorf("enroll: end previous enrollment: %w", err)
	}
	e := &Enrollment{
		ID:                s.newID(),
		DeviceID:          dev.ID,
		Platform:          dev.Platform,
		EnrollmentTokenID: dev.EnrollmentTokenID,
		CertFingerprint:   fp,
		StartedAt:         now,
	}
	if err := s.store.CreateEnrollment(ctx, e); err != nil {
		return fmt.Errorf("enroll: record enrollment: %w", err)
	}
	return nil
}

func setIf(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

// AppleTokenUpdate implements EnrollmentService.
func (s *enrollmentService) AppleTokenUpdate(ctx context.Context, deviceID string, msg AppleTokenUpdate) error {
	unlock := s.locks.lock(deviceLockKey(deviceID))
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		unlock()
		return err
	}
	if dev.Platform != PlatformMacOS {
		unlock()
		return fmt.Errorf("token update: device %s is not macOS: %w", deviceID, ErrInvalid)
	}
	if dev.Status == DeviceStatusUnenrolled {
		unlock()
		return fmt.Errorf("token update: device %s is unenrolled: %w", deviceID, ErrConflict)
	}
	now := s.now()
	if dev.Apple == nil {
		dev.Apple = &AppleDeviceState{}
	}
	a := dev.Apple
	setIf(&a.Topic, msg.Topic)
	if len(msg.Token) > 0 {
		a.Token = append([]byte(nil), msg.Token...)
	}
	setIf(&a.PushMagic, msg.PushMagic)
	if len(msg.UnlockToken) > 0 {
		a.UnlockToken = append([]byte(nil), msg.UnlockToken...)
	}
	a.AwaitingConfiguration = msg.AwaitingConfiguration
	a.TokenUpdatedAt = timePtr(now)
	// Only a pending device becomes enrolled; an unenrolling device keeps
	// its status (it still needs push to receive CommandUnenroll).
	first := dev.Status == DeviceStatusPending
	if first {
		dev.Status = DeviceStatusEnrolled
		dev.EnrolledAt = timePtr(now)
	}
	dev.UpdatedAt = now
	if err := s.store.UpdateDevice(ctx, dev); err != nil {
		unlock()
		return fmt.Errorf("token update: %w", err)
	}
	if first {
		s.audit(ctx, "device.enrolled", "device", dev.ID, map[string]string{
			"platform": string(PlatformMacOS), "stage": "token_update", "status": string(DeviceStatusEnrolled),
		})
		s.enqueueInitial(ctx, dev)
	}
	unlock()
	if first {
		s.notify(ctx, dev)
		s.runEnrollmentHooks(ctx, dev)
	}
	return nil
}

// AppleCheckOut implements EnrollmentService.
func (s *enrollmentService) AppleCheckOut(ctx context.Context, deviceID string) error {
	unlock := s.locks.lock(deviceLockKey(deviceID))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	if dev.Platform != PlatformMacOS {
		return fmt.Errorf("checkout: device %s is not macOS: %w", deviceID, ErrInvalid)
	}
	_, err = s.unenrollLocked(ctx, dev, UnenrollReasonCheckout)
	return err
}

// WindowsEnroll implements EnrollmentService.
func (s *enrollmentService) WindowsEnroll(ctx context.Context, e WindowsEnrollment) (dev *Device, err error) {
	if len(e.CertDER) == 0 {
		return nil, fmt.Errorf("windows enroll: certificate required: %w", ErrInvalid)
	}
	fp := CertFingerprint(e.CertDER)
	// The certificate was issued for this enrollment only: if the enrollment
	// fails it must not stay usable.
	defer func() {
		if err != nil {
			s.discardCertificate(ctx, fp)
		}
	}()
	if e.DeviceID == "" {
		return nil, fmt.Errorf("windows enroll: DeviceID required: %w", ErrInvalid)
	}
	tok, err := s.CheckToken(ctx, e.TokenSecret, PlatformWindows)
	if err != nil {
		return nil, err
	}
	dev, err = s.windowsEnrollLocked(ctx, e, tok, fp)
	if err != nil {
		return nil, err
	}
	s.notify(ctx, dev)
	s.runEnrollmentHooks(ctx, dev)
	return dev, nil
}

// discardCertificate revokes the certificate with fingerprint fp unless a
// device currently uses it. Errors are logged.
func (b *base) discardCertificate(ctx context.Context, fp string) {
	ctx = context.WithoutCancel(ctx)
	c, err := b.store.GetCertificateByFingerprint(ctx, fp)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			b.log.Warn("discard certificate: lookup failed", "fingerprint", fp, "err", err)
		}
		return
	}
	if c.RevokedAt != nil {
		return
	}
	if _, err := b.store.GetDeviceByCertFingerprint(ctx, fp); err == nil {
		return
	} else if !errors.Is(err, ErrNotFound) {
		b.log.Warn("discard certificate: device lookup failed", "fingerprint", fp, "err", err)
		return
	}
	if err := b.store.RevokeCertificate(ctx, c.Serial, b.now()); err != nil {
		b.log.Warn("discard certificate: revoke failed", "serial", c.Serial, "err", err)
		return
	}
	b.log.Info("certificate of failed enrollment revoked", "serial", c.Serial)
}

// windowsEnrollLocked does the work of WindowsEnroll under the identifier
// and device locks.
func (s *enrollmentService) windowsEnrollLocked(ctx context.Context, e WindowsEnrollment, tok *EnrollmentToken, fp string) (*Device, error) {
	unlockIdent := s.locks.lock("ident:" + string(PlatformWindows) + ":" + strings.ToLower(e.DeviceID))
	defer unlockIdent()

	dev, err := s.store.GetDeviceByIdentifier(ctx, PlatformWindows, e.DeviceID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("windows enroll: device lookup: %w", err)
	}
	existing := err == nil
	now := s.now()
	if existing {
		unlock := s.locks.lock(deviceLockKey(dev.ID))
		defer unlock()
		if dev, err = s.store.GetDevice(ctx, dev.ID); err != nil {
			return nil, fmt.Errorf("windows enroll: device lookup: %w", err)
		}
	} else {
		dev = &Device{ID: s.newID(), Platform: PlatformWindows, CreatedAt: now}
		unlock := s.locks.lock(deviceLockKey(dev.ID))
		defer unlock()
	}
	if other, err := s.store.GetDeviceByCertFingerprint(ctx, fp); err == nil {
		if other.ID != dev.ID {
			return nil, fmt.Errorf("windows enroll: certificate belongs to another device: %w", ErrConflict)
		}
	} else if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("windows enroll: device lookup: %w", err)
	}
	var oldCert *Certificate
	var prev *Device
	if existing {
		if oldCert, err = s.checkRebind(ctx, dev, fp, now); err != nil {
			return nil, err
		}
		prev = clonePrev(dev)
	}
	if err := s.consumeToken(ctx, tok.ID, PlatformWindows); err != nil {
		return nil, err
	}
	prevStatus := dev.Status
	dev.Status = DeviceStatusEnrolled
	dev.Identifier = e.DeviceID
	setIf(&dev.DeviceName, e.DeviceName)
	setIf(&dev.OSVersion, e.OSVersion)
	dev.EnrollmentTokenID = tok.ID
	dev.CertFingerprint = fp
	dev.EnrolledAt = timePtr(now)
	dev.ReenrollAllowedUntil = nil
	dev.UnenrollRequestedAt, dev.UnenrollReason = nil, ""
	dev.Apple = nil
	if dev.Windows == nil {
		dev.Windows = &WindowsDeviceState{}
	}
	w := dev.Windows
	setIf(&w.HWDevID, e.HWDevID)
	setIf(&w.EnrollmentType, e.EnrollmentType)
	setIf(&w.DeviceType, e.DeviceType)
	setIf(&w.OSEdition, e.OSEdition)
	setIf(&w.EnrolledUser, e.Username)
	dev.UpdatedAt = now
	if err := s.storeEnrollment(ctx, dev, prev, fp, now); err != nil {
		s.releaseToken(ctx, tok.ID)
		return nil, fmt.Errorf("windows enroll: %w", err)
	}
	s.revokeOldCert(ctx, dev.ID, oldCert)
	action := "device.enrolled"
	if existing {
		action = "device.reenrolled"
	}
	details := map[string]string{
		"platform": string(PlatformWindows), "status": string(DeviceStatusEnrolled),
		"previous_status": string(prevStatus), "enrollment_token_id": tok.ID,
	}
	if oldCert != nil {
		details["revoked_certificate"] = oldCert.Serial
	}
	s.audit(ctx, action, "device", dev.ID, details)
	s.enqueueInitial(ctx, dev)
	return dev, nil
}

// initialCommands are the inventory commands queued right after enrollment.
var initialCommands = map[Platform][]CommandType{
	PlatformMacOS:   {CommandDeviceInformation, CommandSecurityInfo, CommandInstalledApplicationList, CommandProfileList},
	PlatformWindows: {CommandDeviceInformation},
}

// enqueueInitial queues the initial inventory commands (those supported by
// the platform) and InstallProfile for every existing assignment. Errors are
// logged: the enrollment itself succeeded. Caller holds the device lock and
// notifies afterwards.
func (b *base) enqueueInitial(ctx context.Context, dev *Device) {
	pc := b.platforms[dev.Platform]
	if pc == nil {
		b.log.Warn("no command platform configured; initial commands skipped", "platform", dev.Platform, "device_id", dev.ID)
		return
	}
	for _, t := range initialCommands[dev.Platform] {
		if !supports(pc, t) {
			continue
		}
		if _, err := b.buildAndStore(ctx, dev, CommandRequest{Type: t}, nil); err != nil {
			b.log.Warn("initial command not queued", "device_id", dev.ID, "type", t, "err", err)
		}
	}
	if !supports(pc, CommandInstallProfile) {
		return
	}
	as, err := b.store.ListAssignments(ctx, AssignmentFilter{DeviceID: dev.ID})
	if err != nil {
		b.log.Warn("assignments not listed; profiles not queued", "device_id", dev.ID, "err", err)
		return
	}
	for _, a := range as {
		p, err := b.store.GetProfile(ctx, a.ProfileID)
		if err != nil {
			b.log.Warn("assigned profile not loaded", "device_id", dev.ID, "profile_id", a.ProfileID, "err", err)
			continue
		}
		if _, err := b.queueProfileInstall(ctx, dev, p); err != nil {
			b.log.Warn("assigned profile not queued", "device_id", dev.ID, "profile_id", a.ProfileID, "err", err)
		}
	}
}
