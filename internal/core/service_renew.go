package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
)

// RenewCertificate implements EnrollmentService.
//
// The device keeps its EnrollmentTokenID (no token use is consumed) and its
// active Enrollment record; the new certificate is bound to the device and
// becomes Device.CertFingerprint, then the old certificate is revoked.
// Audited "device.certificate_renewed".
//
// On failure newCert is revoked (unless a device currently uses it), as
// WindowsEnroll does, so a rejected renewal leaves no valid orphan
// certificate behind.
func (s *enrollmentService) RenewCertificate(ctx context.Context, platform Platform, oldFingerprint string, newCert *x509.Certificate) (dev *Device, err error) {
	if newCert != nil && len(newCert.Raw) > 0 {
		defer func() {
			if err != nil {
				s.discardCertificate(ctx, CertFingerprint(newCert.Raw))
			}
		}()
	}
	return s.renewCertificate(ctx, platform, oldFingerprint, newCert)
}

func (s *enrollmentService) renewCertificate(ctx context.Context, platform Platform, oldFingerprint string, newCert *x509.Certificate) (*Device, error) {
	if !platform.Valid() {
		return nil, fmt.Errorf("renew: unknown platform %q: %w", platform, ErrInvalid)
	}
	if newCert == nil || len(newCert.Raw) == 0 {
		return nil, fmt.Errorf("renew: new certificate required: %w", ErrInvalid)
	}
	if oldFingerprint == "" {
		return nil, fmt.Errorf("renew: no current certificate: %w", ErrUnauthorized)
	}
	newFP := CertFingerprint(newCert.Raw)
	if newFP == oldFingerprint {
		return nil, fmt.Errorf("renew: new certificate equals the old one: %w", ErrInvalid)
	}
	old, err := s.store.GetCertificateByFingerprint(ctx, oldFingerprint)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("renew: unknown certificate: %w", ErrUnauthorized)
		}
		return nil, fmt.Errorf("renew: certificate lookup: %w", err)
	}
	if old.RevokedAt != nil {
		return nil, fmt.Errorf("renew: certificate revoked: %w", ErrUnauthorized)
	}
	if old.DeviceID == "" {
		return nil, fmt.Errorf("renew: certificate not bound to a device: %w", ErrUnauthorized)
	}

	unlock := s.locks.lock(deviceLockKey(old.DeviceID))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, old.DeviceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("renew: certificate's device is gone: %w", ErrUnauthorized)
		}
		return nil, fmt.Errorf("renew: device lookup: %w", err)
	}
	switch {
	case dev.Platform != platform:
		return nil, fmt.Errorf("renew: certificate belongs to a %s device: %w", dev.Platform, ErrUnauthorized)
	case dev.Status != DeviceStatusEnrolled:
		return nil, fmt.Errorf("renew: device %s is %s, not enrolled: %w", dev.ID, dev.Status, ErrUnauthorized)
	case dev.CertFingerprint != oldFingerprint:
		return nil, fmt.Errorf("renew: certificate is not the device's current certificate: %w", ErrUnauthorized)
	}

	nc, err := s.store.GetCertificateByFingerprint(ctx, newFP)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("renew: new certificate not issued by us: %w", ErrUnauthorized)
		}
		return nil, fmt.Errorf("renew: certificate lookup: %w", err)
	}
	if nc.RevokedAt != nil {
		return nil, fmt.Errorf("renew: new certificate revoked: %w", ErrUnauthorized)
	}
	if nc.DeviceID != "" && nc.DeviceID != dev.ID {
		return nil, fmt.Errorf("renew: new certificate bound to another device: %w", ErrUnauthorized)
	}
	if other, err := s.store.GetDeviceByCertFingerprint(ctx, newFP); err == nil && other.ID != dev.ID {
		return nil, fmt.Errorf("renew: new certificate used by another device: %w", ErrUnauthorized)
	} else if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("renew: device lookup: %w", err)
	}

	if err := s.store.BindCertificate(ctx, newFP, dev.ID); err != nil {
		return nil, fmt.Errorf("renew: bind certificate: %w", err)
	}
	now := s.now()
	dev.CertFingerprint = newFP
	dev.UpdatedAt = now
	if err := s.store.UpdateDevice(ctx, dev); err != nil {
		return nil, fmt.Errorf("renew: update device: %w", err)
	}
	if err := s.store.RevokeCertificate(ctx, old.Serial, now); err != nil && !errors.Is(err, ErrNotFound) {
		s.log.Error("renew: old certificate not revoked", "device_id", dev.ID, "serial", old.Serial, "err", err)
	}
	s.audit(ctx, "device.certificate_renewed", "device", dev.ID, map[string]string{
		"platform": string(platform), "old_serial": old.Serial, "new_serial": nc.Serial,
	})
	return dev, nil
}
