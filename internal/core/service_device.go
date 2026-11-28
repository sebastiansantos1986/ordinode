package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type deviceService struct{ *base }

// Get implements DeviceService.
func (s *deviceService) Get(ctx context.Context, id string) (*Device, error) {
	return s.store.GetDevice(ctx, id)
}

// List implements DeviceService.
func (s *deviceService) List(ctx context.Context, f DeviceFilter) ([]Device, error) {
	if f.Platform != "" && !f.Platform.Valid() {
		return nil, fmt.Errorf("device: unknown platform %q: %w", f.Platform, ErrInvalid)
	}
	switch f.Status {
	case "", DeviceStatusPending, DeviceStatusEnrolled, DeviceStatusUnenrolled:
	default:
		return nil, fmt.Errorf("device: unknown status %q: %w", f.Status, ErrInvalid)
	}
	f.Page = f.Page.Normalize()
	return s.store.ListDevices(ctx, f)
}

// Delete implements DeviceService.
func (s *deviceService) Delete(ctx context.Context, id string) error {
	unlock := s.locks.lock(deviceLockKey(id))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, id)
	if err != nil {
		return err
	}
	now := s.now()
	if err := s.store.EndActiveEnrollments(ctx, id, now, "deleted"); err != nil {
		return fmt.Errorf("device: end enrollments: %w", err)
	}
	if err := s.revokeCertificates(ctx, id); err != nil {
		return err
	}
	if err := s.store.DeleteDevice(ctx, id); err != nil {
		return fmt.Errorf("device: delete: %w", err)
	}
	s.audit(ctx, "device.deleted", "device", id, map[string]string{
		"platform": string(dev.Platform), "identifier": dev.Identifier,
	})
	return nil
}

// revokeCertificates revokes every unrevoked certificate bound to deviceID.
func (b *base) revokeCertificates(ctx context.Context, deviceID string) error {
	certs, err := b.store.ListCertificates(ctx, deviceID)
	if err != nil {
		return fmt.Errorf("device: list certificates: %w", err)
	}
	now := b.now()
	for _, c := range certs {
		if c.RevokedAt != nil {
			continue
		}
		if err := b.store.RevokeCertificate(ctx, c.Serial, now); err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("device: revoke certificate %s: %w", c.Serial, err)
		}
	}
	return nil
}

// Identify implements DeviceService.
func (s *deviceService) Identify(ctx context.Context, platform Platform, fingerprint, identifier string) (*Device, error) {
	if fingerprint == "" {
		return nil, fmt.Errorf("identify: no certificate: %w", ErrUnauthorized)
	}
	dev, err := s.store.GetDeviceByCertFingerprint(ctx, fingerprint)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("identify: unknown certificate: %w", ErrUnauthorized)
		}
		return nil, fmt.Errorf("identify: %w", err)
	}
	if dev.Platform != platform {
		return nil, fmt.Errorf("identify: platform mismatch: %w", ErrUnauthorized)
	}
	if identifier != "" {
		ok := dev.Identifier == identifier
		if platform == PlatformWindows {
			ok = strings.EqualFold(dev.Identifier, identifier)
		}
		if !ok {
			return nil, fmt.Errorf("identify: identifier does not match certificate: %w", ErrUnauthorized)
		}
	}
	if dev.Status == DeviceStatusUnenrolled {
		return nil, fmt.Errorf("identify: device unenrolled: %w", ErrUnauthorized)
	}
	now := s.now()
	if err := s.store.TouchDevice(ctx, dev.ID, now); err != nil {
		s.log.Warn("identify: touch failed", "device_id", dev.ID, "err", err)
	} else {
		dev.LastSeenAt = timePtr(now)
	}
	return dev, nil
}

// Unenroll implements DeviceService.
func (s *deviceService) Unenroll(ctx context.Context, id string, reason string) error {
	unlock := s.locks.lock(deviceLockKey(id))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, id)
	if err != nil {
		return err
	}
	return s.unenrollLocked(ctx, dev, reason)
}

// unenrollLocked does the work of Unenroll. Caller holds the device lock.
func (b *base) unenrollLocked(ctx context.Context, dev *Device, reason string) error {
	if reason == "" {
		reason = "unenrolled"
	}
	now := b.now()
	prev := dev.Status
	dev.Status = DeviceStatusUnenrolled
	dev.UpdatedAt = now
	if dev.Apple != nil {
		// The push credentials die with the MDM profile.
		dev.Apple.Token = nil
		dev.Apple.PushMagic = ""
		dev.Apple.UnlockToken = nil
	}
	if err := b.store.UpdateDevice(ctx, dev); err != nil {
		return fmt.Errorf("device: unenroll: %w", err)
	}
	if err := b.store.EndActiveEnrollments(ctx, dev.ID, now, reason); err != nil {
		return fmt.Errorf("device: end enrollments: %w", err)
	}
	if err := b.cancelDeliverable(ctx, dev.ID, "unenrolled"); err != nil {
		return err
	}
	if err := b.revokeCertificates(ctx, dev.ID); err != nil {
		return err
	}
	b.audit(ctx, "device.unenrolled", "device", dev.ID, map[string]string{
		"reason": reason, "previous_status": string(prev),
	})
	return nil
}

// Inventory implements DeviceService.
func (s *deviceService) Inventory(ctx context.Context, deviceID string, p Page) ([]InventorySnapshot, error) {
	if _, err := s.store.GetDevice(ctx, deviceID); err != nil {
		return nil, err
	}
	return s.store.ListInventorySnapshots(ctx, deviceID, p.Normalize())
}

// Enrollments implements DeviceService.
func (s *deviceService) Enrollments(ctx context.Context, deviceID string) ([]Enrollment, error) {
	if _, err := s.store.GetDevice(ctx, deviceID); err != nil {
		return nil, err
	}
	return s.store.ListEnrollments(ctx, deviceID)
}
