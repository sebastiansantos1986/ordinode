package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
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
	if f.Status != "" && !f.Status.Valid() {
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
	// A remote-locked computer keeps its record until it reports unlocked
	// (issue #19): without the record its agent can never get the unlock.
	lockKey := RemoteLockSettingPrefix + dev.ID
	settings, _ := s.store.(remoteLockSettings) // every real store (FullStore) has settings
	lockRaw, lockErr := []byte(nil), error(ErrNotFound)
	if settings != nil {
		lockRaw, lockErr = settings.GetSetting(ctx, lockKey)
	}
	switch {
	case lockErr == nil:
		var l RemoteLock
		if json.Unmarshal(lockRaw, &l) == nil && l.Engaged() {
			name := dev.DeviceName
			if name == "" {
				name = dev.ID
			}
			return ErrRemoteLockEngaged(name)
		}
	case !errors.Is(lockErr, ErrNotFound):
		return fmt.Errorf("device: read remote lock: %w", lockErr)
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
	// Forget the lock record (history and unlock code). The store has no
	// setting delete, so it is overwritten with JSON null (= no lock).
	if lockErr == nil {
		if err := settings.PutSetting(ctx, lockKey, []byte("null"), now); err != nil {
			s.log.Warn("device: clear remote lock record", "device", id, "err", err)
		}
	}
	s.audit(ctx, "device.deleted", "device", id, map[string]string{
		"platform": string(dev.Platform), "identifier": dev.Identifier,
	})
	return nil
}

// remoteLockSettings is the part of FullStore that holds remote lock records.
type remoteLockSettings interface {
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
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
	dev, err := s.store.GetDevice(ctx, id)
	if err != nil {
		unlock()
		return err
	}
	notifyDev, err := s.unenrollLocked(ctx, dev, reason)
	unlock()
	if err != nil {
		return err
	}
	s.notify(ctx, notifyDev)
	return nil
}

// unenrollLocked does the work of Unenroll. Caller holds the device lock.
// When it starts a graceful unenroll (CommandUnenroll queued) it returns the
// device, which the caller must notify after releasing the lock.
func (b *base) unenrollLocked(ctx context.Context, dev *Device, reason string) (*Device, error) {
	if reason == "" {
		reason = UnenrollReasonAdmin
	}
	if dev.Status == DeviceStatusUnmanaged {
		// Agent-only device: there is no MDM enrollment to end (delete the
		// device or revoke its agent instead).
		return nil, fmt.Errorf("device: %s is not enrolled in MDM (agent only): %w", dev.ID, ErrConflict)
	}
	deviceReported := reason == UnenrollReasonCheckout || reason == UnenrollReasonAlert
	if deviceReported || dev.Status != DeviceStatusEnrolled || !supports(b.platforms[dev.Platform], CommandUnenroll) {
		return nil, b.finishUnenrollLocked(ctx, dev, reason)
	}
	// Graceful: tell the device to remove management (and with it every
	// managed profile/setting) before forgetting it.
	if err := b.cancelDeliverable(ctx, dev.ID, "unenrolling"); err != nil {
		return nil, err
	}
	cmd, err := b.buildAndStore(ctx, dev, b.unenrollRequest(dev), nil)
	if err != nil {
		b.log.Warn("unenroll command not queued; unenrolling without it", "device_id", dev.ID, "err", err)
		return nil, b.finishUnenrollLocked(ctx, dev, reason)
	}
	now := b.now()
	prev := dev.Status
	dev.Status = DeviceStatusUnenrolling
	dev.UnenrollRequestedAt = timePtr(now)
	dev.UnenrollReason = reason
	dev.UpdatedAt = now
	if err := b.store.UpdateDevice(ctx, dev); err != nil {
		if cerr := b.cancelCommand(ctx, cmd, "unenroll failed"); cerr != nil {
			b.log.Warn("unenroll command not canceled", "command_id", cmd.ID, "err", cerr)
		}
		return nil, fmt.Errorf("device: unenroll: %w", err)
	}
	b.audit(ctx, "device.unenrolling", "device", dev.ID, map[string]string{
		"reason": reason, "previous_status": string(prev), "command_id": cmd.ID,
	})
	return dev, nil
}

// unenrollRequest is the CommandUnenroll request for dev.
func (b *base) unenrollRequest(dev *Device) CommandRequest {
	req := CommandRequest{Type: CommandUnenroll}
	if dev.Platform == PlatformMacOS {
		req.ProfileIdentifier = b.appleProfileIdentifier
	}
	return req
}

// finishUnenrollLocked marks the device unenrolled, ends its enrollment,
// cancels its queue and revokes its certificates. Caller holds the device
// lock.
func (b *base) finishUnenrollLocked(ctx context.Context, dev *Device, reason string) error {
	if reason == "" {
		reason = UnenrollReasonAdmin
	}
	now := b.now()
	prev := dev.Status
	dev.Status = DeviceStatusUnenrolled
	dev.UnenrollRequestedAt, dev.UnenrollReason = nil, ""
	dev.ReenrollAllowedUntil = nil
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

// finishUnenrollAfterCommand completes a graceful unenroll once its
// CommandUnenroll got an answer. Caller holds the device lock.
func (b *base) finishUnenrollAfterCommand(ctx context.Context, c *Command) {
	dev, err := b.store.GetDevice(ctx, c.DeviceID)
	if err != nil {
		b.log.Warn("unenroll: device lookup failed", "device_id", c.DeviceID, "err", err)
		return
	}
	if dev.Status != DeviceStatusUnenrolling {
		return
	}
	reason := dev.UnenrollReason
	if err := b.finishUnenrollLocked(ctx, dev, reason); err != nil {
		b.log.Warn("unenroll not finished", "device_id", dev.ID, "err", err)
	}
}

// Sweep implements Sweeper.
func (s *deviceService) Sweep(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-s.unenrollTimeout)
	var due []string
	for off := 0; ; off += MaxPageLimit {
		devs, err := s.store.ListDevices(ctx, DeviceFilter{Status: DeviceStatusUnenrolling, Page: Page{Limit: MaxPageLimit, Offset: off}})
		if err != nil {
			return fmt.Errorf("device: sweep: %w", err)
		}
		for _, d := range devs {
			if d.UnenrollRequestedAt == nil || !d.UnenrollRequestedAt.After(cutoff) {
				due = append(due, d.ID)
			}
		}
		if len(devs) < MaxPageLimit {
			break
		}
	}
	var errs []error
	for _, id := range due {
		if err := s.sweepOne(ctx, id, cutoff); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *deviceService) sweepOne(ctx context.Context, id string, cutoff time.Time) error {
	unlock := s.locks.lock(deviceLockKey(id))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return fmt.Errorf("device: sweep %s: %w", id, err)
	}
	if dev.Status != DeviceStatusUnenrolling || (dev.UnenrollRequestedAt != nil && dev.UnenrollRequestedAt.After(cutoff)) {
		return nil
	}
	s.log.Info("unenroll timed out without an answer from the device; finishing it", "device_id", id)
	reason := dev.UnenrollReason
	if reason == "" {
		reason = UnenrollReasonAdmin
	}
	return s.finishUnenrollLocked(ctx, dev, reason+"_timeout")
}

// AllowReenroll implements ReenrollApprover.
func (s *deviceService) AllowReenroll(ctx context.Context, deviceID string) (*Device, error) {
	unlock := s.locks.lock(deviceLockKey(deviceID))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	until := now.Add(s.reenrollWindow)
	dev.ReenrollAllowedUntil = &until
	dev.UpdatedAt = now
	if err := s.store.UpdateDevice(ctx, dev); err != nil {
		return nil, fmt.Errorf("device: allow re-enroll: %w", err)
	}
	s.audit(ctx, "device.reenroll_allowed", "device", dev.ID, map[string]string{
		"platform": string(dev.Platform), "until": until.Format(time.RFC3339),
	})
	return dev, nil
}

// UpdateWindowsDevInfo implements WindowsDevInfoUpdater.
func (s *deviceService) UpdateWindowsDevInfo(ctx context.Context, deviceID string, info map[string]string) error {
	if len(info) == 0 {
		return nil
	}
	unlock := s.locks.lock(deviceLockKey(deviceID))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	if dev.Platform != PlatformWindows {
		return fmt.Errorf("device: %s is not a Windows device: %w", deviceID, ErrInvalid)
	}
	extra := make(map[string]string, len(info))
	node := map[string]string{}
	for k, v := range info {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		name := k
		if i := strings.LastIndex(k, "/"); i >= 0 {
			name = k[i+1:]
		} else {
			k = "./DevInfo/" + k
		}
		extra[k] = v
		node[name] = v
	}
	// Skip identical repeats (DevInfo is sent at the start of every session).
	if last, err := s.store.ListInventorySnapshots(ctx, deviceID, Page{Limit: 20}); err == nil {
		for _, sn := range last {
			if sn.CommandID == "" && sn.Source == CommandDeviceInformation && maps.Equal(sn.Extra, extra) {
				return nil
			}
			if sn.CommandID == "" && sn.Source == CommandDeviceInformation {
				break
			}
		}
	}
	now := s.now()
	snap := &InventorySnapshot{
		ID:           s.newID(),
		DeviceID:     deviceID,
		Source:       CommandDeviceInformation,
		CollectedAt:  now,
		Manufacturer: node["Man"],
		Model:        node["Mod"],
		Extra:        extra,
	}
	if err := s.store.AddInventorySnapshot(ctx, snap); err != nil {
		return fmt.Errorf("device: devinfo snapshot: %w", err)
	}
	if m := node["Mod"]; m != "" && dev.Model != m {
		dev.Model = m
		dev.UpdatedAt = now
		if err := s.store.UpdateDevice(ctx, dev); err != nil {
			return fmt.Errorf("device: devinfo update: %w", err)
		}
	}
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
