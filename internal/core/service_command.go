package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

type commandService struct{ *base }

// ---------------------------------------------------------------------------
// Internal helpers shared by the services.

// supports reports whether pc accepts t.
func supports(pc PlatformCommands, t CommandType) bool {
	return pc != nil && slices.Contains(pc.SupportedCommands(), t)
}

// buildAndStore builds a command for dev and stores it as queued (no
// notification). profile must be non-nil iff the command refers to a stored
// profile; req.ProfileID is set from it.
func (b *base) buildAndStore(ctx context.Context, dev *Device, req CommandRequest, profile *Profile) (*Command, error) {
	pc := b.platforms[dev.Platform]
	if pc == nil {
		return nil, fmt.Errorf("command: platform %q cannot receive commands: %w", dev.Platform, ErrInvalid)
	}
	if !supports(pc, req.Type) {
		return nil, fmt.Errorf("command: type %q not supported on %s: %w", req.Type, dev.Platform, ErrInvalid)
	}
	if profile != nil {
		if profile.Platform != dev.Platform {
			return nil, fmt.Errorf("command: profile platform %q != device platform %q: %w", profile.Platform, dev.Platform, ErrInvalid)
		}
		req.ProfileID = profile.ID
	} else {
		req.ProfileID = ""
	}
	now := b.now()
	cmd := &Command{
		ID:        b.newID(),
		DeviceID:  dev.ID,
		Platform:  dev.Platform,
		Type:      req.Type,
		Status:    CommandQueued,
		ProfileID: req.ProfileID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	id := cmd.ID
	if err := pc.BuildCommand(cmd, req, profile); err != nil {
		return nil, wrapInvalid("command: build "+string(req.Type), err)
	}
	// BuildCommand must not change identity fields.
	cmd.ID, cmd.CreatedAt, cmd.UpdatedAt = id, now, now
	cmd.DeviceID, cmd.Platform, cmd.Type, cmd.Status, cmd.ProfileID = dev.ID, dev.Platform, req.Type, CommandQueued, req.ProfileID
	if err := b.store.CreateCommand(ctx, cmd); err != nil {
		return nil, fmt.Errorf("command: store: %w", err)
	}
	b.audit(ctx, "command.queued", "command", cmd.ID, map[string]string{
		"device_id":  dev.ID,
		"type":       string(cmd.Type),
		"profile_id": cmd.ProfileID,
	})
	return cmd, nil
}

// queueProfileInstall enqueues InstallProfile of p for dev and marks the
// assignment (if any) pending with LastCommandID. Older still-queued
// (never delivered) install/remove commands of the same profile are
// canceled first, so repeated reconciliation does not pile up commands.
// Caller holds the device lock.
func (b *base) queueProfileInstall(ctx context.Context, dev *Device, p *Profile) (*Command, error) {
	b.cancelQueuedProfileCommands(ctx, dev.ID, p.ID)
	cmd, err := b.buildAndStore(ctx, dev, CommandRequest{Type: CommandInstallProfile}, p)
	if err != nil {
		return nil, err
	}
	a, err := b.store.GetAssignment(ctx, p.ID, dev.ID)
	if err == nil {
		a.Status = AssignmentPending
		a.LastCommandID = cmd.ID
		a.UpdatedAt = b.now()
		if err := b.store.UpdateAssignment(ctx, a); err != nil {
			b.log.Warn("assignment update failed", "profile_id", p.ID, "device_id", dev.ID, "err", err)
		}
	} else if !errors.Is(err, ErrNotFound) {
		b.log.Warn("assignment lookup failed", "profile_id", p.ID, "device_id", dev.ID, "err", err)
	}
	return cmd, nil
}

// queueProfileRemove enqueues RemoveProfile of p for dev (after canceling
// still-queued commands for that profile). Caller holds the device lock.
func (b *base) queueProfileRemove(ctx context.Context, dev *Device, p *Profile) (*Command, error) {
	b.cancelQueuedProfileCommands(ctx, dev.ID, p.ID)
	return b.buildAndStore(ctx, dev, CommandRequest{Type: CommandRemoveProfile}, p)
}

// cancelQueuedProfileCommands cancels InstallProfile/RemoveProfile commands
// of profileID on deviceID that are still queued (never delivered).
func (b *base) cancelQueuedProfileCommands(ctx context.Context, deviceID, profileID string) {
	if profileID == "" {
		return
	}
	for {
		cmds, err := b.store.ListCommands(ctx, CommandFilter{
			DeviceID: deviceID, ProfileID: profileID, Statuses: []CommandStatus{CommandQueued},
			Page: Page{Limit: MaxPageLimit},
		})
		if err != nil {
			b.log.Warn("list queued commands failed", "device_id", deviceID, "err", err)
			return
		}
		canceled := 0
		for i := range cmds {
			c := &cmds[i]
			if c.ProfileID != profileID || (c.Type != CommandInstallProfile && c.Type != CommandRemoveProfile) {
				continue
			}
			if b.cancelCommand(ctx, c, "superseded") == nil {
				canceled++
			}
		}
		// Canceled commands drop out of the filter; another page only if a
		// full page was entirely canceled.
		if len(cmds) < MaxPageLimit || canceled < len(cmds) {
			return
		}
	}
}

// cancelCommand marks c canceled and audits. Caller holds the device lock.
func (b *base) cancelCommand(ctx context.Context, c *Command, reason string) error {
	now := b.now()
	from := c.Status
	c.Status = CommandCanceled
	c.UpdatedAt = now
	c.CompletedAt = timePtr(now)
	if err := b.store.UpdateCommandIfStatus(ctx, c, from); err != nil {
		b.log.Warn("cancel command failed", "command_id", c.ID, "err", err)
		return fmt.Errorf("command: cancel: %w", err)
	}
	b.audit(ctx, "command.canceled", "command", c.ID, map[string]string{
		"device_id": c.DeviceID, "type": string(c.Type), "reason": reason,
	})
	return nil
}

// cancelDeliverable cancels every deliverable command of deviceID. Caller
// holds the device lock.
func (b *base) cancelDeliverable(ctx context.Context, deviceID, reason string) error {
	for {
		cmds, err := b.store.NextCommands(ctx, deviceID, deliverableStatuses, MaxPageLimit)
		if err != nil {
			return fmt.Errorf("command: list deliverable: %w", err)
		}
		if len(cmds) == 0 {
			return nil
		}
		for i := range cmds {
			if err := b.cancelCommand(ctx, &cmds[i], reason); err != nil {
				return err
			}
		}
		if len(cmds) < MaxPageLimit {
			return nil
		}
	}
}

// ---------------------------------------------------------------------------
// CommandService

// Enqueue implements CommandService.
func (s *commandService) Enqueue(ctx context.Context, deviceID string, req CommandRequest) (*Command, error) {
	if req.Type == "" {
		return nil, fmt.Errorf("command: type required: %w", ErrInvalid)
	}
	unlock := s.locks.lock(deviceLockKey(deviceID))
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("command: device: %w", err)
	}
	switch {
	case dev.Status == DeviceStatusUnenrolling && req.Type == CommandUnenroll:
		def := s.unenrollRequest(dev)
		if req.ProfileIdentifier == "" {
			req.ProfileIdentifier = def.ProfileIdentifier
		}
	case dev.Status == DeviceStatusUnenrolling:
		unlock()
		return nil, fmt.Errorf("command: device %s is unenrolling: %w", dev.ID, ErrConflict)
	case dev.Status != DeviceStatusEnrolled:
		unlock()
		return nil, fmt.Errorf("command: device %s is %s, not enrolled: %w", dev.ID, dev.Status, ErrConflict)
	case req.Type == CommandUnenroll:
		unlock()
		return nil, fmt.Errorf("command: use the device unenroll action to unenroll: %w", ErrInvalid)
	}
	if err := validateCommandRequest(dev.Platform, req); err != nil {
		unlock()
		return nil, err
	}
	var profile *Profile
	if req.ProfileID != "" {
		profile, err = s.store.GetProfile(ctx, req.ProfileID)
		if err != nil {
			unlock()
			if errors.Is(err, ErrNotFound) {
				return nil, fmt.Errorf("command: profile %s does not exist: %w", req.ProfileID, ErrInvalid)
			}
			return nil, fmt.Errorf("command: profile: %w", err)
		}
	}
	var cmd *Command
	if profile != nil && req.Type == CommandInstallProfile {
		cmd, err = s.queueProfileInstall(ctx, dev, profile)
	} else {
		cmd, err = s.buildAndStore(ctx, dev, req, profile)
	}
	unlock()
	if err != nil {
		return nil, err
	}
	s.notify(ctx, dev)
	return cmd, nil
}

// validateCommandRequest does platform-independent argument checks; the
// PlatformCommands implementation does the rest.
func validateCommandRequest(p Platform, req CommandRequest) error {
	if p == PlatformWindows {
		if req.Type == CommandDeviceLock {
			return fmt.Errorf("command: remote lock is not supported on Windows devices: %w", ErrInvalid)
		}
		if req.PIN != "" || req.Message != "" || req.PhoneNumber != "" {
			return fmt.Errorf("command: pin, message and phone_number are not supported on Windows devices: %w", ErrInvalid)
		}
	}
	switch req.Type {
	case CommandDeviceLock:
		if p == PlatformMacOS && !sixDigits(req.PIN) {
			return fmt.Errorf("command: DeviceLock requires a 6-digit PIN: %w", ErrInvalid)
		}
	case CommandEraseDevice:
		if p == PlatformMacOS && req.PIN != "" && !sixDigits(req.PIN) {
			return fmt.Errorf("command: PIN must be 6 digits: %w", ErrInvalid)
		}
	case CommandInstallProfile:
		if req.ProfileID == "" {
			return fmt.Errorf("command: InstallProfile requires profile_id: %w", ErrInvalid)
		}
	case CommandRemoveProfile:
		if req.ProfileID == "" && (p != PlatformMacOS || req.ProfileIdentifier == "") {
			return fmt.Errorf("command: RemoveProfile requires profile_id (or profile_identifier on macOS): %w", ErrInvalid)
		}
	case CommandWindowsRaw:
		if p != PlatformWindows {
			return fmt.Errorf("command: WindowsRaw is Windows only: %w", ErrInvalid)
		}
		if len(req.WindowsOps) == 0 {
			return fmt.Errorf("command: WindowsRaw requires windows_ops: %w", ErrInvalid)
		}
		for i, op := range req.WindowsOps {
			switch op.Verb {
			case VerbGet, VerbAdd, VerbReplace, VerbDelete, VerbExec:
			default:
				return fmt.Errorf("command: windows_ops[%d]: unknown verb %q: %w", i, op.Verb, ErrInvalid)
			}
			if op.LocURI == "" {
				return fmt.Errorf("command: windows_ops[%d]: loc_uri required: %w", i, ErrInvalid)
			}
		}
	}
	return nil
}

// sixDigits reports whether pin is exactly six ASCII digits.
func sixDigits(pin string) bool {
	if len(pin) != 6 {
		return false
	}
	for i := 0; i < len(pin); i++ {
		if pin[i] < '0' || pin[i] > '9' {
			return false
		}
	}
	return true
}

// Get implements CommandService.
func (s *commandService) Get(ctx context.Context, id string) (*Command, error) {
	return s.store.GetCommand(ctx, id)
}

// List implements CommandService.
func (s *commandService) List(ctx context.Context, f CommandFilter) ([]Command, error) {
	f.Page = f.Page.Normalize()
	return s.store.ListCommands(ctx, f)
}

// Cancel implements CommandService.
func (s *commandService) Cancel(ctx context.Context, id string) error {
	c, err := s.store.GetCommand(ctx, id)
	if err != nil {
		return err
	}
	unlock := s.locks.lock(deviceLockKey(c.DeviceID))
	defer unlock()
	c, err = s.store.GetCommand(ctx, id) // re-read under the lock
	if err != nil {
		return err
	}
	if c.Status.Terminal() {
		return fmt.Errorf("command: %s already %s: %w", id, c.Status, ErrConflict)
	}
	return s.cancelCommand(ctx, c, "admin")
}

// markSent records a delivery. Caller holds the device lock.
func (b *base) markSent(ctx context.Context, c *Command) error {
	now := b.now()
	from := c.Status
	c.Status = CommandSent
	c.Attempts++
	c.SentAt = timePtr(now)
	c.UpdatedAt = now
	if err := b.store.UpdateCommandIfStatus(ctx, c, from); err != nil {
		return fmt.Errorf("command: mark sent: %w", err)
	}
	return nil
}

// NextForDevice implements CommandService.
func (s *commandService) NextForDevice(ctx context.Context, deviceID string, skipNotNow bool) (*Command, error) {
	statuses := deliverableStatuses
	if skipNotNow {
		statuses = []CommandStatus{CommandQueued, CommandSent}
	}
	c, err := func() (*Command, error) {
		unlock := s.locks.lock(deviceLockKey(deviceID))
		defer unlock()
		cmds, err := s.store.NextCommands(ctx, deviceID, statuses, 1)
		if err != nil {
			return nil, fmt.Errorf("command: next: %w", err)
		}
		if len(cmds) == 0 {
			return nil, fmt.Errorf("command: queue empty for %s: %w", deviceID, ErrNotFound)
		}
		c := cmds[0]
		if err := s.markSent(ctx, &c); err != nil {
			return nil, err
		}
		return &c, nil
	}()
	if err != nil {
		return nil, err
	}
	// Outside the device lock: renderers take their own locks and may
	// enqueue commands themselves.
	s.renderForDelivery(ctx, c)
	return c, nil
}

// renderForDelivery rebuilds c in place with the request a
// CommandDeliveryRenderer supplies (delivery-time secrets such as agent
// install tickets). c has already been stored; the rendered payload is
// only handed to the device. Failures are logged and c is delivered as
// stored (it then carries only placeholders).
func (b *base) renderForDelivery(ctx context.Context, c *Command) {
	if len(b.renderers) == 0 || c == nil {
		return
	}
	pc := b.platforms[c.Platform]
	if pc == nil {
		return
	}
	for _, r := range b.renderers {
		req, err := r.RenderCommandForDelivery(ctx, c)
		if err != nil {
			b.log.Warn("command: delivery rendering failed; delivering the stored command", "command_id", c.ID, "type", c.Type, "err", err)
			return
		}
		if req == nil {
			continue
		}
		out := *c
		out.ApplePayload, out.WindowsOps = nil, nil
		req.Type = c.Type
		req.ProfileID = ""
		if err := pc.BuildCommand(&out, *req, nil); err != nil {
			b.log.Warn("command: delivery rebuild failed; delivering the stored command", "command_id", c.ID, "type", c.Type, "err", err)
			return
		}
		// Only the payload changes.
		c.ApplePayload, c.WindowsOps = out.ApplePayload, out.WindowsOps
		return
	}
}

// PendingForDevice implements CommandService.
func (s *commandService) PendingForDevice(ctx context.Context, deviceID string, limit int) ([]Command, error) {
	if limit <= 0 {
		limit = 10
	}
	out, err := func() ([]Command, error) {
		unlock := s.locks.lock(deviceLockKey(deviceID))
		defer unlock()
		cmds, err := s.store.NextCommands(ctx, deviceID, deliverableStatuses, limit)
		if err != nil {
			return nil, fmt.Errorf("command: pending: %w", err)
		}
		out := make([]Command, 0, len(cmds))
		for i := range cmds {
			if err := s.markSent(ctx, &cmds[i]); err != nil {
				return out, err
			}
			out = append(out, cmds[i])
		}
		return out, nil
	}()
	for i := range out {
		s.renderForDelivery(ctx, &out[i])
	}
	return out, err
}

// ReportResult implements CommandService.
func (s *commandService) ReportResult(ctx context.Context, res CommandResult) error {
	switch res.Status {
	case CommandAcknowledged, CommandError, CommandNotNow:
	default:
		return fmt.Errorf("command: result status %q: %w", res.Status, ErrInvalid)
	}
	if res.CommandID == "" || res.DeviceID == "" {
		return fmt.Errorf("command: result needs command and device id: %w", ErrInvalid)
	}
	unlock := s.locks.lock(deviceLockKey(res.DeviceID))
	defer unlock()

	c, err := s.store.GetCommand(ctx, res.CommandID)
	if err != nil {
		return fmt.Errorf("command: result: %w", err)
	}
	if c.DeviceID != res.DeviceID {
		return fmt.Errorf("command: %s does not belong to device %s: %w", res.CommandID, res.DeviceID, ErrNotFound)
	}
	if c.Status.Terminal() {
		return nil // duplicate report
	}
	now := s.now()
	from := c.Status
	c.UpdatedAt = now
	if res.Raw != nil {
		c.Result = append([]byte(nil), res.Raw...)
	}
	if res.WindowsResults != nil {
		c.WindowsResults = append([]WindowsOpResult(nil), res.WindowsResults...)
	}
	c.ErrorMessage = res.ErrorMessage
	c.Status = res.Status
	if res.Status == CommandNotNow {
		if err := s.store.UpdateCommandIfStatus(ctx, c, from); err != nil {
			if errors.Is(err, ErrConflict) {
				return nil // became terminal meanwhile (e.g. canceled)
			}
			return fmt.Errorf("command: result: %w", err)
		}
		return nil
	}
	c.CompletedAt = timePtr(now)
	if err := s.store.UpdateCommandIfStatus(ctx, c, from); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil // became terminal meanwhile (e.g. canceled)
		}
		return fmt.Errorf("command: result: %w", err)
	}

	details := map[string]string{"device_id": c.DeviceID, "type": string(c.Type), "profile_id": c.ProfileID}
	if res.Status == CommandAcknowledged {
		s.audit(ctx, "command.completed", "command", c.ID, details)
		s.ingestResult(ctx, c)
	} else {
		details["error"] = c.ErrorMessage
		s.audit(ctx, "command.failed", "command", c.ID, details)
	}
	if c.ProfileID != "" && c.Type == CommandInstallProfile {
		s.updateAssignmentFromResult(ctx, c)
	}
	if c.Type == CommandUnenroll {
		s.finishUnenrollAfterCommand(ctx, c)
	}
	return nil
}

// ingestResult parses inventory from an acknowledged command and stores it.
// Failures are logged: the device's answer is already recorded.
func (s *commandService) ingestResult(ctx context.Context, c *Command) {
	pc := s.platforms[c.Platform]
	if pc == nil {
		return
	}
	snap, err := pc.ParseResult(c)
	if err != nil {
		s.log.Warn("command result not parsed", "command_id", c.ID, "type", c.Type, "err", err)
		return
	}
	if snap == nil {
		return
	}
	normalizeDiskEncryption(c.Platform, snap)
	snap.ID = s.newID()
	snap.DeviceID = c.DeviceID
	snap.CommandID = c.ID
	snap.Source = c.Type
	snap.CollectedAt = s.now()
	if err := s.store.AddInventorySnapshot(ctx, snap); err != nil {
		s.log.Warn("inventory snapshot not stored", "command_id", c.ID, "err", err)
		return
	}
	dev, err := s.store.GetDevice(ctx, c.DeviceID)
	if err != nil {
		s.log.Warn("inventory: device lookup failed", "device_id", c.DeviceID, "err", err)
		return
	}
	changed := false
	set := func(dst *string, v string) {
		if v != "" && *dst != v {
			*dst = v
			changed = true
		}
	}
	set(&dev.DeviceName, snap.DeviceName)
	set(&dev.SerialNumber, snap.SerialNumber)
	set(&dev.Model, snap.Model)
	set(&dev.OSVersion, snap.OSVersion)
	if dev.Apple != nil {
		set(&dev.Apple.BuildVersion, snap.BuildVersion)
	}
	if changed {
		dev.UpdatedAt = s.now()
		if err := s.store.UpdateDevice(ctx, dev); err != nil {
			s.log.Warn("inventory: device update failed", "device_id", dev.ID, "err", err)
			return
		}
	}
	if snap.SerialNumber != "" {
		// The serial may now match an agent-only device (service_fleet.go).
		s.mergeUnmanaged(ctx, dev)
	}
}

// updateAssignmentFromResult reflects an InstallProfile outcome in the
// assignment, if the assignment still points at this command (an older
// install superseded by a newer one does not change it).
func (s *commandService) updateAssignmentFromResult(ctx context.Context, c *Command) {
	a, err := s.store.GetAssignment(ctx, c.ProfileID, c.DeviceID)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			s.log.Warn("assignment lookup failed", "profile_id", c.ProfileID, "device_id", c.DeviceID, "err", err)
		}
		return
	}
	if a.LastCommandID != "" && a.LastCommandID != c.ID {
		return
	}
	switch c.Status {
	case CommandAcknowledged:
		a.Status = AssignmentInstalled
		if p, err := s.store.GetProfile(ctx, c.ProfileID); err == nil {
			a.InstalledVersion = p.Version
		}
	case CommandError:
		a.Status = AssignmentFailed
	default:
		return
	}
	a.LastCommandID = c.ID
	a.UpdatedAt = s.now()
	if err := s.store.UpdateAssignment(ctx, a); err != nil {
		s.log.Warn("assignment update failed", "profile_id", a.ProfileID, "device_id", a.DeviceID, "err", err)
	}
}

// normalizeDiskEncryption keeps DiskEncryptionEnabled and the deprecated
// FileVaultEnabled consistent: DiskEncryptionEnabled is always filled;
// FileVaultEnabled only on macOS (a Windows parser that still reports
// BitLocker in FileVaultEnabled is moved over).
func normalizeDiskEncryption(p Platform, snap *InventorySnapshot) {
	if snap.DiskEncryptionEnabled == nil && snap.FileVaultEnabled != nil {
		v := *snap.FileVaultEnabled
		snap.DiskEncryptionEnabled = &v
	}
	if p == PlatformMacOS {
		if snap.FileVaultEnabled == nil && snap.DiskEncryptionEnabled != nil {
			v := *snap.DiskEncryptionEnabled
			snap.FileVaultEnabled = &v
		}
	} else {
		snap.FileVaultEnabled = nil
	}
}
