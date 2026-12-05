package core

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Ordinode Agent merge (docs/merge-patchops.md, D2): adoption of agent-only
// (DeviceStatusUnmanaged) devices by MDM enrollment, and the enrollment
// hooks.
//
// Adoption rule. An unmanaged Device is created by the agent service when an
// agent enrolls with a token that is not bound to a device. Anyone holding
// such a token can claim any serial number, so merging that Device into an
// MDM-managed one only because the serials match would let a fake agent
// attach its inventory to a real, managed computer (serial spoofing). The
// MDM enrollment therefore adopts (or later merges) an unmanaged Device with
// the same platform and NormalizeSerial only when
//
//   - an admin approved it: Device.ReenrollAllowedUntil of the unmanaged
//     device is set and not expired (POST /devices/{id}/allow-reenroll; the
//     approval is used up), or
//   - every agent ever registered on it enrolled with a token bound to that
//     very device (AgentEnrollmentToken.DeviceID == Device.ID), i.e. an
//     admin explicitly vouched for the device when creating the token.
//     A Device without any agent qualifies too (nothing was claimed).
//
// Otherwise the MDM enrollment creates (or keeps) its own Device and the
// refusal is audited ("device.adoption_refused") so an admin can approve the
// merge. Posture still correlates both records by serial for reporting; it
// only never attaches agent data to the MDM device on its own.

// fleetStore returns the FleetStore side of the store (nil without one).
func (b *base) fleetStore() FleetStore {
	fs, _ := b.store.(FleetStore)
	return fs
}

// adoptionCandidate returns the unmanaged Device of platform+serial that
// the MDM enrollment of device selfID ("" while creating) may adopt, or nil.
// A refusal is audited. Errors other than "store does not support it" are
// returned.
func (b *base) adoptionCandidate(ctx context.Context, platform Platform, serial, selfID string, now time.Time) (*Device, error) {
	fs := b.fleetStore()
	if fs == nil || NormalizeSerial(serial) == "" {
		return nil, nil
	}
	devs, err := fs.ListDevicesBySerial(ctx, platform, serial)
	if errors.Is(err, ErrNotImplemented) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("adoption: devices by serial: %w", err)
	}
	for i := range devs {
		d := &devs[i]
		if d.ID == selfID || d.Status != DeviceStatusUnmanaged || d.Platform != platform {
			continue
		}
		ok, reason, err := b.adoptionAllowed(ctx, fs, d, now)
		if err != nil {
			return nil, err
		}
		if ok {
			return d, nil
		}
		b.log.Warn("agent-only device with the same serial not merged into the MDM device (not approved)",
			"unmanaged_device_id", d.ID, "mdm_device_id", selfID, "platform", platform, "reason", reason)
		b.audit(ctx, "device.adoption_refused", "device", d.ID, map[string]string{
			"platform": string(platform), "serial": NormalizeSerial(serial), "mdm_device_id": selfID, "reason": reason,
		})
		return nil, nil // only the newest unmanaged device is considered
	}
	return nil, nil
}

// adoptionAllowed applies the adoption rule above to the unmanaged device d.
func (b *base) adoptionAllowed(ctx context.Context, fs FleetStore, d *Device, now time.Time) (bool, string, error) {
	if d.ReenrollAllowedUntil != nil && now.Before(*d.ReenrollAllowedUntil) {
		return true, "approved", nil
	}
	for off := 0; ; off += MaxPageLimit {
		agents, err := fs.ListAgents(ctx, AgentFilter{DeviceID: d.ID, Page: Page{Limit: MaxPageLimit, Offset: off}})
		if errors.Is(err, ErrNotImplemented) {
			return false, "agents unknown", nil
		}
		if err != nil {
			return false, "", fmt.Errorf("adoption: list agents: %w", err)
		}
		for _, a := range agents {
			if a.EnrollmentTokenID == "" {
				return false, "agent enrolled without a device-bound token", nil
			}
			t, err := fs.GetAgentToken(ctx, a.EnrollmentTokenID)
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotImplemented) {
				return false, "agent enrollment token unknown", nil
			}
			if err != nil {
				return false, "", fmt.Errorf("adoption: agent token: %w", err)
			}
			if t.DeviceID != d.ID {
				return false, "agent enrolled with a token not bound to this device", nil
			}
		}
		if len(agents) < MaxPageLimit {
			return true, "device-bound agent tokens", nil
		}
	}
}

// mergeUnmanaged merges the adoptable unmanaged device of dev's serial into
// dev (an MDM device whose serial number just became known, e.g. from a
// Windows DeviceInformation answer): the agents move to dev, the newest
// agent inventory snapshot is copied, and the agent-only device is deleted.
// Best effort: failures are logged. Caller holds dev's lock.
func (b *base) mergeUnmanaged(ctx context.Context, dev *Device) {
	switch dev.Status {
	case DeviceStatusPending, DeviceStatusEnrolled:
	default:
		return
	}
	fs := b.fleetStore()
	if fs == nil {
		return
	}
	cand, err := b.adoptionCandidate(ctx, dev.Platform, dev.SerialNumber, dev.ID, b.now())
	if err != nil {
		b.log.Warn("merge of agent-only device skipped", "device_id", dev.ID, "err", err)
		return
	}
	if cand == nil {
		return
	}
	unlock := b.locks.lock(deviceLockKey(cand.ID))
	defer unlock()
	u, err := b.store.GetDevice(ctx, cand.ID)
	if err != nil || u.Status != DeviceStatusUnmanaged {
		return // gone or adopted meanwhile
	}
	// The remote lock (issue #19) follows the agents to the MDM record, after
	// all of them moved; a failure half-way moves the moved agents back, so
	// a lock and the agent enforcing it are never separated. Held until the
	// agent-only record is gone.
	settings, _ := b.store.(RemoteLockSettings)
	unlockRL := LockRemoteLocks()
	defer unlockRL()
	if src, _ := loadRemoteLockRecord(ctx, settings, u.ID); src != nil && !src.Forgotten && src.ID != "" {
		if err := RemoteLockEngagedOn(ctx, settings, dev.ID, dev.DeviceName); err != nil {
			// Both records locked (should not happen): keep them apart rather
			// than drop a lock.
			b.log.Warn("merge of agent-only device skipped: remote lock", "device_id", dev.ID, "merged_device_id", u.ID, "err", err)
			return
		}
	}
	var moved int
	var movedAgents []Agent
	for {
		agents, err := fs.ListAgents(ctx, AgentFilter{DeviceID: u.ID, Page: Page{Limit: MaxPageLimit}})
		if err != nil {
			b.log.Warn("merge of agent-only device: list agents failed", "device_id", u.ID, "err", err)
			b.unmoveAgents(ctx, fs, movedAgents, u.ID)
			return
		}
		if len(agents) == 0 {
			break
		}
		for i := range agents {
			a := agents[i]
			a.DeviceID = dev.ID
			a.UpdatedAt = b.now()
			if err := fs.UpdateAgent(ctx, &a); err != nil {
				b.log.Warn("merge of agent-only device: agent not moved", "agent_id", a.ID, "err", err)
				b.unmoveAgents(ctx, fs, movedAgents, u.ID)
				return
			}
			movedAgents = append(movedAgents, a)
			moved++
		}
	}
	movedLock, err := MoveRemoteLock(ctx, settings, u.ID, dev.ID, b.now())
	if err != nil {
		b.log.Warn("merge of agent-only device: remote lock not moved, agents moved back", "device_id", dev.ID, "err", err)
		b.unmoveAgents(ctx, fs, movedAgents, u.ID)
		return
	}
	if movedLock != nil {
		b.audit(ctx, "remote_lock.moved", "device", dev.ID, map[string]string{
			"lock_id": movedLock.ID, "from_device_id": u.ID, "reason": "agent-only device adopted by MDM"})
	}
	// Keep the latest agent inventory so posture does not lose it until the
	// agent uploads again.
	if snaps, err := b.store.ListInventorySnapshots(ctx, u.ID, Page{Limit: 50}); err == nil {
		for _, s := range snaps {
			if s.Source != InventorySourceAgent {
				continue
			}
			c := s
			c.ID = b.newID()
			c.DeviceID = dev.ID
			if err := b.store.AddInventorySnapshot(ctx, &c); err != nil {
				b.log.Warn("merge of agent-only device: inventory not copied", "device_id", dev.ID, "err", err)
			}
			break
		}
	}
	if err := RemoteLockEngagedOn(ctx, settings, u.ID, u.DeviceName); err != nil {
		b.log.Warn("merge of agent-only device: device kept (remote lock)", "device_id", u.ID, "err", err)
		return
	}
	if err := b.store.DeleteDevice(ctx, u.ID); err != nil {
		b.log.Warn("merge of agent-only device: device not deleted", "device_id", u.ID, "err", err)
		return
	}
	b.audit(ctx, "device.adopted", "device", dev.ID, map[string]string{
		"from": "agent", "merged_device_id": u.ID, "agents_moved": fmt.Sprint(moved),
		"platform": string(dev.Platform), "serial": NormalizeSerial(dev.SerialNumber),
	})
}

// unmoveAgents moves agents back to deviceID after a failed merge (best
// effort, logged).
func (b *base) unmoveAgents(ctx context.Context, fs FleetStore, agents []Agent, deviceID string) {
	for i := range agents {
		a := agents[i]
		a.DeviceID = deviceID
		a.UpdatedAt = b.now()
		if err := fs.UpdateAgent(ctx, &a); err != nil {
			b.log.Error("merge of agent-only device: agent not moved back", "agent_id", a.ID, "err", err)
		}
	}
}

// runEnrollmentHooks calls every EnrollmentHook for dev. Best effort: errors
// are logged. Must be called without holding any device lock (hooks may
// enqueue commands).
func (b *base) runEnrollmentHooks(ctx context.Context, dev *Device) {
	if len(b.hooks) == 0 || dev == nil {
		return
	}
	hctx := context.WithoutCancel(ctx)
	for _, h := range b.hooks {
		if h == nil {
			continue
		}
		d := *dev
		if err := h.DeviceEnrolled(hctx, &d); err != nil {
			if errors.Is(err, ErrNotImplemented) {
				b.log.Debug("enrollment hook not available", "device_id", dev.ID, "err", err)
				continue
			}
			b.log.Warn("enrollment hook failed", "device_id", dev.ID, "err", err)
		}
	}
}

// AgentLinker is implemented by the core DeviceService (assert it on
// Services.Devices). It is the admin approval of the agent-to-device link
// (POST /api/v1/agents/{id}/link): without a device-bound token an agent is
// never linked to an existing device by serial number alone.
type AgentLinker interface {
	// LinkAgent moves the agent to deviceID (same platform; ErrInvalid
	// otherwise, ErrNotFound for an unknown agent or device, ErrConflict if
	// the agent is revoked or the device already has another active agent).
	// When the agent leaves an agent-only (unmanaged) device that has no
	// agent left, the newest agent inventory snapshot is copied to deviceID
	// and the agent-only device is deleted. A pending link
	// (Agent.PendingLink) is cleared: the admin decided. Audited
	// "agent.linked".
	LinkAgent(ctx context.Context, agentID, deviceID string) (*Agent, error)
}

var _ AgentLinker = (*deviceService)(nil)

// LinkAgent implements AgentLinker.
func (s *deviceService) LinkAgent(ctx context.Context, agentID, deviceID string) (*Agent, error) {
	fs := s.fleetStore()
	if fs == nil {
		return nil, ErrNotImplemented
	}
	if agentID == "" || deviceID == "" {
		return nil, fmt.Errorf("link agent: agent and device_id required: %w", ErrInvalid)
	}
	a, err := fs.GetAgent(ctx, agentID)
	if err != nil {
		return nil, fmt.Errorf("link agent: %w", err)
	}
	if a.DeviceID == deviceID {
		return a, nil
	}
	// Lock both devices in a fixed order.
	first, second := a.DeviceID, deviceID
	if second < first {
		first, second = second, first
	}
	unlock1 := s.locks.lock(deviceLockKey(first))
	defer unlock1()
	unlock2 := s.locks.lock(deviceLockKey(second))
	defer unlock2()

	if a, err = fs.GetAgent(ctx, agentID); err != nil { // re-read under the locks
		return nil, fmt.Errorf("link agent: %w", err)
	}
	if a.Status != AgentStatusActive {
		return nil, fmt.Errorf("link agent: agent %s is %s: %w", a.ID, a.Status, ErrConflict)
	}
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, fmt.Errorf("link agent: device: %w", err)
	}
	if dev.Platform != a.Platform {
		return nil, fmt.Errorf("link agent: agent is %s, device is %s: %w", a.Platform, dev.Platform, ErrInvalid)
	}
	if dev.Status == DeviceStatusUnenrolled {
		return nil, fmt.Errorf("link agent: device %s is unenrolled: %w", dev.ID, ErrConflict)
	}
	others, err := fs.ListAgents(ctx, AgentFilter{DeviceID: dev.ID, Status: AgentStatusActive, Page: Page{Limit: 10}})
	if err != nil {
		return nil, fmt.Errorf("link agent: list agents: %w", err)
	}
	for _, o := range others {
		if o.ID != a.ID {
			return nil, fmt.Errorf("link agent: device %s already has active agent %s (revoke it first): %w", dev.ID, o.ID, ErrConflict)
		}
	}
	from := a.DeviceID
	pending := a.PendingLink
	// The remote lock (issue #19) follows the agent that enforces it; a
	// target with its own engaged lock refuses the move (409).
	settings, _ := s.store.(RemoteLockSettings)
	unlockRL := LockRemoteLocks()
	defer unlockRL()
	movedLock, err := MoveRemoteLock(ctx, settings, from, dev.ID, s.now())
	if err != nil {
		return nil, fmt.Errorf("link agent: %w", err)
	}
	a.DeviceID = dev.ID
	a.PendingLink = nil // an admin decided where the agent belongs
	a.UpdatedAt = s.now()
	if err := fs.UpdateAgent(ctx, a); err != nil {
		if movedLock != nil { // put the lock back with the agent
			if _, merr := MoveRemoteLock(ctx, settings, dev.ID, from, s.now()); merr != nil {
				s.log.Error("link agent: remote lock not moved back", "lock_id", movedLock.ID, "err", merr)
			}
		}
		return nil, fmt.Errorf("link agent: %w", err)
	}
	if movedLock != nil {
		s.audit(ctx, "remote_lock.moved", "device", dev.ID, map[string]string{
			"lock_id": movedLock.ID, "from_device_id": from, "agent_id": a.ID, "reason": "agent linked to another device"})
	}
	details := map[string]string{
		"device_id": dev.ID, "from_device_id": from, "platform": string(dev.Platform),
		"agent_serial": NormalizeSerial(a.SerialNumber), "device_serial": NormalizeSerial(dev.SerialNumber),
	}
	if pending != nil {
		details["pending_candidate_device_id"] = pending.CandidateDeviceID
	}
	if old, err := s.store.GetDevice(ctx, from); err == nil && old.Status == DeviceStatusUnmanaged {
		left, err := fs.ListAgents(ctx, AgentFilter{DeviceID: from, Page: Page{Limit: 1}})
		if err == nil && len(left) == 0 {
			if snaps, err := s.store.ListInventorySnapshots(ctx, from, Page{Limit: 50}); err == nil {
				for _, sn := range snaps {
					if sn.Source == InventorySourceAgent {
						c := sn
						c.ID, c.DeviceID = s.newID(), dev.ID
						if err := s.store.AddInventorySnapshot(ctx, &c); err != nil {
							s.log.Warn("link agent: inventory not copied", "device_id", dev.ID, "err", err)
						}
						break
					}
				}
			}
			if err := RemoteLockEngagedOn(ctx, settings, from, old.DeviceName); err != nil {
				s.log.Warn("link agent: agent-only device kept (remote lock)", "device_id", from, "err", err)
			} else if err := s.store.DeleteDevice(ctx, from); err != nil {
				s.log.Warn("link agent: agent-only device not deleted", "device_id", from, "err", err)
			} else {
				_ = clearRemoteLockOnDelete(ctx, settings, from, s.now())
				details["deleted_device_id"] = from
			}
		}
	}
	s.audit(ctx, "agent.linked", "agent", a.ID, details)
	return a, nil
}
