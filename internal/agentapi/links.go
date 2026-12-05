package agentapi

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Serial-spoofing protection
//
// core (types_agent.go, "Device unification") links an agent to the newest
// device with the same platform and serial. Anyone holding an unbound agent
// token could then claim the serial of a real MDM-managed Mac or PC and
// attach fake inventory to it (docs/merge-patchops.md, risk 5). This
// package therefore narrows rule 2:
//
//  1. Token bound to a device (AgentEnrollmentToken.DeviceID, as created
//     for MDM-driven installs or by an admin for one device): the agent is
//     linked to exactly that device (a reported serial that contradicts the
//     device's serial is refused).
//  2. Unbound token, serial matches an agent-only (unmanaged) device that
//     has NO active agent: linked to it (reinstall after revoke/uninstall).
//  3. Unbound token, no device with that serial: a new agent-only device.
//  4. Unbound token, serial matches a managed (MDM) device, or only
//     agent-only devices that still have an active agent: the agent gets a
//     separate placeholder device (status unmanaged, Identifier
//     "agent:<agent ID>", NO serial number, so neither the posture merge
//     nor MDM adoption correlates it) and a PendingLink is recorded. Its
//     inventory is stored on the placeholder with the claimed serial only
//     in Extra["claimed_serial"]. An admin approves the link
//     (ApproveLink), which moves the agent to the device, replaces that
//     device's previous agent and deletes the placeholder; or deletes the
//     agent (AgentService.Delete) to reject it.
//
// Pending links are stored on the agent itself (core.Agent.PendingLink,
// migration 0005). Before that they lived in the settings document
// SettingPendingLinks; 0005 moves the rows over and deletes the document.

// SettingPendingLinks is the settings key of the pre-0005 pending-link
// document (map agent ID -> PendingLink). Only migration 0005 reads it.
//
// Deprecated: pending links are core.Agent.PendingLink.
const SettingPendingLinks = "agent.pending_links"

// PendingLink is an agent waiting for an admin to confirm which device it
// belongs to (the list form of core.Agent.PendingLink).
type PendingLink struct {
	AgentID string `json:"agent_id"`
	// DeviceID is the placeholder device the agent reports to meanwhile.
	DeviceID string `json:"device_id"`
	// CandidateDeviceID is the existing device with the claimed serial.
	CandidateDeviceID string        `json:"candidate_device_id"`
	Platform          core.Platform `json:"platform"`
	ClaimedSerial     string        `json:"claimed_serial"`
	Hostname          string        `json:"hostname"`
	CreatedAt         time.Time     `json:"created_at"`
}

// LinkApprover is implemented by *Service. internal/server adapts it to
// api.AgentLinkService (GET agents/pending-links, POST agents/{id}/link,
// DELETE agents/{id}/pending-link).
type LinkApprover interface {
	// PendingLinks lists active agents waiting for a link decision
	// (oldest first).
	PendingLinks(ctx context.Context) ([]PendingLink, error)
	// ApproveLink links a pending agent to deviceID ("" = the candidate):
	// the device must exist and have the agent's platform. The device's
	// other active agents are replaced, the placeholder device is deleted.
	// ErrNotFound when the agent has no pending link. Audited
	// "agent.link_approved".
	ApproveLink(ctx context.Context, agentID, deviceID string) (*core.Agent, error)
	// RejectLink refuses a pending link: the agent registration is revoked
	// (certificate too) and deleted, and its placeholder device removed.
	// ErrNotFound when the agent has no pending link. Audited
	// "agent.link_rejected" and "agent.deleted".
	RejectLink(ctx context.Context, agentID string) error
}

func pendingLinkOf(a *core.Agent) PendingLink {
	return PendingLink{AgentID: a.ID, DeviceID: a.DeviceID, CandidateDeviceID: a.PendingLink.CandidateDeviceID,
		Platform: a.Platform, ClaimedSerial: a.PendingLink.ClaimedSerial, Hostname: a.Hostname, CreatedAt: a.PendingLink.RequestedAt}
}

// PendingLinks implements LinkApprover. Revoked agents are not listed.
func (s *Service) PendingLinks(ctx context.Context) ([]PendingLink, error) {
	out := []PendingLink{}
	for off := 0; ; off += core.MaxPageLimit {
		list, err := s.cfg.Store.ListAgents(ctx, core.AgentFilter{Status: core.AgentStatusActive, PendingLink: true,
			Page: core.Page{Limit: core.MaxPageLimit, Offset: off}})
		if err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].PendingLink != nil {
				out = append(out, pendingLinkOf(&list[i]))
			}
		}
		if len(list) < core.MaxPageLimit {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].AgentID < out[j].AgentID
	})
	return out, nil
}

// RejectLink implements LinkApprover.
// The check and the deletion run under s.mu, as ApproveLink does, so a
// concurrent approval and rejection cannot both take effect.
func (s *Service) RejectLink(ctx context.Context, agentID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	a, err := s.cfg.Store.GetAgent(ctx, agentID)
	if err != nil {
		return err
	}
	if a.PendingLink == nil || a.Status != core.AgentStatusActive {
		return fmt.Errorf("agent %s has no pending link: %w", agentID, core.ErrNotFound)
	}
	p := *a.PendingLink
	if err := s.lockEngagedFor(ctx, a.DeviceID); err != nil {
		return err
	}
	if err := s.deleteLocked(ctx, a); err != nil {
		return err
	}
	s.audit(ctx, "agent.link_rejected", "agent", a.ID, map[string]string{
		"device_id": a.DeviceID, "candidate_device_id": p.CandidateDeviceID, "serial_number": p.ClaimedSerial})
	return nil
}

// ApproveLink implements LinkApprover.
func (s *Service) ApproveLink(ctx context.Context, agentID, deviceID string) (*core.Agent, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, invalidf("agent id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer core.LockRemoteLocks()()
	a, err := s.cfg.Store.GetAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if a.PendingLink == nil {
		return nil, fmt.Errorf("agent %s has no pending link: %w", agentID, core.ErrNotFound)
	}
	p := pendingLinkOf(a)
	if a.Status != core.AgentStatusActive {
		return nil, invalidf("agent %s is revoked", a.ID)
	}
	if deviceID == "" {
		deviceID = p.CandidateDeviceID
	}
	target, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if target.Platform != a.Platform {
		return nil, invalidf("device %s is %s, agent is %s", target.ID, target.Platform, a.Platform)
	}
	if target.ID == a.DeviceID {
		return nil, invalidf("the agent already reports to device %s", target.ID)
	}
	// Remote lock (issue #19): approving would revoke the target's current
	// agent (replaceOthers) — if that computer is locked it would never get
	// its unlock. Unlock it first.
	if err := core.RemoteLockEngagedOn(ctx, s.cfg.Store, target.ID, lockConfirmName(target)); err != nil {
		return nil, err
	}
	placeholder := a.DeviceID
	// A lock applied through the placeholder follows the agent.
	movedLock, err := core.MoveRemoteLock(ctx, s.cfg.Store, placeholder, target.ID, s.now())
	if err != nil {
		return nil, err
	}
	a.DeviceID = target.ID
	a.PendingLink = nil
	a.UpdatedAt = s.now()
	if err := s.cfg.Store.UpdateAgent(ctx, a); err != nil {
		if movedLock != nil { // the agent stayed: its lock goes back with it
			if _, merr := core.MoveRemoteLock(ctx, s.cfg.Store, target.ID, placeholder, s.now()); merr != nil {
				s.cfg.Log.Error("agentapi: remote lock not moved back", "lock", movedLock.ID, "err", merr)
			}
		}
		return nil, err
	}
	if movedLock != nil {
		s.audit(ctx, "remote_lock.moved", "device", target.ID, map[string]string{
			"lock_id": movedLock.ID, "from_device_id": placeholder, "agent_id": a.ID, "reason": "agent link approved"})
	}
	s.replaceOthers(ctx, target.ID, a.ID)
	s.deleteOrphanPlaceholder(ctx, placeholder)
	s.audit(ctx, "agent.link_approved", "agent", a.ID, map[string]string{
		"device_id": target.ID, "placeholder_device_id": placeholder, "serial_number": p.ClaimedSerial})
	return a, nil
}

// deleteOrphanPlaceholder deletes an agent-only device that no agent
// references any more — never one with an engaged remote lock. Callers hold
// s.mu and core.LockRemoteLocks.
func (s *Service) deleteOrphanPlaceholder(ctx context.Context, deviceID string) {
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil || d.Status != core.DeviceStatusUnmanaged {
		return
	}
	if err := core.RemoteLockEngagedOn(ctx, s.cfg.Store, deviceID, lockConfirmName(d)); err != nil {
		s.cfg.Log.Warn("agentapi: agent-only device kept (remote lock)", "device", deviceID, "err", err)
		return
	}
	left, err := s.cfg.Store.ListAgents(ctx, core.AgentFilter{DeviceID: deviceID, Page: core.Page{Limit: 1}})
	if err != nil || len(left) > 0 {
		return
	}
	if err := s.cfg.Store.DeleteDevice(ctx, deviceID); err != nil && !errors.Is(err, core.ErrNotFound) {
		s.cfg.Log.Warn("agentapi: delete agent-only device", "device", deviceID, "err", err)
		return
	}
	if l, _ := s.loadRecord(ctx, deviceID); l != nil && !l.Forgotten {
		_ = s.cfg.Store.PutSetting(ctx, remoteLockSettingPrefix+deviceID, []byte("null"), s.now())
	}
}
