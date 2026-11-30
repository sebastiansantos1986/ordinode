package agentapi

import (
	"context"
	"errors"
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
// Pending links are stored as one JSON settings document
// (SettingPendingLinks) because the frozen core.Agent has no field for it.

// SettingPendingLinks is the settings key of the pending-link document
// (map agent ID -> PendingLink).
const SettingPendingLinks = "agent.pending_links"

// PendingLink is an agent waiting for an admin to confirm which device it
// belongs to.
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

// LinkApprover is implemented by *Service. The admin API (M6) can reach it
// with a type assertion on core.Services.Agents; the routes are not in the
// frozen api.FleetRoutes yet (see NOTES.md).
type LinkApprover interface {
	// PendingLinks lists agents waiting for a link decision (oldest first).
	PendingLinks(ctx context.Context) ([]PendingLink, error)
	// ApproveLink links a pending agent to deviceID ("" = the candidate):
	// the device must exist and have the agent's platform. The device's
	// other active agents are replaced, the placeholder device is deleted.
	// ErrNotFound when the agent has no pending link. Audited
	// "agent.link_approved".
	ApproveLink(ctx context.Context, agentID, deviceID string) (*core.Agent, error)
}

func (s *Service) loadPendingLinksLocked(ctx context.Context) (map[string]PendingLink, error) {
	m := map[string]PendingLink{}
	if _, err := s.getSetting(ctx, SettingPendingLinks, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]PendingLink{}
	}
	return m, nil
}

func (s *Service) savePendingLinkLocked(ctx context.Context, p PendingLink) error {
	m, err := s.loadPendingLinksLocked(ctx)
	if err != nil {
		return err
	}
	m[p.AgentID] = p
	return s.putSetting(ctx, SettingPendingLinks, m)
}

func (s *Service) removePendingLinkLocked(ctx context.Context, agentID string) error {
	m, err := s.loadPendingLinksLocked(ctx)
	if err != nil {
		return err
	}
	if _, ok := m[agentID]; !ok {
		return nil
	}
	delete(m, agentID)
	return s.putSetting(ctx, SettingPendingLinks, m)
}

func (s *Service) pendingLinkLocked(ctx context.Context, agentID string) (*PendingLink, error) {
	m, err := s.loadPendingLinksLocked(ctx)
	if err != nil {
		return nil, err
	}
	p, ok := m[agentID]
	if !ok {
		return nil, nil
	}
	return &p, nil
}

// PendingLinks implements LinkApprover. Links whose agent no longer exists
// or is revoked are dropped.
func (s *Service) PendingLinks(ctx context.Context) ([]PendingLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.loadPendingLinksLocked(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PendingLink, 0, len(m))
	stale := false
	for id, p := range m {
		a, err := s.cfg.Store.GetAgent(ctx, id)
		if errors.Is(err, core.ErrNotFound) || (err == nil && a.Status != core.AgentStatusActive) {
			delete(m, id)
			stale = true
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if stale {
		if err := s.putSetting(ctx, SettingPendingLinks, m); err != nil {
			s.cfg.Log.Warn("agentapi: prune pending links", "err", err)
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

// ApproveLink implements LinkApprover.
func (s *Service) ApproveLink(ctx context.Context, agentID, deviceID string) (*core.Agent, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, invalidf("agent id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.pendingLinkLocked(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, core.ErrNotFound
	}
	a, err := s.cfg.Store.GetAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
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
	placeholder := a.DeviceID
	a.DeviceID = target.ID
	a.UpdatedAt = s.now()
	if err := s.cfg.Store.UpdateAgent(ctx, a); err != nil {
		return nil, err
	}
	if err := s.removePendingLinkLocked(ctx, a.ID); err != nil {
		return nil, err
	}
	s.replaceOthers(ctx, target.ID, a.ID)
	s.deleteOrphanPlaceholder(ctx, placeholder)
	s.audit(ctx, "agent.link_approved", "agent", a.ID, map[string]string{
		"device_id": target.ID, "placeholder_device_id": placeholder, "serial_number": p.ClaimedSerial})
	return a, nil
}

// deleteOrphanPlaceholder deletes an agent-only device that no agent
// references any more.
func (s *Service) deleteOrphanPlaceholder(ctx context.Context, deviceID string) {
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil || d.Status != core.DeviceStatusUnmanaged {
		return
	}
	left, err := s.cfg.Store.ListAgents(ctx, core.AgentFilter{DeviceID: deviceID, Page: core.Page{Limit: 1}})
	if err != nil || len(left) > 0 {
		return
	}
	if err := s.cfg.Store.DeleteDevice(ctx, deviceID); err != nil && !errors.Is(err, core.ErrNotFound) {
		s.cfg.Log.Warn("agentapi: delete agent-only device", "device", deviceID, "err", err)
	}
}
