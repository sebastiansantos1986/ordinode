package agentapi

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// activeAgent loads an agent that may call the agent API.
func (s *Service) activeAgent(ctx context.Context, agentID string) (*core.Agent, error) {
	a, err := s.cfg.Store.GetAgent(ctx, agentID)
	if errors.Is(err, core.ErrNotFound) {
		return nil, core.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if a.Status != core.AgentStatusActive {
		return nil, core.ErrUnauthorized
	}
	return a, nil
}

// Heartbeat implements core.AgentService.
func (s *Service) Heartbeat(ctx context.Context, agentID string, hb core.AgentHeartbeat) (*core.AgentHeartbeatResult, error) {
	hb = SanitizeHeartbeat(hb)
	a, err := s.activeAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	h := core.AgentHealth{
		AssignedUser:   hb.AssignedUser,
		Model:          hb.Model,
		Architecture:   hb.Architecture,
		DiskEncrypted:  hb.DiskEncrypted,
		UptimeSeconds:  hb.UptimeSeconds,
		LastRebootAt:   hb.LastRebootAt,
		RebootPending:  hb.RebootPending,
		BatteryPercent: hb.BatteryPercent,
		Online:         hb.Online,
		// nil = not reported: keep the previous list.
		InstalledKBs:   a.Health.InstalledKBs,
		InstalledKBsAt: a.Health.InstalledKBsAt,
	}
	if h.AssignedUser == "" {
		h.AssignedUser = a.Health.AssignedUser
	}
	if h.Model == "" {
		h.Model = a.Health.Model
	}
	if h.Architecture == "" {
		h.Architecture = a.Health.Architecture
	}
	if hb.InstalledKBs != nil {
		h.InstalledKBs = hb.InstalledKBs
		at := hb.InstalledKBsAt
		if at == nil || at.After(now.Add(time.Hour)) {
			at = &now
		}
		h.InstalledKBsAt = at
	}
	a.Health = h
	if hb.Hostname != "" {
		a.Hostname = hb.Hostname
	}
	if hb.AgentVersion != "" {
		a.AgentVersion = hb.AgentVersion
	}
	a.LastSeenAt = &now
	a.UpdatedAt = now
	if err := s.cfg.Store.UpdateAgent(ctx, a); err != nil {
		return nil, err
	}
	if err := s.cfg.Store.TouchDevice(ctx, a.DeviceID, now); err != nil && !errors.Is(err, core.ErrNotFound) {
		s.cfg.Log.Warn("agentapi: touch device", "device", a.DeviceID, "err", err)
	}
	pol, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	return &core.AgentHeartbeatResult{Accepted: true, Policy: *pol, RenewCertificate: needsRenewal(a, now)}, nil
}

// Inventory implements core.AgentService.
func (s *Service) Inventory(ctx context.Context, agentID string, inv core.AgentInventory) (*core.AgentInventoryResult, error) {
	inv = SanitizeInventory(inv)
	a, err := s.activeAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	d, err := s.cfg.Store.GetDevice(ctx, a.DeviceID)
	if errors.Is(err, core.ErrNotFound) {
		return nil, core.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	pending, err := s.pendingLinkLocked(ctx, a.ID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	now := s.now()
	snap := &core.InventorySnapshot{
		ID:                    s.cfg.IDs.NewID(),
		DeviceID:              d.ID,
		Source:                core.InventorySourceAgent,
		CollectedAt:           now,
		DeviceName:            a.Hostname,
		SerialNumber:          a.SerialNumber,
		Model:                 a.Health.Model,
		DiskEncryptionEnabled: copyBool(a.Health.DiskEncrypted),
		Extra: map[string]string{
			"agent_id":      a.ID,
			"agent_version": a.AgentVersion,
		},
	}
	if pending != nil {
		// Never let an unconfirmed agent's serial correlate with a real device.
		snap.SerialNumber = ""
		snap.Extra["claimed_serial"] = a.SerialNumber
		snap.Extra["link_status"] = "pending"
	}
	if a.Platform == core.PlatformMacOS {
		snap.Manufacturer = "Apple"
		snap.FileVaultEnabled = copyBool(a.Health.DiskEncrypted)
	}
	if inv.CapturedAt != nil {
		snap.Extra["captured_at"] = inv.CapturedAt.Format(time.RFC3339)
	}
	for k, v := range map[string]string{"architecture": a.Health.Architecture, "assigned_user": a.Health.AssignedUser} {
		if v != "" {
			snap.Extra[k] = v
		}
	}
	if inv.OS != nil {
		snap.OSName = inv.OS.Name
		snap.OSVersion = inv.OS.Version
		snap.BuildVersion = inv.OS.Build
		if inv.OS.Release != "" {
			snap.Extra["os_release"] = inv.OS.Release
		}
		if inv.OS.Edition != "" {
			snap.Extra["os_edition"] = inv.OS.Edition
		}
	}
	snap.InstalledApps = make([]core.InstalledApp, 0, len(inv.Software))
	for _, sw := range inv.Software {
		snap.InstalledApps = append(snap.InstalledApps, core.InstalledApp{Name: sw.Name, Identifier: sw.BundleIdentifier,
			Version: sw.Version, Publisher: sw.Publisher, InstallSource: sw.InstallSource})
	}
	if err := s.cfg.Store.AddInventorySnapshot(ctx, snap); err != nil {
		return nil, err
	}

	// Device fields: agent-only devices take what the agent reports; MDM
	// devices only get empty fields filled (MDM stays authoritative).
	changed := false
	set := func(dst *string, v string, overwrite bool) {
		if v != "" && *dst != v && (overwrite || *dst == "") {
			*dst = v
			changed = true
		}
	}
	unmanaged := d.Status == core.DeviceStatusUnmanaged
	set(&d.DeviceName, a.Hostname, unmanaged)
	if pending == nil {
		set(&d.SerialNumber, a.SerialNumber, unmanaged)
	}
	set(&d.Model, a.Health.Model, unmanaged)
	if inv.OS != nil {
		set(&d.OSVersion, inv.OS.Version, unmanaged)
	}
	if changed {
		d.UpdatedAt = now
		if err := s.cfg.Store.UpdateDevice(ctx, d); err != nil && !errors.Is(err, core.ErrConflict) {
			return nil, err
		}
	}
	if err := s.cfg.Store.TouchAgent(ctx, a.ID, now); err != nil {
		s.cfg.Log.Warn("agentapi: touch agent", "agent", a.ID, "err", err)
	}
	return &core.AgentInventoryResult{Accepted: true, SoftwareCount: len(snap.InstalledApps)}, nil
}

// Get implements core.AgentService.
func (s *Service) Get(ctx context.Context, id string) (*core.Agent, error) {
	return s.cfg.Store.GetAgent(ctx, id)
}

// List implements core.AgentService.
func (s *Service) List(ctx context.Context, f core.AgentFilter) ([]core.Agent, error) {
	if f.Platform != "" && !f.Platform.Valid() {
		return nil, invalidf("unknown platform %q", f.Platform)
	}
	if f.Status != "" && f.Status != core.AgentStatusActive && f.Status != core.AgentStatusRevoked {
		return nil, invalidf("unknown status %q", f.Status)
	}
	f.Search = strings.TrimSpace(f.Search)
	f.Page = f.Page.Normalize()
	return s.cfg.Store.ListAgents(ctx, f)
}

// Revoke implements core.AgentService.
func (s *Service) Revoke(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.cfg.Store.GetAgent(ctx, id)
	if err != nil {
		return err
	}
	if a.Status == core.AgentStatusRevoked {
		return nil
	}
	if err := s.revokeAgent(ctx, a); err != nil {
		return err
	}
	_ = s.removePendingLinkLocked(ctx, a.ID)
	s.audit(ctx, "agent.revoked", "agent", a.ID, map[string]string{"device_id": a.DeviceID})
	return nil
}

// Delete implements core.AgentService.
func (s *Service) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.cfg.Store.GetAgent(ctx, id)
	if err != nil {
		return err
	}
	if err := s.revokeAgent(ctx, a); err != nil {
		return err
	}
	if err := s.cfg.Store.DeleteAgent(ctx, a.ID); err != nil {
		return err
	}
	_ = s.removePendingLinkLocked(ctx, a.ID)
	s.deleteOrphanPlaceholder(ctx, a.DeviceID)
	s.audit(ctx, "agent.deleted", "agent", a.ID, map[string]string{"device_id": a.DeviceID})
	return nil
}

// Policy implements core.AgentService.
func (s *Service) Policy(ctx context.Context) (*core.AgentPolicy, error) {
	p := core.DefaultAgentPolicy()
	found, err := s.getSetting(ctx, core.SettingAgentPolicy, &p)
	if err != nil {
		return nil, err
	}
	if found {
		p = ClampPolicy(p)
		if p.Version == "" {
			p.Version = "pol_1"
		}
	}
	return &p, nil
}

// SetPolicy implements core.AgentService.
func (s *Service) SetPolicy(ctx context.Context, p core.AgentPolicy) (*core.AgentPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	out := ClampPolicy(p)
	out.Version = "pol_" + strconv.Itoa(policyVersion(prev.Version)+1)
	if err := s.putSetting(ctx, core.SettingAgentPolicy, out); err != nil {
		return nil, err
	}
	s.audit(ctx, "agent.policy_updated", "settings", core.SettingAgentPolicy, map[string]string{"version": out.Version})
	return &out, nil
}

func policyVersion(v string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(v, "pol_"))
	if err != nil || n < 1 {
		return 1
	}
	return n
}
