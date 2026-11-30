package memory

import (
	"encoding/json"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Deep-copy helpers for the core.FleetStore types (PatchOps merge). Every
// slice, map, pointer and json.RawMessage is copied and every time is
// normalized to UTC, as for the MDM types in clone.go.

func cloneRaw(b json.RawMessage) json.RawMessage {
	if b == nil {
		return nil
	}
	return append(json.RawMessage(nil), b...)
}

func clonePInt(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func clonePInt64(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func clonePFloat(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneAgentToken(t *core.AgentEnrollmentToken) *core.AgentEnrollmentToken {
	n := *t
	n.ExpiresAt = utc(t.ExpiresAt)
	n.RevokedAt = utcPtr(t.RevokedAt)
	n.LastUsedAt = utcPtr(t.LastUsedAt)
	n.CreatedAt = utc(t.CreatedAt)
	return &n
}

func cloneHealth(h core.AgentHealth) core.AgentHealth {
	n := h
	n.DiskEncrypted = clonePBool(h.DiskEncrypted)
	n.UptimeSeconds = clonePInt64(h.UptimeSeconds)
	n.LastRebootAt = utcPtr(h.LastRebootAt)
	n.RebootPending = clonePBool(h.RebootPending)
	n.BatteryPercent = clonePInt(h.BatteryPercent)
	n.Online = clonePBool(h.Online)
	n.InstalledKBs = cloneStrings(h.InstalledKBs)
	n.InstalledKBsAt = utcPtr(h.InstalledKBsAt)
	return n
}

func cloneAgent(a *core.Agent) *core.Agent {
	n := *a
	n.CertNotAfter = utcPtr(a.CertNotAfter)
	n.Health = cloneHealth(a.Health)
	n.EnrolledAt = utc(a.EnrolledAt)
	n.LastSeenAt = utcPtr(a.LastSeenAt)
	n.RevokedAt = utcPtr(a.RevokedAt)
	n.CreatedAt = utc(a.CreatedAt)
	n.UpdatedAt = utc(a.UpdatedAt)
	if a.PendingLink != nil {
		pl := *a.PendingLink
		pl.RequestedAt = utc(pl.RequestedAt)
		n.PendingLink = &pl
	}
	return &n
}

func cloneVulnerability(v core.Vulnerability) core.Vulnerability {
	n := v
	n.Sources = cloneStrings(v.Sources)
	n.Score = clonePFloat(v.Score)
	n.Remediation = cloneStrings(v.Remediation)
	n.KBs = cloneStrings(v.KBs)
	n.FirstSeen = utcPtr(v.FirstSeen)
	return n
}

func cloneSourceRecord(r *core.SourceRecord) *core.SourceRecord {
	n := *r
	n.LastCheckIn = utcPtr(r.LastCheckIn)
	n.EnrolledAt = utcPtr(r.EnrolledAt)
	n.Managed = clonePBool(r.Managed)
	n.Encrypted = clonePBool(r.Encrypted)
	n.Security = core.SourceSecurity{
		SIP:        clonePBool(r.Security.SIP),
		Gatekeeper: clonePBool(r.Security.Gatekeeper),
		Firewall:   clonePBool(r.Security.Firewall),
		Jailbroken: clonePBool(r.Security.Jailbroken),
	}
	if r.Apps != nil {
		n.Apps = append([]core.SourceApp(nil), r.Apps...)
	}
	n.ReportedKBs = cloneStrings(r.ReportedKBs)
	n.ReportedKBsAt = utcPtr(r.ReportedKBsAt)
	if r.ExtensionAttributes != nil {
		n.ExtensionAttributes = append([]core.ExtensionAttribute(nil), r.ExtensionAttributes...)
	}
	if r.Sensor != nil {
		s := *r.Sensor
		s.Tags = cloneStrings(r.Sensor.Tags)
		n.Sensor = &s
	}
	if r.Vulnerabilities != nil {
		n.Vulnerabilities = make([]core.Vulnerability, len(r.Vulnerabilities))
		for i, v := range r.Vulnerabilities {
			n.Vulnerabilities[i] = cloneVulnerability(v)
		}
	}
	n.Raw = cloneRaw(r.Raw)
	return &n
}

func cloneCapability(c core.SourceCapability) core.SourceCapability {
	n := c
	n.SyncedAt = utcPtr(c.SyncedAt)
	if c.Fields != nil {
		n.Fields = append([]core.FieldStat(nil), c.Fields...)
	}
	if c.Samples != nil {
		n.Samples = make([]json.RawMessage, len(c.Samples))
		for i, s := range c.Samples {
			n.Samples[i] = cloneRaw(s)
		}
	}
	return n
}

func cloneSourceStatus(s core.SourceStatus) core.SourceStatus {
	n := s
	n.SyncedAt = utcPtr(s.SyncedAt)
	n.AttemptedAt = utcPtr(s.AttemptedAt)
	if s.Capabilities != nil {
		n.Capabilities = make([]core.SourceCapability, len(s.Capabilities))
		for i, c := range s.Capabilities {
			n.Capabilities[i] = cloneCapability(c)
		}
	}
	return n
}

func cloneSourceState(s *core.SourceState) *core.SourceState {
	n := *s
	n.Status = cloneSourceStatus(s.Status)
	n.ConnectorState = cloneBytes(s.ConnectorState)
	n.UpdatedAt = utc(s.UpdatedAt)
	return &n
}

func cloneFeedState(s *core.FeedState) *core.FeedState {
	n := *s
	n.FetchedAt = utcPtr(s.FetchedAt)
	n.Capability = cloneCapability(s.Capability)
	n.Data = cloneRaw(s.Data)
	n.UpdatedAt = utc(s.UpdatedAt)
	return &n
}

func cloneCatalogEntry(e *core.CatalogEntry) *core.CatalogEntry {
	n := *e
	n.CreatedAt = utc(e.CreatedAt)
	n.UpdatedAt = utc(e.UpdatedAt)
	return &n
}

func cloneRemediation(r *core.Remediation) *core.Remediation {
	n := *r
	n.CreatedAt = utc(r.CreatedAt)
	return &n
}

func cloneUpdatePlan(p *core.UpdatePlan) *core.UpdatePlan {
	n := *p
	if p.Rings != nil {
		n.Rings = append([]core.PlanRing(nil), p.Rings...)
	}
	n.CreatedAt = utc(p.CreatedAt)
	n.UpdatedAt = utc(p.UpdatedAt)
	return &n
}

func cloneNotification(x *core.AgentNotification) *core.AgentNotification {
	n := *x // Appearance holds only scalars
	n.CreatedAt = utc(x.CreatedAt)
	n.DeliveredAt = utcPtr(x.DeliveredAt)
	n.AcknowledgedAt = utcPtr(x.AcknowledgedAt)
	return &n
}

func cloneNotificationAction(a *core.NotificationAction) *core.NotificationAction {
	n := *a
	n.ReceivedAt = utc(a.ReceivedAt)
	return &n
}

func cloneMetricPoint(p core.MetricPoint) core.MetricPoint {
	p.Value = cloneRaw(p.Value)
	return p
}
