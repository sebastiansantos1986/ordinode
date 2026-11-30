package memory

import (
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Deep-copy helpers. Every time is normalized to UTC on copy so that values
// read back are always UTC (core.Store rule).

func utc(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC()
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := utc(*t)
	return &v
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s...)
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func clonePBool(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

// normalizeDevice makes the sub-structs follow Platform: Apple non-nil iff
// macOS, Windows non-nil iff Windows.
func normalizeDevice(d *core.Device) {
	switch d.Platform {
	case core.PlatformMacOS:
		d.Windows = nil
		if d.Apple == nil {
			d.Apple = &core.AppleDeviceState{}
		}
	case core.PlatformWindows:
		d.Apple = nil
		if d.Windows == nil {
			d.Windows = &core.WindowsDeviceState{}
		}
	default:
		d.Apple, d.Windows = nil, nil
	}
}

func cloneDevice(d *core.Device) *core.Device {
	n := *d
	if d.Apple != nil {
		a := *d.Apple
		a.Token = cloneBytes(d.Apple.Token)
		a.UnlockToken = cloneBytes(d.Apple.UnlockToken)
		a.TokenUpdatedAt = utcPtr(d.Apple.TokenUpdatedAt)
		n.Apple = &a
	}
	if d.Windows != nil {
		w := *d.Windows
		n.Windows = &w
	}
	n.ReenrollAllowedUntil = utcPtr(d.ReenrollAllowedUntil)
	n.UnenrollRequestedAt = utcPtr(d.UnenrollRequestedAt)
	n.EnrolledAt = utcPtr(d.EnrolledAt)
	n.LastSeenAt = utcPtr(d.LastSeenAt)
	n.CreatedAt = utc(d.CreatedAt)
	n.UpdatedAt = utc(d.UpdatedAt)
	normalizeDevice(&n)
	return &n
}

func cloneToken(t *core.EnrollmentToken) *core.EnrollmentToken {
	n := *t
	n.ExpiresAt = utcPtr(t.ExpiresAt)
	n.RevokedAt = utcPtr(t.RevokedAt)
	n.LastUsedAt = utcPtr(t.LastUsedAt)
	n.CreatedAt = utc(t.CreatedAt)
	return &n
}

func cloneEnrollment(e *core.Enrollment) *core.Enrollment {
	n := *e
	n.StartedAt = utc(e.StartedAt)
	n.EndedAt = utcPtr(e.EndedAt)
	return &n
}

func cloneCert(c *core.Certificate) *core.Certificate {
	n := *c
	n.DER = cloneBytes(c.DER)
	n.NotBefore = utc(c.NotBefore)
	n.NotAfter = utc(c.NotAfter)
	n.RevokedAt = utcPtr(c.RevokedAt)
	n.CreatedAt = utc(c.CreatedAt)
	return &n
}

func cloneCommand(c *core.Command) *core.Command {
	n := *c
	n.ApplePayload = cloneBytes(c.ApplePayload)
	n.Result = cloneBytes(c.Result)
	if c.WindowsOps != nil {
		n.WindowsOps = append([]core.WindowsOp(nil), c.WindowsOps...)
	}
	if c.WindowsResults != nil {
		n.WindowsResults = append([]core.WindowsOpResult(nil), c.WindowsResults...)
	}
	n.CreatedAt = utc(c.CreatedAt)
	n.UpdatedAt = utc(c.UpdatedAt)
	n.SentAt = utcPtr(c.SentAt)
	n.CompletedAt = utcPtr(c.CompletedAt)
	return &n
}

func cloneProfile(p *core.Profile) *core.Profile {
	n := *p
	n.MobileConfig = cloneBytes(p.MobileConfig)
	if p.WindowsItems != nil {
		n.WindowsItems = append([]core.ProfileItem(nil), p.WindowsItems...)
	}
	n.CreatedAt = utc(p.CreatedAt)
	n.UpdatedAt = utc(p.UpdatedAt)
	return &n
}

func cloneAssignment(a *core.Assignment) *core.Assignment {
	n := *a
	n.CreatedAt = utc(a.CreatedAt)
	n.UpdatedAt = utc(a.UpdatedAt)
	return &n
}

func cloneSnapshot(s *core.InventorySnapshot) *core.InventorySnapshot {
	n := *s
	n.CollectedAt = utc(s.CollectedAt)
	n.EthernetMACs = cloneStrings(s.EthernetMACs)
	n.IsSupervised = clonePBool(s.IsSupervised)
	n.ActivationLockEnabled = clonePBool(s.ActivationLockEnabled)
	n.DiskEncryptionEnabled = clonePBool(s.DiskEncryptionEnabled)
	n.FileVaultEnabled = clonePBool(s.FileVaultEnabled)
	n.FirewallEnabled = clonePBool(s.FirewallEnabled)
	n.SystemIntegrityProtectionEnabled = clonePBool(s.SystemIntegrityProtectionEnabled)
	n.PasscodePresent = clonePBool(s.PasscodePresent)
	if s.InstalledApps != nil {
		n.InstalledApps = append([]core.InstalledApp(nil), s.InstalledApps...)
	}
	if s.Profiles != nil {
		n.Profiles = append([]core.InstalledProfile(nil), s.Profiles...)
	}
	n.Extra = cloneMap(s.Extra)
	return &n
}

func cloneAudit(e *core.AuditEvent) *core.AuditEvent {
	n := *e
	n.Time = utc(e.Time)
	n.Details = cloneMap(e.Details)
	return &n
}

func cloneAPIToken(t *core.APIToken) *core.APIToken {
	n := *t
	n.ExpiresAt = utcPtr(t.ExpiresAt)
	n.RevokedAt = utcPtr(t.RevokedAt)
	n.LastUsedAt = utcPtr(t.LastUsedAt)
	n.CreatedAt = utc(t.CreatedAt)
	return &n
}

func cloneUser(u *core.User) *core.User {
	n := *u
	n.CreatedAt = utc(u.CreatedAt)
	n.LastLoginAt = utcPtr(u.LastLoginAt)
	n.LockedUntil = utcPtr(u.LockedUntil)
	n.PasswordChangedAt = utc(u.PasswordChangedAt)
	return &n
}

func cloneSession(s *core.Session) *core.Session {
	n := *s
	n.CreatedAt = utc(s.CreatedAt)
	n.ExpiresAt = utc(s.ExpiresAt)
	n.LastSeenAt = utc(s.LastSeenAt)
	return &n
}
