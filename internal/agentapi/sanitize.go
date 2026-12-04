package agentapi

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Pure sanitizers (PatchOps agentHeartbeat / agentInventory / store
// settings clamps). Strings: NUL removed, invalid UTF-8 replaced, cut to the
// core.MaxAgent* limits; lists truncated; KBs core.NormalizeKB, deduplicated.

// Field limits that core does not name (PatchOps clip lengths).
const (
	maxArchitectureLen  = 20
	maxInstallSourceLen = 40
	maxOSNameLen        = 80
	maxOSVersionLen     = 40
	maxOSReleaseLen     = 20
	maxOSEditionLen     = 120
)

// cleanString removes NUL and other C0 control characters except tab,
// replaces invalid UTF-8 with U+FFFD, trims surrounding space and cuts to
// max bytes on a rune boundary.
func cleanString(s string, max int) string {
	if s == "" {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = strings.Map(func(r rune) rune {
		if r == 0 || (r < 0x20 && r != '\t') || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut])
	}
	return s
}

// SanitizeHeartbeat returns hb limited to agent-owned fields.
func SanitizeHeartbeat(hb core.AgentHeartbeat) core.AgentHeartbeat {
	out := core.AgentHeartbeat{
		Hostname:      cleanString(hb.Hostname, core.MaxAgentStringLen),
		Model:         cleanString(hb.Model, core.MaxAgentStringLen),
		Architecture:  cleanString(hb.Architecture, maxArchitectureLen),
		AssignedUser:  cleanString(hb.AssignedUser, core.MaxAgentStringLen),
		AgentVersion:  cleanString(hb.AgentVersion, core.MaxAgentShortLen),
		DiskEncrypted: copyBool(hb.DiskEncrypted),
		RebootPending: copyBool(hb.RebootPending),
		Online:        copyBool(hb.Online),
		SeenAt:        copyTime(hb.SeenAt),
		LastRebootAt:  copyTime(hb.LastRebootAt),
	}
	if hb.UptimeSeconds != nil && *hb.UptimeSeconds >= 0 {
		v := *hb.UptimeSeconds
		out.UptimeSeconds = &v
	}
	if hb.BatteryPercent != nil && *hb.BatteryPercent >= 0 && *hb.BatteryPercent <= 100 {
		v := *hb.BatteryPercent
		out.BatteryPercent = &v
	}
	if hb.InstalledKBs != nil {
		out.InstalledKBs = normalizeKBs(hb.InstalledKBs)
		out.InstalledKBsAt = copyTime(hb.InstalledKBsAt)
	}
	if sec := hb.Security; sec != nil {
		c := core.AgentSecurity{Firewall: copyBool(sec.Firewall), Gatekeeper: copyBool(sec.Gatekeeper), SIP: copyBool(sec.SIP),
			SecureBoot: copyBool(sec.SecureBoot), TPM: copyBool(sec.TPM), Antivirus: copyBool(sec.Antivirus), AutoLogin: copyBool(sec.AutoLogin)}
		if sec.SignaturesAge != nil && *sec.SignaturesAge >= 0 && *sec.SignaturesAge < 100000 {
			v := *sec.SignaturesAge
			c.SignaturesAge = &v
		}
		out.Security = &c
	}
	if hb.PendingUpdates != nil {
		out.PendingUpdates = make([]core.AgentPendingUpdate, 0, min(len(hb.PendingUpdates), core.MaxAgentPendingUpdates))
		for _, u := range hb.PendingUpdates {
			n := cleanString(u.Name, core.MaxAgentStringLen)
			if n == "" {
				continue
			}
			out.PendingUpdates = append(out.PendingUpdates, core.AgentPendingUpdate{Name: n, Version: cleanString(u.Version, core.MaxAgentVersionLen), Restart: u.Restart, Security: u.Security})
			if len(out.PendingUpdates) == core.MaxAgentPendingUpdates {
				break
			}
		}
		out.UpdatesAt = copyTime(hb.UpdatesAt)
	}
	if c := hb.Compliance; c != nil && cleanString(c.Baseline, core.MaxAgentShortLen) != "" {
		cc := core.AgentCompliance{Baseline: cleanString(c.Baseline, core.MaxAgentShortLen), MacOS: cleanString(c.MacOS, core.MaxAgentShortLen),
			CheckedAt: copyTime(c.CheckedAt), Failed: []string{}}
		if c.Checked > 0 && c.Checked < 10000 {
			cc.Checked = c.Checked
		}
		seen := map[string]bool{}
		for _, id := range c.Failed {
			if len(id) > 120 {
				continue
			}
			id = cleanString(id, 120)
			if id == "" || seen[id] || !ruleIDRE.MatchString(id) {
				continue
			}
			seen[id] = true
			cc.Failed = append(cc.Failed, id)
			if len(cc.Failed) == core.MaxAgentFailedRules {
				break
			}
		}
		out.Compliance = &cc
	}
	return out
}

// baselineIDRE matches mSCP baseline IDs ("cis_lvl1", "800-53r5_moderate").
var baselineIDRE = regexp.MustCompile(`^[a-z0-9_\-]{3,40}$`)

// ruleIDRE matches mSCP rule IDs ("os_gatekeeper_enable").
var ruleIDRE = regexp.MustCompile(`^[a-z0-9_\-]{3,120}$`)

// normalizeKBs returns the normalized, deduplicated KB list (non-nil, at
// most core.MaxAgentKBs; invalid entries dropped).
func normalizeKBs(in []string) []string {
	out := make([]string, 0, min(len(in), core.MaxAgentKBs))
	seen := make(map[string]bool, len(in))
	for _, kb := range in {
		n := core.NormalizeKB(cleanString(kb, core.MaxAgentShortLen))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
		if len(out) == core.MaxAgentKBs {
			break
		}
	}
	return out
}

func copyBool(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func copyTime(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	v := t.UTC()
	return &v
}

// SanitizeInventory returns inv with OS fields cut (name 80, version/build
// 40, release 20, edition 120) and at most core.MaxAgentSoftware apps with
// a non-empty name.
func SanitizeInventory(inv core.AgentInventory) core.AgentInventory {
	out := core.AgentInventory{CapturedAt: copyTime(inv.CapturedAt)}
	if inv.OS != nil {
		out.OS = &core.AgentOS{
			Name:    cleanString(inv.OS.Name, maxOSNameLen),
			Version: cleanString(inv.OS.Version, maxOSVersionLen),
			Build:   cleanString(inv.OS.Build, maxOSVersionLen),
			Release: cleanString(inv.OS.Release, maxOSReleaseLen),
			Edition: cleanString(inv.OS.Edition, maxOSEditionLen),
		}
	}
	out.Software = make([]core.AgentSoftware, 0, min(len(inv.Software), core.MaxAgentSoftware))
	for _, a := range inv.Software {
		if len(out.Software) == core.MaxAgentSoftware {
			break
		}
		app := core.AgentSoftware{
			Name:             cleanString(a.Name, core.MaxAgentStringLen),
			Version:          cleanString(a.Version, core.MaxAgentVersionLen),
			Publisher:        cleanString(a.Publisher, core.MaxAgentStringLen),
			InstallSource:    cleanString(a.InstallSource, maxInstallSourceLen),
			BundleIdentifier: cleanString(a.BundleIdentifier, core.MaxAgentStringLen),
		}
		if app.Name == "" {
			continue
		}
		out.Software = append(out.Software, app)
	}
	return out
}

// Policy bounds (PatchOps saveAgentSettings).
const (
	MinInventoryIntervalSeconds     = 60
	MaxInventoryIntervalSeconds     = 86400
	DefaultInventoryIntervalSeconds = 900
	MinNotificationPollSeconds      = 5
	MaxNotificationPollSeconds      = 300
	DefaultNotificationPollSeconds  = 15
)

// ClampPolicy bounds a policy (InventoryIntervalSeconds 60..86400, default
// 900; NotificationPollSeconds 5..300, default 15). Version is kept as is.
func ClampPolicy(p core.AgentPolicy) core.AgentPolicy {
	p.InventoryIntervalSeconds = clampDefault(p.InventoryIntervalSeconds, MinInventoryIntervalSeconds, MaxInventoryIntervalSeconds, DefaultInventoryIntervalSeconds)
	p.NotificationPollSeconds = clampDefault(p.NotificationPollSeconds, MinNotificationPollSeconds, MaxNotificationPollSeconds, DefaultNotificationPollSeconds)
	if !baselineIDRE.MatchString(p.ComplianceBaseline) {
		p.ComplianceBaseline = ""
	}
	return p
}

// clampDefault: 0 (unset) or negative -> def, else bounded to [lo, hi].
func clampDefault(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	return max(lo, min(hi, v))
}

var (
	hexColorRe    = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
	logoRe        = regexp.MustCompile(`^(sf:[a-z0-9][a-z0-9.]{0,80}|icon:[A-Za-z0-9_-]{1,64})$`)
	validPosition = map[string]bool{"center": true, "top_right": true, "top_left": true, "bottom_right": true, "bottom_left": true, "top": true, "bottom": true}
)

// Notification settings bounds.
const (
	MinPopupWidth           = 420
	MaxPopupWidth           = 720
	MaxDeferrals            = 10
	maxNotificationSettings = 200
)

// SanitizeNotificationSettings overlays in on prev with the bounds of
// core.NotificationSettings.
//
// Overlay rule (implementer): non-empty strings of in replace prev's after
// cleaning (<= 200 bytes); PopupWidth / MaxDeferrals of in replace prev's
// when non-zero, then are clamped (420..720, 0..10; an in.MaxDeferrals of
// 0 cannot be told apart from "unset" and keeps prev's value, so a caller
// that wants 0 deferrals sends -1); booleans are always taken from in
// (full-document semantics, like the console's settings form);
// Presentation is custom|system; Position is one of center, top, bottom,
// top_left, top_right, bottom_left, bottom_right; AccentColor "#RRGGBB"
// (upper-cased), else prev's; HelpURL must be http(s), else prev's.
func SanitizeNotificationSettings(prev, in core.NotificationSettings) core.NotificationSettings {
	out := prev
	str := func(dst *string, v string) {
		if v = cleanString(v, maxNotificationSettings); v != "" {
			*dst = v
		}
	}
	str(&out.AppName, in.AppName)
	str(&out.Organization, in.Organization)
	str(&out.Symbol, in.Symbol)
	str(&out.Sound, in.Sound)
	str(&out.PrimaryLabel, in.PrimaryLabel)
	str(&out.SecondaryLabel, in.SecondaryLabel)
	str(&out.SupportEmail, in.SupportEmail)
	str(&out.SupportPhone, in.SupportPhone)
	if p := cleanString(in.Presentation, 20); p == "custom" || p == "system" {
		out.Presentation = p
	}
	if p := cleanString(in.Position, 20); validPosition[p] {
		out.Position = p
	}
	if hexColorRe.MatchString(in.AccentColor) {
		out.AccentColor = strings.ToUpper(in.AccentColor)
	}
	if u := cleanString(in.HelpURL, maxNotificationSettings); strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		out.HelpURL = u
	}
	if in.PopupWidth != 0 {
		out.PopupWidth = in.PopupWidth
	}
	if in.MaxDeferrals > 0 {
		out.MaxDeferrals = in.MaxDeferrals
	} else if in.MaxDeferrals < 0 {
		out.MaxDeferrals = 0
	}
	out.PopupWidth = max(MinPopupWidth, min(MaxPopupWidth, out.PopupWidth))
	out.MaxDeferrals = max(0, min(MaxDeferrals, out.MaxDeferrals))
	if out.Presentation != "custom" && out.Presentation != "system" {
		out.Presentation = "custom"
	}
	if !validPosition[out.Position] {
		out.Position = "center"
	}
	if !hexColorRe.MatchString(out.AccentColor) {
		out.AccentColor = core.DefaultNotificationSettings().AccentColor
	}
	switch l := strings.TrimSpace(in.Logo); {
	case l == "-":
		out.Logo = ""
	case logoRe.MatchString(l):
		out.Logo = l
	}
	out.ShowClose = in.ShowClose
	out.RequireDeferralReason = in.RequireDeferralReason
	return out
}
