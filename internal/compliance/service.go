package compliance

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Config configures New.
type Config struct {
	Posture      core.PostureService // device data (nil: catalog only)
	Organization string              // PayloadOrganization ("" -> "Ordinode")
	Clock        core.Clock
	// Deployer creates the objects in Jamf Pro (nil: setup unavailable).
	Deployer core.ComplianceDeployer
	Audit    core.AuditService
	// Intune reads (and with IntuneWrite creates) Windows security baselines.
	Intune      core.IntuneBaselines
	IntuneWrite bool
}

// Service implements core.ComplianceService.
type Service struct {
	cfg Config
	win windowsCache
}

var _ core.ComplianceService = (*Service)(nil)

// New returns the service (the catalog is embedded).
func New(cfg Config) (*Service, error) {
	if cfg.Organization == "" {
		cfg.Organization = "Ordinode"
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if _, err := load(); err != nil {
		return nil, err
	}
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now() }

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{core.ErrInvalid}, a...)...)
}

func (s *Service) resolve(baseline, macos string) (*catalogDoc, []*rule, error) {
	d, err := load()
	if err != nil {
		return nil, nil, err
	}
	if _, ok := d.Baselines[baseline]; !ok {
		return nil, nil, invalidf("unknown baseline %q", baseline)
	}
	ok := false
	for _, v := range Versions {
		ok = ok || v == macos
	}
	if !ok {
		return nil, nil, invalidf("macOS version must be one of %s", strings.Join(Versions, ", "))
	}
	return d, rulesFor(d, baseline, macos), nil
}

// Baselines implements core.ComplianceService.
func (s *Service) Baselines() []core.ComplianceBaseline {
	d, err := load()
	if err != nil {
		return nil
	}
	out := make([]core.ComplianceBaseline, 0, len(baselineOrder))
	for _, id := range baselineOrder {
		if _, ok := d.Baselines[id]; !ok {
			continue
		}
		b := core.ComplianceBaseline{ID: id, Title: baselineTitle(d, id), Rules: map[string]int{}}
		for _, v := range Versions {
			b.Rules[v] = len(rulesFor(d, id, v))
		}
		out = append(out, b)
	}
	return out
}

// scriptResult is one Mac's "Ordinode Compliance" extension attribute.
type scriptResult struct {
	baseline, macos string
	at              *time.Time
	failed          map[string]bool
}

func parseEA(v string) *scriptResult {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "ordinode-compliance ") {
		return nil
	}
	r := &scriptResult{failed: map[string]bool{}}
	for _, tok := range strings.Fields(v) {
		k, val, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "baseline":
			r.baseline = val
		case "macos":
			r.macos = val
		case "checked_at":
			if t, err := time.Parse(time.RFC3339, val); err == nil {
				r.at = &t
			}
		case "failed":
			for _, id := range strings.Split(val, ",") {
				if id = strings.TrimSpace(id); id != "" {
					r.failed[id] = true
				}
			}
		}
	}
	if r.baseline == "" {
		return nil
	}
	return r
}

// inventoryChecks evaluate a few rules from Jamf security fields when the
// check script has not reported (nil = not known).
var inventoryChecks = map[string]func(d *core.FleetDevice) *bool{
	"os_gatekeeper_enable":            func(d *core.FleetDevice) *bool { return d.Security.Gatekeeper },
	"os_sip_enable":                   func(d *core.FleetDevice) *bool { return d.Security.SIP },
	"system_settings_firewall_enable": func(d *core.FleetDevice) *bool { return d.Security.Firewall },
	"system_settings_filevault_enforce": func(d *core.FleetDevice) *bool {
		return d.Encrypted
	},
}

func majorVersion(v string) string {
	m := strings.SplitN(strings.TrimSpace(v), ".", 2)[0]
	if _, err := strconv.Atoi(m); err != nil {
		return ""
	}
	return m
}

// Report implements core.ComplianceService. macos "" picks the macOS
// version most of the fleet's Macs run (among the supported ones).
func (s *Service) Report(ctx context.Context, baseline, macos string) (*core.ComplianceReport, error) {
	var devices []core.FleetDevice
	var generated time.Time
	if s.cfg.Posture != nil {
		snap, err := s.cfg.Posture.Snapshot(ctx, false)
		if err != nil {
			return nil, err
		}
		devices, generated = snap.Devices, snap.GeneratedAt
	}
	byVer := map[string]int{}
	for i := range devices {
		if devices[i].Platform == string(core.PlatformMacOS) {
			byVer[majorVersion(devices[i].OS.Version)]++
		}
	}
	if macos == "" {
		macos = Versions[0]
		best := -1
		for _, v := range Versions {
			if byVer[v] > best {
				best, macos = byVer[v], v
			}
		}
	}
	d, rs, err := s.resolve(baseline, macos)
	if err != nil {
		return nil, err
	}
	rep := &core.ComplianceReport{GeneratedAt: generated, MacOS: macos, MacsByVersion: map[string]int{}, Rules: []core.ComplianceRule{},
		Devices: []core.ComplianceDevice{}, Source: d.Source, EAName: EAName, JamfSetup: s.cfg.Deployer != nil}
	for _, v := range Versions {
		rep.MacsByVersion[v] = byVer[v]
	}
	for _, b := range s.Baselines() {
		if b.ID == baseline {
			rep.Baseline = b
		}
	}
	index := map[string]int{}
	payloadTypes := map[string]bool{}
	for _, r := range rs {
		v := r.Versions[macos]
		cr := core.ComplianceRule{ID: r.ID, Title: substitute(r.Title, odvValue(r, baseline)), Section: r.Section, Discussion: r.Discussion, Enforcement: enforcement(r, v),
			Severity: v.Severity[baseline], CIS: v.CIS, NIST: r.NIST, ValueHint: r.ODVHint, Fix: v.Fix, Scored: r.scored()}
		if odv := odvValue(r, baseline); odv != nil {
			cr.Value = odvString(odv)
		}
		if v.Result != nil {
			cr.Check = substitute(v.Check, odvValue(r, baseline))
			cr.Expected = substitute(v.Result.Value, odvValue(r, baseline))
		}
		if !strings.HasPrefix(baseline, "cis") {
			cr.CIS = nil
		}
		for _, p := range v.Mobileconfig {
			if cr.Scored {
				if p.PayloadType == "com.apple.ManagedClient.preferences" {
					for _, c := range p.PayloadContent {
						for dom := range c {
							payloadTypes["mcx:"+dom] = true
						}
					}
				} else {
					payloadTypes[p.PayloadType] = true
				}
			}
		}
		index[r.ID] = len(rep.Rules)
		rep.Rules = append(rep.Rules, cr)
	}
	rep.Profiles = len(payloadTypes)

	pass, fail := 0, 0
	for i := range devices {
		dv := &devices[i]
		if dv.Platform != string(core.PlatformMacOS) || majorVersion(dv.OS.Version) != macos {
			continue
		}
		rep.Macs++
		var res *scriptResult
		for _, ea := range dv.ExtensionAttributes {
			if strings.EqualFold(ea.Name, EAName) {
				if r := parseEA(ea.Value); r != nil && r.baseline == baseline && (r.macos == "" || r.macos == macos) {
					res = r
				}
			}
		}
		cd := core.ComplianceDevice{ID: dv.ID, Hostname: firstNonEmpty(dv.Hostname, dv.SerialNumber, dv.ID), User: firstNonEmpty(dv.User.Name, dv.User.Email), OS: dv.OS.Version}
		if res != nil {
			rep.ScriptMacs++
			cd.Source, cd.CheckedAt = "script", res.at
		}
		for _, r := range rs {
			cr := &rep.Rules[index[r.ID]]
			if !cr.Scored {
				continue
			}
			var ok *bool
			switch {
			case res != nil && checkable(r, r.Versions[macos]):
				b := !res.failed[r.ID]
				ok = &b
				cr.Source = "script"
			default:
				if f := inventoryChecks[r.ID]; f != nil {
					if ok = f(dv); ok != nil && cr.Source == "" {
						cr.Source = "inventory"
					}
					if ok != nil && cd.Source == "" {
						cd.Source = "inventory"
					}
				}
			}
			switch {
			case ok == nil:
				cr.Unknown++
			case *ok:
				cr.Pass++
				cd.Pass++
			default:
				cr.Fail++
				cd.Fail++
				if len(cd.Failed) < 50 {
					cd.Failed = append(cd.Failed, r.ID)
				}
			}
		}
		if cd.Pass+cd.Fail > 0 {
			sc := math.Round(float64(cd.Pass)/float64(cd.Pass+cd.Fail)*1000) / 10
			cd.Score = &sc
		}
		pass += cd.Pass
		fail += cd.Fail
		rep.Devices = append(rep.Devices, cd)
	}
	rep.Partial = rep.ScriptMacs == 0
	if pass+fail > 0 {
		sc := math.Round(float64(pass)/float64(pass+fail)*1000) / 10
		rep.Score = &sc
	}
	for _, cr := range rep.Rules {
		switch {
		case !cr.Scored:
		case cr.Fail > 0:
			rep.RulesFailing++
		case cr.Pass > 0:
			rep.RulesPassing++
		default:
			rep.RulesUnknown++
		}
	}
	sort.SliceStable(rep.Devices, func(i, j int) bool {
		a, b := rep.Devices[i], rep.Devices[j]
		if (a.Score == nil) != (b.Score == nil) {
			return a.Score != nil
		}
		if a.Score != nil && *a.Score != *b.Score {
			return *a.Score < *b.Score
		}
		return a.Hostname < b.Hostname
	})
	return rep, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
