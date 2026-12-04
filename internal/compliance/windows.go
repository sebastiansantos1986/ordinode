package compliance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// windowsCacheTTL: Intune reports are export jobs (seconds to minutes).
const windowsCacheTTL = 10 * time.Minute

type windowsCache struct {
	mu  sync.Mutex
	rep *core.WindowsComplianceReport
	at  time.Time
}

func (s *Service) intune() (core.IntuneBaselines, error) {
	if s.cfg.Intune == nil {
		return nil, fmt.Errorf("%w: Intune is not configured", core.ErrNotImplemented)
	}
	return s.cfg.Intune, nil
}

// Windows implements core.ComplianceService: the security baseline
// templates Intune offers and the baseline policies in the tenant with
// their device status. Cached for 10 minutes unless refresh.
func (s *Service) Windows(ctx context.Context, refresh bool) (*core.WindowsComplianceReport, error) {
	in, err := s.intune()
	if err != nil {
		return nil, err
	}
	s.win.mu.Lock()
	defer s.win.mu.Unlock()
	if !refresh && s.win.rep != nil && s.now().Sub(s.win.at) < windowsCacheTTL {
		cp := *s.win.rep
		return &cp, nil
	}
	rep := &core.WindowsComplianceReport{Templates: []core.WindowsBaselineTemplate{}, Policies: []core.WindowsBaselinePolicy{},
		CanCreate: s.cfg.IntuneWrite, GeneratedAt: s.now().UTC()}
	if ts, err := in.BaselineTemplates(ctx); err != nil {
		if errors.Is(err, core.ErrConflict) {
			return nil, err // missing permission: say so
		}
		rep.Errors = append(rep.Errors, "Baseline templates: "+err.Error())
	} else {
		rep.Templates = ts
	}
	ps, err := in.BaselinePolicies(ctx)
	if ps != nil {
		rep.Policies = ps
	}
	if err != nil {
		rep.Errors = append(rep.Errors, "Baselines: "+err.Error())
	}
	if s.cfg.Posture != nil {
		if snap, err := s.cfg.Posture.Snapshot(ctx, false); err == nil {
			for i := range snap.Devices {
				if snap.Devices[i].Platform == string(core.PlatformWindows) {
					rep.PCs++
				}
			}
		}
	}
	s.win.rep, s.win.at = rep, s.now()
	cp := *rep
	return &cp, nil
}

// WindowsPolicyDevices implements core.ComplianceService.
func (s *Service) WindowsPolicyDevices(ctx context.Context, policyID string) ([]core.PolicyDeviceState, error) {
	in, err := s.intune()
	if err != nil {
		return nil, err
	}
	return in.PolicyDevices(ctx, strings.TrimSpace(policyID))
}

// CreateWindowsBaseline implements core.ComplianceService: an unassigned
// baseline policy named "Ordinode · <template> <version>" with every
// setting at Microsoft's recommended value.
func (s *Service) CreateWindowsBaseline(ctx context.Context, templateID string) (*core.WindowsBaselineCreateResult, error) {
	in, err := s.intune()
	if err != nil {
		return nil, err
	}
	if !s.cfg.IntuneWrite {
		return nil, fmt.Errorf("%w: creating Intune policies from Ordinode is turned off; set MDM_INTUNE_WRITE=true", core.ErrNotImplemented)
	}
	ts, err := in.BaselineTemplates(ctx)
	if err != nil {
		return nil, err
	}
	var tmpl *core.WindowsBaselineTemplate
	for i := range ts {
		if ts[i].ID == templateID {
			tmpl = &ts[i]
		}
	}
	if tmpl == nil {
		return nil, invalidf("unknown or retired baseline template %q", templateID)
	}
	name := strings.TrimSpace(fmt.Sprintf("Ordinode · %s %s", tmpl.Name, tmpl.Version))
	desc := fmt.Sprintf("Created by Ordinode with Microsoft's recommended values from the %s (%s) template. Unassigned: assign it to a test group in Intune first.", tmpl.Name, tmpl.Version)
	id, n, skipped, created, err := in.CreateBaseline(ctx, templateID, name, desc)
	if s.cfg.Audit != nil {
		d := map[string]string{"template": tmpl.Name + " " + tmpl.Version, "template_id": templateID, "policy_id": id, "settings": fmt.Sprint(n), "created": fmt.Sprint(created)}
		action := "compliance.windows_baseline_created"
		if err != nil {
			d["error"], action = err.Error(), "compliance.windows_baseline_failed"
		}
		_ = s.cfg.Audit.Record(ctx, core.AuditEvent{Action: action, TargetType: "compliance", TargetID: templateID, Details: d})
	}
	if err != nil {
		return nil, err
	}
	s.win.mu.Lock()
	s.win.rep = nil
	s.win.mu.Unlock()
	return &core.WindowsBaselineCreateResult{PolicyID: id, Name: name, Settings: n, Skipped: skipped, Created: created,
		URL: "https://intune.microsoft.com/#view/Microsoft_Intune_Workflows/PolicySummaryBlade/policyId/" + id}, nil
}
