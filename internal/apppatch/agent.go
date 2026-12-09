package apppatch

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/sebastiansantos1986/ordinode/internal/appcatalog"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Phases an agent may report while running.
var phases = map[string]bool{"downloading": true, "verifying": true, "waiting_for_user": true, "closing_app": true, "installing": true, "checking": true}

var (
	errorCodeRE = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	reportVerRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_() -]{0,63}$`)
)

// agentOK: only an active, linked agent with a device works on jobs.
func agentOK(a *core.Agent) bool {
	return a != nil && a.Status == core.AgentStatusActive && a.DeviceID != "" && a.PendingLink == nil
}

// mine: the job belongs to this agent AND to its current device.
func mine(j *core.PatchJob, a *core.Agent) bool {
	return j.Via == core.PatchViaAgent && j.AgentID == a.ID && j.DeviceID == a.DeviceID
}

func (s *Service) canDefer(j *core.PatchJob, now time.Time) bool {
	return j.Mode == core.PatchModePolicy && j.Deferrals < j.MaxDeferrals && (j.Deadline == nil || now.Before(*j.Deadline))
}

// NextJob implements core.AppPatchService: the oldest job of the agent that
// is due, or nil. It does not change the job (the agent's first "running"
// report does), except to expire it or fail it after MaxAttempts.
func (s *Service) NextJob(ctx context.Context, a *core.Agent) (*core.AgentPatchJob, error) {
	if !agentOK(a) {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	js, err := s.cfg.Store.ListPatchJobs(ctx, core.PatchJobFilter{AgentID: a.ID, Statuses: []string{core.PatchQueued, core.PatchRunning, core.PatchDeferred}, Page: core.Page{Limit: 500}})
	if err != nil {
		return nil, err
	}
	now := s.now()
	var opt *optIn
	// Oldest first.
	for i := len(js) - 1; i >= 0; i-- {
		j := &js[i]
		if !mine(j, a) {
			continue
		}
		fail := func(code, msg string) error {
			j.Status, j.ErrorCode, j.Message, j.UpdatedAt, j.FinishedAt = core.PatchFailed, code, msg, now, &now
			return s.cfg.Store.UpdatePatchJob(ctx, j)
		}
		switch {
		case now.After(j.ExpiresAt) && j.Status != core.PatchRunning:
			j.Status, j.ErrorCode, j.UpdatedAt, j.FinishedAt = core.PatchExpired, "expired", now, &now
			if err := s.cfg.Store.UpdatePatchJob(ctx, j); err != nil {
				return nil, err
			}
			continue
		case j.Status == core.PatchRunning && now.Sub(j.UpdatedAt) < StaleRunning:
			return nil, nil // the agent is on it (one job at a time)
		case j.Status == core.PatchRunning && j.Attempts >= MaxAttempts:
			if err := fail("too_many_attempts", fmt.Sprintf("the agent started the job %d times without finishing", j.Attempts)); err != nil {
				return nil, err
			}
			continue
		case j.Status == core.PatchDeferred && j.NotBefore != nil && now.Before(*j.NotBefore):
			continue
		}
		// The device must still be opted in (Shield): taking it off the list
		// stops its jobs, also those created before.
		if opt == nil {
			set, err := s.settings(ctx)
			if err != nil {
				return nil, err
			}
			if opt, err = s.loadOptIn(ctx, set); err != nil {
				return nil, err
			}
		}
		if !opt.has(j.FleetDeviceID, j.DeviceID, j.DeviceKey) {
			if err := fail("not_opted_in", "the device is not on the app patching opt-in list (Settings › App patching)"); err != nil {
				return nil, err
			}
			continue
		}
		e, ok := s.cfg.Catalog.Get(j.AppID)
		if !ok || e.Platform != string(a.Platform) {
			if err := fail("not_in_catalog", "the app is no longer in the catalog for this platform"); err != nil {
				return nil, err
			}
			continue
		}
		return s.agentJob(j, e, now), nil
	}
	return nil, nil
}

func (s *Service) agentJob(j *core.PatchJob, e *appcatalog.Entry, now time.Time) *core.AgentPatchJob {
	aj := &core.AgentPatchJob{
		ID: j.ID, AppID: e.ID, Name: e.Name, Mode: j.Mode, TargetVersion: j.TargetVersion,
		DownloadURL: j.DownloadURL, SHA256: j.SHA256, MaxBytes: e.MaxBytes(),
		Installer:      core.AgentPatchInstaller{Type: e.Installer.Type, Args: e.Installer.Args, MSIProperties: e.Installer.MSIProperties, SuccessCodes: e.Installer.SuccessCodes},
		SignerSubjects: e.Signer.Subjects, TeamID: e.Signer.TeamID,
		DisplayName: e.Detection.DisplayName, Publisher: e.Detection.Publisher, BundleID: e.Detection.BundleID, AppPath: e.Detection.AppPath,
		Arch: e.Arch, Processes: e.Processes, Close: e.Close,
		CanDefer: s.canDefer(j, now), Deadline: j.Deadline,
	}
	if aj.CanDefer {
		aj.DeferralsLeft = j.MaxDeferrals - j.Deferrals
	}
	aj.PromptTitle = "Update " + e.Name
	body := fmt.Sprintf("%s needs a security update to version %s. Save your work: %s will close while it updates (about a minute).", e.Name, j.TargetVersion, e.Name)
	switch {
	case aj.CanDefer && j.Deadline != nil:
		body += fmt.Sprintf(" You can postpone %d more time(s); it installs automatically after %s.", aj.DeferralsLeft, j.Deadline.Format("Mon 2 Jan 15:04 MST"))
	case aj.CanDefer:
		body += fmt.Sprintf(" You can postpone %d more time(s).", aj.DeferralsLeft)
	default:
		body += " The update starts in 5 minutes, or now if you click Update now."
	}
	aj.PromptBody = body
	return aj
}

func oneLine(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// ReportJob implements core.AppPatchService.
func (s *Service) ReportJob(ctx context.Context, a *core.Agent, id string, r core.PatchJobReport) (*core.PatchJob, error) {
	if !agentOK(a) {
		return nil, core.ErrNotFound
	}
	// One change at a time: a report never overwrites a concurrent cancel.
	s.mu.Lock()
	defer s.mu.Unlock()
	j, err := s.cfg.Store.GetPatchJob(ctx, id)
	if errors.Is(err, core.ErrNotFound) || (err == nil && !mine(j, a)) {
		return nil, fmt.Errorf("apppatch: no such job: %w", core.ErrNotFound) // never reveal other agents' jobs
	}
	if err != nil {
		return nil, err
	}
	if terminal(j.Status) {
		return nil, conflictf("the job is %s", j.Status)
	}
	r.Message = oneLine(r.Message, 500)
	r.InstalledVersion = strings.TrimSpace(r.InstalledVersion)
	switch {
	case r.Progress < 0 || r.Progress > 100:
		return nil, invalidf("progress must be 0..100")
	case r.Phase != "" && !phases[r.Phase]:
		return nil, invalidf("phase %q", r.Phase)
	case r.ErrorCode != "" && !errorCodeRE.MatchString(r.ErrorCode):
		return nil, invalidf("error_code %q", r.ErrorCode)
	case r.InstalledVersion != "" && !reportVerRE.MatchString(r.InstalledVersion):
		return nil, invalidf("installed_version %q", r.InstalledVersion)
	}
	now := s.now()
	j.UpdatedAt = now
	switch r.Status {
	case core.PatchRunning:
		if j.Status != core.PatchRunning {
			j.Attempts++
			j.StartedAt = &now
			j.ErrorCode, j.Message = "", ""
		}
		j.Status, j.Phase, j.Progress = core.PatchRunning, r.Phase, r.Progress
		if r.Message != "" {
			j.Message = r.Message
		}
	case core.PatchDeferred:
		if !s.canDefer(j, now) {
			return nil, conflictf("no postponement left: install now")
		}
		set, err := s.settings(ctx)
		if err != nil {
			return nil, err
		}
		nb := now.Add(time.Duration(set.DeferHours) * time.Hour)
		if j.Deadline != nil && nb.After(*j.Deadline) {
			nb = *j.Deadline
		}
		j.Status, j.Phase, j.Progress, j.NotBefore = core.PatchDeferred, "", 0, &nb
		j.Deferrals++
		j.Message = "postponed by the user"
	case core.PatchSucceeded:
		if r.InstalledVersion == "" {
			return nil, invalidf("installed_version is required")
		}
		j.InstalledVersion, j.RebootRequired, j.FinishedAt, j.Phase, j.Progress = r.InstalledVersion, r.RebootRequired, &now, "", 100
		switch {
		case core.CompareVersions(r.InstalledVersion, j.TargetVersion) >= 0:
			j.Status, j.Message = core.PatchSucceeded, r.Message
		case j.FromVersion != "" && core.CompareVersions(r.InstalledVersion, j.FromVersion) > 0:
			// The vendor's "latest" download can trail its version feed
			// during a staged rollout (Chrome): updated, not to target.
			j.Status, j.Message = core.PatchSucceeded, fmt.Sprintf("installed %s (the vendor's download is not %s yet)", r.InstalledVersion, j.TargetVersion)
		default:
			j.Status, j.ErrorCode, j.Message = core.PatchFailed, "version_unchanged", fmt.Sprintf("the installer finished but the app reports %s", r.InstalledVersion)
		}
	case core.PatchFailed:
		code := r.ErrorCode
		if code == "" {
			code = "agent_error"
		}
		j.Status, j.ErrorCode, j.Message, j.FinishedAt, j.Phase = core.PatchFailed, code, r.Message, &now, ""
		if r.InstalledVersion != "" {
			j.InstalledVersion = r.InstalledVersion
		}
	default:
		return nil, invalidf("status must be running, deferred, succeeded or failed")
	}
	if err := s.cfg.Store.UpdatePatchJob(ctx, j); err != nil {
		return nil, err
	}
	if terminal(j.Status) {
		s.audit(ctx, "patch_job."+j.Status, "patch_job", j.ID, map[string]string{
			"app": j.AppID, "device": j.DeviceID, "from": j.FromVersion, "target": j.TargetVersion,
			"installed": j.InstalledVersion, "error": j.ErrorCode})
	}
	return j, nil
}
