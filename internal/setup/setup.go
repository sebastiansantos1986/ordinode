// Package setup is a TEMPORARY back end for the admin side of Ordinode
// Setup (zero-touch deployment for Macs and Windows PCs), so the console
// pages (web/static/setup.js) can be built and shown before the real design
// exists.
//
// TEMPORARY: everything here is a stub. Atlas designs the real workflow
// format, its API and its storage later; replace this package then. Until
// that:
//
//   - workflows and the Setup settings live in memory and are written to
//     one JSON file (<data dir>/setup/setup.json) after every change;
//   - the step source library (GET setup/sources) and the device progress
//     list (GET setup/devices) are fictional sample data, flagged
//     "sample": true, because nothing runs workflows on devices yet;
//   - nothing is sent to any device, Jamf or Intune. "Publish to pilot"
//     only changes the stored status.
//
// The routes are below /api/v1/setup/ and go through the usual API
// authentication: viewers (and read-only API tokens) may only read, admins
// write. The shapes mirror web/static/setupmodel.js.
package setup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Platforms, statuses, step types and condition fields the stub accepts.
var (
	Statuses    = []string{"draft", "pilot", "live"}
	StepTypes   = []string{"app", "package", "script", "wait", "os_update", "security_check", "condition", "restart"}
	CondFields  = []string{"department", "model", "chip", "os_min", "group"}
	CondOps     = []string{"is", "is_not", "at_least"}
	OnFailure   = []string{"", "continue", "stop"}
	SourceKinds = []string{"", "jamf_policy", "intune_app", "package", "script", "profile", "ordinode", "builtin"}
)

// Limits.
const (
	MaxWorkflows   = 200
	MaxStepsPerRun = 60
	MaxConditions  = 8
	MaxText        = 500
	MaxName        = 120
	MaxLogoBytes   = 200 << 10 // data URL length
)

// Condition is one "Department is Marketing" chip.
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Source says where a step gets what it installs or runs.
type Source struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
	Name string `json:"name,omitempty"`
}

// Step is one card in the Essentials or Background lane.
type Step struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Label      string            `json:"label"`
	Detail     string            `json:"detail,omitempty"`
	Source     Source            `json:"source"`
	EstMin     int               `json:"est_min"`
	Retries    *int              `json:"retries,omitempty"`     // nil = Setup default
	TimeoutMin *int              `json:"timeout_min,omitempty"` // nil = Setup default
	ShowUser   bool              `json:"show_user"`
	OnFailure  string            `json:"on_failure,omitempty"`
	Conditions []Condition       `json:"conditions,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
}

// Plan is what one platform runs: the Essentials lane (the user waits)
// and the Background lane (runs after the user starts working). Scope
// holds the platform's own conditions (OS at least, chip).
type Plan struct {
	Scope      []Condition `json:"scope"`
	Essentials []Step      `json:"essentials"`
	Background []Step      `json:"background"`
}

// Workflow is one Setup workflow, with a plan per platform (the builder's
// Mac / Windows switch). A nil plan: the workflow does not run there.
type Workflow struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	Scope             []Condition `json:"scope"`
	NewEnrollmentOnly bool        `json:"new_enrollment_only"`
	Status            string      `json:"status"`
	Version           int         `json:"version"`
	MacOS             *Plan       `json:"macos,omitempty"`
	Windows           *Plan       `json:"windows,omitempty"`
	CreatedAt         time.Time   `json:"created_at"`
	UpdatedAt         time.Time   `json:"updated_at"`
	UpdatedBy         string      `json:"updated_by,omitempty"`
	PublishedAt       *time.Time  `json:"published_at,omitempty"`
	Sample            bool        `json:"sample,omitempty"`
}

// Settings are the end-user branding and the step defaults.
type Settings struct {
	BrandName         string    `json:"brand_name"`
	Logo              string    `json:"logo,omitempty"` // data:image/png|jpeg;base64,...
	Accent            string    `json:"accent"`
	SupportText       string    `json:"support_text"`
	DefaultRetries    int       `json:"default_retries"`
	DefaultTimeoutMin int       `json:"default_timeout_min"`
	AllowSkipAfterMin int       `json:"allow_skip_after_min"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
}

// DefaultSettings are used until an admin saves the Settings tab.
func DefaultSettings() Settings {
	return Settings{BrandName: "Setup", Accent: "#3DF2B0", SupportText: "Need help? Call the IT desk at extension 4357.",
		DefaultRetries: 3, DefaultTimeoutMin: 15, AllowSkipAfterMin: 0}
}

// Audit records a change (core.AuditService.Record); may be nil.
type Audit func(ctx context.Context, e core.AuditEvent) error

// Store keeps the workflows and settings in memory and in one JSON file.
type Store struct {
	mu       sync.Mutex
	path     string // "" = memory only
	now      func() time.Time
	audit    Audit
	wfs      map[string]*Workflow
	settings Settings
}

type fileData struct {
	Workflows []*Workflow `json:"workflows"`
	Settings  Settings    `json:"settings"`
}

// Errors (the HTTP layer maps them to 400/404/409).
var (
	ErrInvalid  = errors.New("invalid")
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

// Open loads dir/setup.json, or starts with the sample workflows when it
// does not exist. dir "" keeps everything in memory.
func Open(dir string, audit Audit, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{audit: audit, now: now, wfs: map[string]*Workflow{}, settings: DefaultSettings()}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		s.path = filepath.Join(dir, "setup.json")
		b, err := os.ReadFile(s.path)
		switch {
		case err == nil:
			var fd fileData
			if err := json.Unmarshal(b, &fd); err != nil {
				return nil, fmt.Errorf("setup: %s: %w", s.path, err)
			}
			for _, w := range fd.Workflows {
				if w != nil && w.ID != "" {
					s.wfs[w.ID] = w
				}
			}
			s.settings = fd.Settings
			return s, nil
		case !errors.Is(err, os.ErrNotExist):
			return nil, err
		}
	}
	for _, w := range SampleWorkflows(now()) {
		s.wfs[w.ID] = w
	}
	return s, s.saveLocked()
}

// saveLocked writes the file atomically (temp file + rename).
func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	fd := fileData{Settings: s.settings}
	for _, w := range s.sortedLocked() {
		fd.Workflows = append(fd.Workflows, w)
	}
	b, err := json.MarshalIndent(fd, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".setup-*.tmp") // 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func (s *Store) sortedLocked() []*Workflow {
	out := make([]*Workflow, 0, len(s.wfs))
	for _, w := range s.wfs {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func clone(w *Workflow) *Workflow {
	b, _ := json.Marshal(w)
	var c Workflow
	_ = json.Unmarshal(b, &c)
	return &c
}

// List returns every workflow, newest change first.
func (s *Store) List() []*Workflow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Workflow
	for _, w := range s.sortedLocked() {
		out = append(out, clone(w))
	}
	return out
}

// Get returns one workflow.
func (s *Store) Get(id string) (*Workflow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.wfs[id]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(w), nil
}

// Save creates (in.ID "") or replaces a workflow. Saving a pilot or live
// workflow starts the next draft version: the stub keeps one copy, so the
// published version is not kept separately (Atlas: versions).
func (s *Store) Save(ctx context.Context, in Workflow) (*Workflow, error) {
	if err := Validate(&in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	var w *Workflow
	if in.ID == "" {
		if len(s.wfs) >= MaxWorkflows {
			return nil, invalidf("at most %d workflows", MaxWorkflows)
		}
		in.ID = "wf_" + randomHex(6)
		in.CreatedAt, in.Status, in.Version = now, "draft", 1
		w = &in
	} else {
		old, ok := s.wfs[in.ID]
		if !ok {
			return nil, ErrNotFound
		}
		in.CreatedAt, in.Version, in.Status, in.PublishedAt = old.CreatedAt, old.Version, old.Status, old.PublishedAt
		if old.Status != "draft" {
			in.Status, in.Version = "draft", old.Version+1
		}
		in.Sample = old.Sample
		w = &in
	}
	w.UpdatedAt, w.UpdatedBy = now, core.ActorFromContext(ctx)
	old := s.wfs[w.ID]
	s.wfs[w.ID] = w
	if err := s.saveLocked(); err != nil {
		if old == nil {
			delete(s.wfs, w.ID)
		} else {
			s.wfs[w.ID] = old
		}
		return nil, err
	}
	s.record(ctx, "setup.workflow_saved", w.ID, map[string]string{"name": w.Name, "version": fmt.Sprint(w.Version)})
	return clone(w), nil
}

// Publish moves a workflow to "pilot" or "live". It refuses a workflow with
// findings of level "error" (a secret in a field, an unknown source).
func (s *Store) Publish(ctx context.Context, id, target string) (*Workflow, []Finding, error) {
	if target != "pilot" && target != "live" {
		return nil, nil, invalidf("target must be pilot or live")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.wfs[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	fs := Check(w, s.settings)
	for _, f := range fs {
		if f.Level == "error" {
			return nil, fs, fmt.Errorf("%w: %s", ErrConflict, f.Text)
		}
	}
	now := s.now().UTC()
	prev := *w
	w.Status, w.PublishedAt, w.UpdatedAt, w.UpdatedBy = target, &now, now, core.ActorFromContext(ctx)
	if err := s.saveLocked(); err != nil {
		*w = prev
		return nil, nil, err
	}
	s.record(ctx, "setup.workflow_published", w.ID, map[string]string{"name": w.Name, "status": target, "version": fmt.Sprint(w.Version)})
	return clone(w), fs, nil
}

// Delete removes a workflow.
func (s *Store) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.wfs[id]
	if !ok {
		return ErrNotFound
	}
	delete(s.wfs, id)
	if err := s.saveLocked(); err != nil {
		s.wfs[id] = w
		return err
	}
	s.record(ctx, "setup.workflow_deleted", id, map[string]string{"name": w.Name})
	return nil
}

// Settings returns the Setup settings.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// SaveSettings replaces the Setup settings.
func (s *Store) SaveSettings(ctx context.Context, in Settings) (Settings, error) {
	if err := ValidateSettings(&in); err != nil {
		return Settings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	in.UpdatedAt = s.now().UTC()
	prev := s.settings
	s.settings = in
	if err := s.saveLocked(); err != nil {
		s.settings = prev
		return Settings{}, err
	}
	s.record(ctx, "setup.settings_saved", "setup", nil)
	return in, nil
}

func (s *Store) record(ctx context.Context, action, id string, details map[string]string) {
	if s.audit == nil {
		return
	}
	// Drafts may still hold a secret (Check blocks only publishing): never
	// copy one into the audit log.
	for k, v := range details {
		if LooksSecret(v) != "" {
			details[k] = "[redacted]"
		}
	}
	_ = s.audit(ctx, core.AuditEvent{Action: action, TargetType: "settings", TargetID: id, Details: details})
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func oneOf(v string, list []string) bool {
	for _, x := range list {
		if v == x {
			return true
		}
	}
	return false
}

var (
	idRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	colorRe  = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
	logoRe   = regexp.MustCompile(`^data:image/(png|jpeg);base64,[A-Za-z0-9+/]+={0,2}$`)
	ctrlRe   = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)
	paramKey = regexp.MustCompile(`^[a-z_]{1,32}$`)
)

func text(field, v string, max int, required bool) error {
	if required && strings.TrimSpace(v) == "" {
		return invalidf("%s is required", field)
	}
	if len([]rune(v)) > max {
		return invalidf("%s is longer than %d characters", field, max)
	}
	if ctrlRe.MatchString(v) {
		return invalidf("%s contains control characters", field)
	}
	return nil
}

func validateConds(where string, cs []Condition, platform string) error {
	if len(cs) > MaxConditions {
		return invalidf("%s: at most %d conditions", where, MaxConditions)
	}
	for _, c := range cs {
		if !oneOf(c.Field, CondFields) || !oneOf(c.Op, CondOps) {
			return invalidf("%s: unknown condition %q %q", where, c.Field, c.Op)
		}
		if platform == "" && (c.Field == "chip" || c.Field == "os_min") {
			return invalidf("%s: %s belongs in the Mac or Windows scope", where, c.Field)
		}
		if c.Field == "chip" && platform != "macos" {
			return invalidf("%s: the chip condition is for Mac plans only", where)
		}
		if c.Field == "chip" && c.Value != "apple_silicon" && c.Value != "intel" {
			return invalidf("%s: chip is apple_silicon or intel", where)
		}
		if (c.Op == "at_least") != (c.Field == "os_min") {
			return invalidf("%s: %q works only with %s", where, c.Op, c.Field)
		}
		if err := text(where+" condition value", c.Value, 120, true); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks a workflow from the console (shape only; Check finds the
// problems an admin should fix before publishing).
func Validate(w *Workflow) error {
	if w.ID != "" && !idRe.MatchString(w.ID) {
		return invalidf("bad id")
	}
	w.Name = strings.TrimSpace(w.Name)
	if err := text("name", w.Name, MaxName, true); err != nil {
		return err
	}
	if w.MacOS == nil && w.Windows == nil {
		return invalidf("a workflow needs a Mac or a Windows plan")
	}
	if err := validateConds("scope", w.Scope, ""); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, pp := range []struct {
		platform string
		plan     *Plan
	}{{"macos", w.MacOS}, {"windows", w.Windows}} {
		if pp.plan == nil {
			continue
		}
		if err := validatePlan(pp.platform, pp.plan, seen); err != nil {
			return err
		}
	}
	return nil
}

func validatePlan(platform string, p *Plan, seen map[string]bool) error {
	name := map[string]string{"macos": "Mac", "windows": "Windows"}[platform]
	if err := validateConds(name+" scope", p.Scope, platform); err != nil {
		return err
	}
	if p.Essentials == nil {
		p.Essentials = []Step{}
	}
	if p.Background == nil {
		p.Background = []Step{}
	}
	if len(p.Essentials)+len(p.Background) > MaxStepsPerRun {
		return invalidf("%s: at most %d steps", name, MaxStepsPerRun)
	}
	for _, lane := range []struct {
		name  string
		steps []Step
	}{{"Essentials", p.Essentials}, {"Background", p.Background}} {
		for i := range lane.steps {
			st := &lane.steps[i]
			where := fmt.Sprintf("%s %s step %d", name, lane.name, i+1)
			if !idRe.MatchString(st.ID) || seen[st.ID] {
				return invalidf("%s: missing or duplicate id", where)
			}
			seen[st.ID] = true
			if !oneOf(st.Type, StepTypes) {
				return invalidf("%s: unknown type %q", where, st.Type)
			}
			if err := text(where+" label", st.Label, MaxName, true); err != nil {
				return err
			}
			if err := text(where+" detail", st.Detail, MaxText, false); err != nil {
				return err
			}
			if !oneOf(st.Source.Kind, SourceKinds) {
				return invalidf("%s: unknown source kind %q", where, st.Source.Kind)
			}
			if err := text(where+" source", st.Source.Ref, 200, false); err != nil {
				return err
			}
			if err := text(where+" source name", st.Source.Name, 200, false); err != nil {
				return err
			}
			if st.EstMin < 0 || st.EstMin > 240 {
				return invalidf("%s: estimate must be 0-240 minutes", where)
			}
			if st.Retries != nil && (*st.Retries < 0 || *st.Retries > 10) {
				return invalidf("%s: retries must be 0-10", where)
			}
			if st.TimeoutMin != nil && (*st.TimeoutMin < 1 || *st.TimeoutMin > 240) {
				return invalidf("%s: timeout must be 1-240 minutes", where)
			}
			if !oneOf(st.OnFailure, OnFailure) {
				return invalidf("%s: on_failure must be continue or stop", where)
			}
			if err := validateConds(where, st.Conditions, platform); err != nil {
				return err
			}
			if len(st.Params) > 10 {
				return invalidf("%s: too many parameters", where)
			}
			for k, v := range st.Params {
				if !paramKey.MatchString(k) {
					return invalidf("%s: bad parameter name", where)
				}
				if err := text(where+" "+k, v, MaxText, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ValidateSettings checks the Settings tab.
func ValidateSettings(s *Settings) error {
	s.BrandName = strings.TrimSpace(s.BrandName)
	if err := text("brand name", s.BrandName, 60, true); err != nil {
		return err
	}
	if err := text("support text", s.SupportText, 300, false); err != nil {
		return err
	}
	if !colorRe.MatchString(s.Accent) {
		return invalidf("accent must be a #RRGGBB color")
	}
	if s.Logo != "" && (len(s.Logo) > MaxLogoBytes || !logoRe.MatchString(s.Logo)) {
		return invalidf("logo must be a PNG or JPEG data URL under %d KB", MaxLogoBytes>>10)
	}
	if s.DefaultRetries < 0 || s.DefaultRetries > 10 {
		return invalidf("default retries must be 0-10")
	}
	if s.DefaultTimeoutMin < 1 || s.DefaultTimeoutMin > 240 {
		return invalidf("default timeout must be 1-240 minutes")
	}
	if s.AllowSkipAfterMin < 0 || s.AllowSkipAfterMin > 240 {
		return invalidf("skip after must be 0-240 minutes")
	}
	return nil
}
