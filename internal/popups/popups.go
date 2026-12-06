// Package popups implements core.PopupService: computer groups (smart =
// saved Ordinode search, static = hand-picked) and popup rules that show
// the signed-in user of a computer failing a check (not restarted for N
// days, CrowdStrike missing, FileVault off, ...) a message through the
// Ordinode Agent, at most once every RepeatHours while it keeps failing.
//
// Groups, rules and the last time each computer was sent each rule's popup
// are stored as settings (JSON). Evaluate is run by the server every few
// minutes.
package popups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// Setting keys.
const (
	SettingGroups = "popups.groups"
	SettingRules  = "popups.rules"
	SettingSent   = "popups.sent"
)

const (
	maxPreview   = 200
	maxNameLen   = 80
	maxDescLen   = 300
	maxQueryLen  = 2000
	maxSendBatch = 5000
)

// Store is what the service needs from core.Store.
type Store interface {
	GetSetting(ctx context.Context, key string) ([]byte, error)
	PutSetting(ctx context.Context, key string, value []byte, at time.Time) error
	GetAgent(ctx context.Context, id string) (*core.Agent, error)
}

// Posture returns the merged fleet.
type Posture interface {
	Snapshot(ctx context.Context, fresh bool) (*core.PostureSnapshot, error)
}

// Notifier queues a popup for a device's agent.
type Notifier interface {
	CreateNotification(ctx context.Context, req core.CreateNotificationRequest) (*core.AgentNotification, error)
}

// Config configures New.
type Config struct {
	Store    Store    // required
	Posture  Posture  // required
	Notifier Notifier // nil = popups cannot be sent (rules still preview)
	Audit    core.AuditService
	Clock    core.Clock
	IDs      core.IDGenerator
	Log      *slog.Logger
}

// Service implements core.PopupService.
type Service struct {
	cfg Config
	mu  sync.Mutex // serializes read-modify-write of the settings
}

// New returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Posture == nil {
		return nil, fmt.Errorf("%w: popups: store and posture are required", core.ErrInvalid)
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.IDs == nil {
		cfg.IDs = core.RandomIDs{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{cfg: cfg}, nil
}

var _ core.PopupService = (*Service)(nil)

func (s *Service) now() time.Time { return s.cfg.Clock.Now() }

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{core.ErrInvalid}, args...)...)
}

func (s *Service) audit(ctx context.Context, action, typ, id string, details map[string]string) {
	if s.cfg.Audit == nil {
		return
	}
	if err := s.cfg.Audit.Record(ctx, core.AuditEvent{Action: action, TargetType: typ, TargetID: id, Details: details}); err != nil {
		s.cfg.Log.Warn("popups: audit failed", "action", action, "err", err)
	}
}

func load[T any](ctx context.Context, s *Service, key string, out *T) error {
	b, err := s.cfg.Store.GetSetting(ctx, key)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func (s *Service) save(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.cfg.Store.PutSetting(ctx, key, b, s.now())
}

// clean trims, drops control characters and caps the length (runes).
func clean(v string, max int) string {
	v = strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if r := []rune(v); len(r) > max {
		v = strings.TrimSpace(string(r[:max]))
	}
	return v
}

func oneLine(v string, max int) string { return clean(strings.ReplaceAll(v, "\n", " "), max) }

// ---------------------------------------------------------------------------
// Groups

func (s *Service) groups(ctx context.Context) ([]core.ComputerGroup, error) {
	var gs []core.ComputerGroup
	if err := load(ctx, s, SettingGroups, &gs); err != nil {
		return nil, err
	}
	return gs, nil
}

// fleet returns the current merged devices.
func (s *Service) fleet(ctx context.Context) (*core.PostureSnapshot, error) {
	return s.cfg.Posture.Snapshot(ctx, false)
}

// matcher returns a membership test for g.
func matcher(g *core.ComputerGroup) (func(d *core.FleetDevice, now time.Time) bool, error) {
	switch g.Kind {
	case core.GroupSmart:
		q, err := query.Parse(g.Query)
		if err != nil {
			return nil, err
		}
		return func(d *core.FleetDevice, now time.Time) bool { return query.MatchDevice(q, d, now) }, nil
	default:
		set := make(map[string]bool, len(g.Members))
		for _, k := range g.Members {
			set[k] = true
		}
		return func(d *core.FleetDevice, _ time.Time) bool { return set[d.Key] }, nil
	}
}

// ListGroups implements core.PopupService (with member counts).
func (s *Service) ListGroups(ctx context.Context) ([]core.ComputerGroup, error) {
	gs, err := s.groups(ctx)
	if err != nil {
		return nil, err
	}
	snap, err := s.fleet(ctx)
	if err != nil {
		return nil, err
	}
	for i := range gs {
		m, err := matcher(&gs[i])
		if err != nil {
			continue // a broken query has no count
		}
		n := 0
		for j := range snap.Devices {
			if m(&snap.Devices[j], snap.GeneratedAt) {
				n++
			}
		}
		gs[i].Count = &n
	}
	sort.SliceStable(gs, func(a, b int) bool { return strings.ToLower(gs[a].Name) < strings.ToLower(gs[b].Name) })
	if gs == nil {
		gs = []core.ComputerGroup{}
	}
	return gs, nil
}

// GetGroup implements core.PopupService.
func (s *Service) GetGroup(ctx context.Context, id string) (*core.ComputerGroup, error) {
	gs, err := s.groups(ctx)
	if err != nil {
		return nil, err
	}
	for i := range gs {
		if gs[i].ID == id {
			return &gs[i], nil
		}
	}
	return nil, core.ErrNotFound
}

// SaveGroup implements core.PopupService.
func (s *Service) SaveGroup(ctx context.Context, in core.ComputerGroup) (*core.ComputerGroup, error) {
	g := core.ComputerGroup{ID: in.ID, Name: oneLine(in.Name, maxNameLen), Description: oneLine(in.Description, maxDescLen), Kind: in.Kind}
	if g.Name == "" {
		return nil, invalidf("a group needs a name")
	}
	switch g.Kind {
	case core.GroupSmart:
		g.Query = strings.TrimSpace(in.Query)
		if g.Query == "" || len(g.Query) > maxQueryLen {
			return nil, invalidf("a smart group needs a search (at most %d characters)", maxQueryLen)
		}
		if _, err := query.Parse(g.Query); err != nil {
			return nil, err
		}
	case core.GroupStatic:
		seen := map[string]bool{}
		for _, k := range in.Members {
			k = strings.TrimSpace(k)
			if k == "" || len(k) > 300 || seen[k] {
				continue
			}
			seen[k] = true
			g.Members = append(g.Members, k)
		}
		if len(g.Members) > core.MaxGroupMembers {
			return nil, invalidf("a static group has at most %d computers", core.MaxGroupMembers)
		}
	default:
		return nil, invalidf("kind must be smart or static")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	gs, err := s.groups(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	idx := -1
	for i := range gs {
		if gs[i].ID != g.ID && strings.EqualFold(gs[i].Name, g.Name) {
			return nil, fmt.Errorf("%w: a group named %q already exists", core.ErrConflict, g.Name)
		}
		if g.ID != "" && gs[i].ID == g.ID {
			idx = i
		}
	}
	action := "group.updated"
	if g.ID == "" {
		if len(gs) >= core.MaxComputerGroups {
			return nil, invalidf("at most %d groups", core.MaxComputerGroups)
		}
		g.ID, g.CreatedAt, g.CreatedBy = s.cfg.IDs.NewID(), now, core.ActorFromContext(ctx)
		g.UpdatedAt = now
		gs = append(gs, g)
		action = "group.created"
	} else {
		if idx < 0 {
			return nil, core.ErrNotFound
		}
		g.CreatedAt, g.CreatedBy, g.UpdatedAt = gs[idx].CreatedAt, gs[idx].CreatedBy, now
		gs[idx] = g
	}
	if err := s.save(ctx, SettingGroups, gs); err != nil {
		return nil, err
	}
	s.audit(ctx, action, "group", g.ID, map[string]string{"name": g.Name, "kind": g.Kind})
	return &g, nil
}

// DeleteGroup implements core.PopupService. A group used by a rule cannot
// be deleted (ErrConflict).
func (s *Service) DeleteGroup(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rules, err := s.rules(ctx)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.GroupID == id {
			return fmt.Errorf("%w: the popup rule %q uses this group", core.ErrConflict, r.Name)
		}
	}
	gs, err := s.groups(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(gs, func(g core.ComputerGroup) bool { return g.ID == id })
	if i < 0 {
		return core.ErrNotFound
	}
	name := gs[i].Name
	gs = slices.Delete(gs, i, i+1)
	if err := s.save(ctx, SettingGroups, gs); err != nil {
		return err
	}
	s.audit(ctx, "group.deleted", "group", id, map[string]string{"name": name})
	return nil
}

func member(d *core.FleetDevice) core.GroupMember {
	agent := d.AgentActionable()
	return core.GroupMember{Key: d.Key, ID: d.ID, Hostname: d.Hostname, SerialNumber: d.SerialNumber,
		Platform: d.Platform, User: firstNonEmpty(d.User.Name, d.User.Email), LastCheckIn: d.LastCheckIn, HasAgent: agent}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// GroupMembers implements core.PopupService. Static members that are no
// longer in the fleet are listed with their key only.
func (s *Service) GroupMembers(ctx context.Context, id string) ([]core.GroupMember, error) {
	g, err := s.GetGroup(ctx, id)
	if err != nil {
		return nil, err
	}
	m, err := matcher(g)
	if err != nil {
		return nil, err
	}
	snap, err := s.fleet(ctx)
	if err != nil {
		return nil, err
	}
	out := []core.GroupMember{}
	found := map[string]bool{}
	for i := range snap.Devices {
		d := &snap.Devices[i]
		if m(d, snap.GeneratedAt) {
			out = append(out, member(d))
			found[d.Key] = true
		}
	}
	for _, k := range g.Members {
		if !found[k] {
			out = append(out, core.GroupMember{Key: k, Hostname: "(no longer reported)"})
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Rules

func (s *Service) rules(ctx context.Context) ([]core.PopupRule, error) {
	var rs []core.PopupRule
	if err := load(ctx, s, SettingRules, &rs); err != nil {
		return nil, err
	}
	return rs, nil
}

// ListRules implements core.PopupService.
func (s *Service) ListRules(ctx context.Context) ([]core.PopupRule, error) {
	rs, err := s.rules(ctx)
	if err != nil {
		return nil, err
	}
	if rs == nil {
		rs = []core.PopupRule{}
	}
	return rs, nil
}

// defaultThreshold is the threshold used when a rule leaves it at 0.
func defaultThreshold(check string) int {
	switch check {
	case core.CheckReboot:
		return 14
	case core.CheckOSUpdates, core.CheckCompliance:
		return 1
	}
	return 0
}

// sanitizeRule validates a rule and fills defaults (ID and timestamps are
// left to the caller).
func (s *Service) sanitizeRule(ctx context.Context, in core.PopupRule) (core.PopupRule, error) {
	r := core.PopupRule{ID: in.ID, Name: oneLine(in.Name, maxNameLen), Enabled: in.Enabled, Check: in.Check,
		Threshold: in.Threshold, Platform: in.Platform, GroupID: strings.TrimSpace(in.GroupID),
		Title: oneLine(in.Title, core.MaxPopupTitle), Body: clean(in.Body, core.MaxPopupBody),
		Action: in.Action, Button: strings.ReplaceAll(oneLine(in.Button, 40), ",", " "), RepeatHours: in.RepeatHours,
		Icon: strings.TrimSpace(in.Icon), Style: in.Style, Position: in.Position}
	if !validIconRef(r.Icon) {
		return r, invalidf("unknown icon %q", r.Icon)
	}
	if id, ok := strings.CutPrefix(r.Icon, "icon:"); ok {
		is, err := s.icons(ctx)
		if err != nil {
			return r, err
		}
		if !slices.ContainsFunc(is, func(x core.PopupIcon) bool { return x.ID == id }) {
			return r, invalidf("the icon no longer exists")
		}
	}
	switch r.Style {
	case "", core.PopupStyleAlert:
		r.Style = core.PopupStyleAlert
		if r.Position == "" {
			r.Position = "center"
		}
	case core.PopupStyleToast:
		if r.Position == "" {
			r.Position = "top_right"
		}
	default:
		return r, invalidf("style must be alert or toast")
	}
	if !slices.Contains(core.PopupPositions, r.Position) {
		return r, invalidf("position must be one of %s", strings.Join(core.PopupPositions, ", "))
	}
	if !slices.Contains(core.PopupChecks, r.Check) {
		return r, invalidf("unknown check %q", r.Check)
	}
	if r.Name == "" {
		r.Name = r.Title
	}
	if r.Name == "" || r.Title == "" || r.Body == "" {
		return r, invalidf("a popup needs a name, a title and a message")
	}
	switch r.Check {
	case core.CheckReboot:
		if r.Threshold == 0 {
			r.Threshold = defaultThreshold(r.Check)
		}
		if r.Threshold < 1 || r.Threshold > 365 {
			return r, invalidf("restart threshold: 1 to 365 days")
		}
	case core.CheckOSUpdates, core.CheckCompliance:
		if r.Threshold == 0 {
			r.Threshold = 1
		}
		if r.Threshold < 1 || r.Threshold > 1000 {
			return r, invalidf("threshold: 1 to 1000")
		}
	default:
		r.Threshold = 0
	}
	switch r.Check {
	case core.CheckAppMissing:
		r.App = oneLine(in.App, 120)
		if r.App == "" {
			return r, invalidf("name the app that must be installed")
		}
	case core.CheckQuery:
		r.Query = strings.TrimSpace(in.Query)
		if r.Query == "" || len(r.Query) > maxQueryLen {
			return r, invalidf("a custom check needs a search (at most %d characters)", maxQueryLen)
		}
		if _, err := query.Parse(r.Query); err != nil {
			return r, err
		}
	}
	if r.Platform != "" && r.Platform != "macos" && r.Platform != "windows" {
		return r, invalidf("platform must be empty, macos or windows")
	}
	switch r.Action {
	case "", core.PopupActionOK:
		r.Action = core.PopupActionOK
	case core.PopupActionURL:
		u, err := url.Parse(strings.TrimSpace(in.URL))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "jamfselfservice" && u.Scheme != "companyportal") || len(in.URL) > 500 {
			return r, invalidf("the button link must be an https:// (or jamfselfservice:// / companyportal:) address")
		}
		r.URL = u.String()
	case core.PopupActionRestart:
	default:
		return r, invalidf("unknown button action %q", r.Action)
	}
	if r.Button == "" {
		r.Button = map[string]string{core.PopupActionOK: "OK", core.PopupActionURL: "Open", core.PopupActionRestart: "Restart now"}[r.Action]
	}
	if r.RepeatHours == 0 {
		r.RepeatHours = 24
	}
	if r.RepeatHours < 1 || r.RepeatHours > 720 {
		return r, invalidf("repeat every 1 to 720 hours")
	}
	if r.GroupID != "" {
		if _, err := s.GetGroup(ctx, r.GroupID); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return r, invalidf("the group no longer exists")
			}
			return r, err
		}
	}
	return r, nil
}

// SaveRule implements core.PopupService.
func (s *Service) SaveRule(ctx context.Context, in core.PopupRule) (*core.PopupRule, error) {
	r, err := s.sanitizeRule(ctx, in)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rules(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	action := "popup_rule.updated"
	if r.ID == "" {
		if len(rs) >= core.MaxPopupRules {
			return nil, invalidf("at most %d popup rules", core.MaxPopupRules)
		}
		r.ID, r.CreatedAt, r.UpdatedAt, r.CreatedBy = s.cfg.IDs.NewID(), now, now, core.ActorFromContext(ctx)
		rs = append(rs, r)
		action = "popup_rule.created"
	} else {
		i := slices.IndexFunc(rs, func(x core.PopupRule) bool { return x.ID == r.ID })
		if i < 0 {
			return nil, core.ErrNotFound
		}
		old := rs[i]
		r.CreatedAt, r.CreatedBy, r.UpdatedAt = old.CreatedAt, old.CreatedBy, now
		r.LastRunAt, r.Failing, r.Sent, r.NoAgent = old.LastRunAt, old.Failing, old.Sent, old.NoAgent
		rs[i] = r
	}
	if err := s.save(ctx, SettingRules, rs); err != nil {
		return nil, err
	}
	s.audit(ctx, action, "popup_rule", r.ID, map[string]string{"name": r.Name, "check": r.Check, "enabled": strconv.FormatBool(r.Enabled)})
	return &r, nil
}

// DeleteRule implements core.PopupService.
func (s *Service) DeleteRule(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rules(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rs, func(x core.PopupRule) bool { return x.ID == id })
	if i < 0 {
		return core.ErrNotFound
	}
	name := rs[i].Name
	rs = slices.Delete(rs, i, i+1)
	if err := s.save(ctx, SettingRules, rs); err != nil {
		return err
	}
	sent := map[string]map[string]time.Time{}
	if err := load(ctx, s, SettingSent, &sent); err == nil {
		delete(sent, id)
		_ = s.save(ctx, SettingSent, sent)
	}
	s.audit(ctx, "popup_rule.deleted", "popup_rule", id, map[string]string{"name": name})
	return nil
}

// ---------------------------------------------------------------------------
// Checks

// failing evaluates a check on one computer: whether it fails, and the
// values for the message placeholders. Computers that don't report what
// the check needs never fail it.
func failing(r *core.PopupRule, q *query.Query, d *core.FleetDevice, now time.Time) (bool, map[string]string) {
	vars := map[string]string{"computer": d.Hostname, "user": firstNonEmpty(d.User.Name, d.User.Email, "there"), "app": r.App}
	if d.LastRebootAt != nil {
		vars["days"] = strconv.Itoa(int(now.Sub(*d.LastRebootAt).Hours() / 24))
	}
	vars["updates"] = strconv.Itoa(len(d.PendingUpdates))
	if d.AgentCompliance != nil {
		vars["failed"] = strconv.Itoa(len(d.AgentCompliance.Failed))
	}
	switch r.Check {
	case core.CheckReboot:
		return d.LastRebootAt != nil && now.Sub(*d.LastRebootAt) >= time.Duration(r.Threshold)*24*time.Hour, vars
	case core.CheckCrowdStrike:
		if d.CrowdStrikeConnected {
			_, in := d.Sources[core.SourceCrowdStrike]
			return !in || !d.CrowdStrikeReporting, vars
		}
		if d.AppsSource == "" {
			return false, vars
		}
		return !hasApp(d, "falcon") && !hasApp(d, "crowdstrike"), vars
	case core.CheckAppMissing:
		return d.AppsSource != "" && !hasApp(d, r.App), vars
	case core.CheckEncryption:
		return d.Encrypted != nil && !*d.Encrypted, vars
	case core.CheckFirewall:
		return d.Security.Firewall != nil && !*d.Security.Firewall, vars
	case core.CheckOSUpdates:
		return d.UpdatesAt != nil && len(d.PendingUpdates) >= r.Threshold, vars
	case core.CheckOSOutdated:
		switch d.OSStatus {
		case "below_minimum", "unsupported", "older_release", "update_available":
			return true, vars
		}
		return false, vars
	case core.CheckCompliance:
		return d.AgentCompliance != nil && len(d.AgentCompliance.Failed) >= r.Threshold, vars
	case core.CheckQuery:
		return q != nil && query.MatchDevice(*q, d, now), vars
	case core.CheckNone:
		return true, vars
	}
	return false, vars
}

func hasApp(d *core.FleetDevice, name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, a := range d.Apps {
		if strings.Contains(strings.ToLower(a.Name), name) {
			return true
		}
	}
	return false
}

// fill replaces {computer} {user} {days} {updates} {app} {failed}.
func fill(text string, vars map[string]string) string {
	for k, v := range vars {
		text = strings.ReplaceAll(text, "{"+k+"}", v)
	}
	return text
}

// target is one failing computer in scope.
type target struct {
	d    *core.FleetDevice
	vars map[string]string
}

// targets returns the failing computers of the rule's scope.
func (s *Service) targets(ctx context.Context, r *core.PopupRule) ([]target, time.Time, error) {
	var q *query.Query
	if r.Check == core.CheckQuery {
		parsed, err := query.Parse(r.Query)
		if err != nil {
			return nil, time.Time{}, err
		}
		q = &parsed
	}
	var inGroup func(*core.FleetDevice, time.Time) bool
	if r.GroupID != "" {
		g, err := s.GetGroup(ctx, r.GroupID)
		if err != nil {
			return nil, time.Time{}, err
		}
		if inGroup, err = matcher(g); err != nil {
			return nil, time.Time{}, err
		}
	}
	snap, err := s.fleet(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	now := s.now()
	var out []target
	for i := range snap.Devices {
		d := &snap.Devices[i]
		if r.Platform != "" && d.Platform != r.Platform {
			continue
		}
		if inGroup != nil && !inGroup(d, snap.GeneratedAt) {
			continue
		}
		if ok, vars := failing(r, q, d, now); ok {
			out = append(out, target{d: d, vars: vars})
		}
	}
	return out, now, nil
}

// hasAgent: popups can reach the computer through its Ordinode Agent. An
// agent that joined the computer's Jamf / Intune / CrowdStrike record by
// an unconfirmed serial claim (core.AgentJoinClaim) does not count: it
// may be a spoofer, and the popup would carry the real computer's {user}
// and {computer}.
func hasAgent(d *core.FleetDevice) bool {
	return d.AgentActionable()
}

// Preview implements core.PopupService.
func (s *Service) Preview(ctx context.Context, in core.PopupRule) (*core.PopupPreview, error) {
	r, err := s.sanitizeRule(ctx, in)
	if err != nil {
		return nil, err
	}
	ts, _, err := s.targets(ctx, &r)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(ts, func(a, b int) bool { return hasAgent(ts[a].d) && !hasAgent(ts[b].d) })
	p := &core.PopupPreview{Failing: len(ts), Computers: []core.GroupMember{}, Title: r.Title, Body: r.Body}
	for i, t := range ts {
		if hasAgent(t.d) {
			p.WithAgent++
		} else {
			p.NoAgent++
		}
		if i < maxPreview {
			p.Computers = append(p.Computers, member(t.d))
		}
	}
	if len(ts) > 0 {
		p.Title, p.Body = fill(r.Title, ts[0].vars), fill(r.Body, ts[0].vars)
	}
	return p, nil
}

// agentDevice returns the Ordinode device ID of the computer's agent.
func (s *Service) agentDevice(ctx context.Context, d *core.FleetDevice) (string, error) {
	p, ok := d.Sources[core.SourceAgent]
	if !ok || !d.AgentActionable() {
		return "", core.ErrNotFound
	}
	a, err := s.cfg.Store.GetAgent(ctx, p.ID)
	if err != nil {
		return "", err
	}
	if a.Status != core.AgentStatusActive || a.DeviceID == "" {
		return "", core.ErrNotFound
	}
	return a.DeviceID, nil
}

// send queues the popup for one computer.
func (s *Service) send(ctx context.Context, r *core.PopupRule, t target) error {
	if s.cfg.Notifier == nil {
		return core.ErrNotImplemented
	}
	devID, err := s.agentDevice(ctx, t.d)
	if err != nil {
		return err
	}
	_, err = s.cfg.Notifier.CreateNotification(ctx, core.CreateNotificationRequest{
		DeviceID: devID, Title: fill(r.Title, t.vars), Body: fill(r.Body, t.vars), Presentation: "custom",
		Live: true, RuleID: r.ID, Action: r.Action, Button: r.Button, URL: r.URL,
		Icon: s.resolveIcon(ctx, r.Icon), Style: r.Style, Position: r.Position,
	})
	return err
}

// SendNow implements core.PopupService.
func (s *Service) SendNow(ctx context.Context, in core.PopupRule) (*core.PopupSendResult, error) {
	if s.cfg.Notifier == nil {
		return nil, core.ErrNotImplemented
	}
	r, err := s.sanitizeRule(ctx, in)
	if err != nil {
		return nil, err
	}
	ts, now, err := s.targets(ctx, &r)
	if err != nil {
		return nil, err
	}
	res := &core.PopupSendResult{}
	sentTo := []string{}
	for _, t := range ts {
		if !hasAgent(t.d) {
			res.NoAgent++
			continue
		}
		if res.Queued >= maxSendBatch {
			break
		}
		if err := s.send(ctx, &r, t); err != nil {
			res.Failed++
			s.cfg.Log.Warn("popups: send failed", "rule", r.ID, "computer", t.d.Hostname, "err", err)
			continue
		}
		res.Queued++
		sentTo = append(sentTo, t.d.Key)
	}
	if r.ID != "" {
		s.mu.Lock()
		s.recordSent(ctx, r.ID, sentTo, now, res.Queued)
		s.mu.Unlock()
	}
	s.audit(ctx, "popup.sent", "popup_rule", r.ID, map[string]string{"title": r.Title, "queued": strconv.Itoa(res.Queued)})
	return res, nil
}

// recordSent stores when each computer was last sent the rule (s.mu held).
func (s *Service) recordSent(ctx context.Context, ruleID string, keys []string, at time.Time, queued int) {
	sent := map[string]map[string]time.Time{}
	if err := load(ctx, s, SettingSent, &sent); err != nil {
		s.cfg.Log.Warn("popups: load sent state", "err", err)
	}
	if sent[ruleID] == nil {
		sent[ruleID] = map[string]time.Time{}
	}
	for _, k := range keys {
		sent[ruleID][k] = at
	}
	if err := s.save(ctx, SettingSent, sent); err != nil {
		s.cfg.Log.Warn("popups: save sent state", "err", err)
	}
	if queued == 0 {
		return
	}
	rs, err := s.rules(ctx)
	if err != nil {
		return
	}
	for i := range rs {
		if rs[i].ID == ruleID {
			rs[i].Sent += queued
		}
	}
	_ = s.save(ctx, SettingRules, rs)
}

// Evaluate implements core.PopupService: every enabled rule, every failing
// computer with an agent that was not sent this rule within RepeatHours.
func (s *Service) Evaluate(ctx context.Context) error {
	if s.cfg.Notifier == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, err := s.rules(ctx)
	if err != nil {
		return err
	}
	sent := map[string]map[string]time.Time{}
	if err := load(ctx, s, SettingSent, &sent); err != nil {
		return err
	}
	changed := false
	for i := range rs {
		r := &rs[i]
		if !r.Enabled {
			continue
		}
		ts, now, err := s.targets(ctx, r)
		if err != nil {
			s.cfg.Log.Warn("popups: rule skipped", "rule", r.ID, "err", err)
			continue
		}
		prev := sent[r.ID]
		next := map[string]time.Time{}
		r.Failing, r.NoAgent = len(ts), 0
		for _, t := range ts {
			key := t.d.Key
			if !hasAgent(t.d) {
				r.NoAgent++
				continue
			}
			if last, ok := prev[key]; ok && now.Sub(last) < time.Duration(r.RepeatHours)*time.Hour {
				next[key] = last
				continue
			}
			if err := s.send(ctx, r, t); err != nil {
				s.cfg.Log.Warn("popups: send failed", "rule", r.ID, "computer", t.d.Hostname, "err", err)
				continue
			}
			next[key] = now
			r.Sent++
		}
		// Computers that pass again are forgotten: if they fail later they
		// get the popup right away.
		sent[r.ID] = next
		r.LastRunAt = &now
		changed = true
	}
	if !changed {
		return nil
	}
	for id := range sent {
		if !slices.ContainsFunc(rs, func(r core.PopupRule) bool { return r.ID == id }) {
			delete(sent, id)
		}
	}
	if err := s.save(ctx, SettingSent, sent); err != nil {
		return err
	}
	return s.save(ctx, SettingRules, rs)
}
