package patching

import (
	"crypto/rand"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// Update plan limits (PatchOps update-plans.mjs).
const (
	maxPlanName    = 80
	maxPlanQuery   = 4000
	maxPlanTarget  = 40
	maxPlanOwner   = 80
	maxPlanNotes   = 1000
	maxRingName    = 40
	maxRings       = 6
	maxPlans       = 50
	planHistoryMax = 120
)

// Ring and plan states.
const (
	RingEmpty      = "empty"
	RingDone       = "done"
	RingOverdue    = "overdue"
	RingUpcoming   = "upcoming"
	RingInProgress = "in_progress"

	PlanComplete = "complete"
	PlanOverdue  = "overdue"
	PlanOnTrack  = "on_track"

	MemberUpdated = "updated"
	MemberPending = "pending"
	MemberNoData  = "no_data"
)

var (
	planIDRe  = regexp.MustCompile(`^plan_[A-Za-z0-9_-]{4,40}$`)
	dayRe     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	appFilter = regexp.MustCompile(`f/\s*\w+`)
)

// day returns s when it is YYYY-MM-DD, else "" (PatchOps day()). A value
// in that form that is not a real calendar date ("2026-02-31") is an error
// rather than silently dropped.
func day(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if !dayRe.MatchString(s) {
		return "", true
	}
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return s, false
	}
	return s, true
}

// newPlanID returns "plan_" + 12 random hex characters.
func newPlanID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("patching: crypto/rand failed: " + err.Error())
	}
	return "plan_" + hex.EncodeToString(b[:])
}

// validQuery trims and length-limits a query and checks that it parses
// (entity "Device": top-level query; otherwise a clause on that entity).
// Errors are prefixed with label.
func validQuery(src, entity, label string) (string, error) {
	v := clip(src, maxPlanQuery)
	if v == "" {
		return "", nil
	}
	if err := engine.validate(v, entity); err != nil {
		if isNotImplemented(err) {
			return "", err
		}
		return "", invalidf("%s: %s", label, err.Error())
	}
	return v, nil
}

// SanitizeUpdatePlan validates a plan (see doc.go). Errors wrap
// core.ErrInvalid with a readable message ("Ring \"Pilot\": the deadline is
// before the start").
func SanitizeUpdatePlan(in core.UpdatePlan) (core.UpdatePlan, error) {
	out := core.UpdatePlan{CreatedAt: in.CreatedAt, UpdatedAt: in.UpdatedAt}
	out.Name = clip(in.Name, maxPlanName)
	if out.Name == "" {
		return core.UpdatePlan{}, invalidf("Give the plan a name")
	}
	app, err := validQuery(in.App, query.EntityApp, "Software")
	if err != nil {
		return core.UpdatePlan{}, err
	}
	if app == "" || !appFilter.MatchString(app) {
		return core.UpdatePlan{}, invalidf("Say which software this plan updates")
	}
	out.App = app
	out.TargetVersion = clip(in.TargetVersion, maxPlanTarget)
	if out.TargetVersion == "" || out.TargetVersion[0] < '0' || out.TargetVersion[0] > '9' {
		return core.UpdatePlan{}, invalidf("Set the version to reach, e.g. 143.0")
	}
	rings := in.Rings
	if len(rings) > maxRings {
		rings = rings[:maxRings]
	}
	for i, r := range rings {
		name := clip(r.Name, maxRingName)
		label := name
		if label == "" {
			label = strconv.Itoa(i + 1)
		}
		devices, err := validQuery(r.Devices, query.EntityDevice, `Ring "`+label+`"`)
		if err != nil {
			return core.UpdatePlan{}, err
		}
		if name == "" {
			name = "Ring " + strconv.Itoa(i+1)
		}
		start, ok := day(r.Start)
		if !ok {
			return core.UpdatePlan{}, invalidf("Ring %q: start %q is not a valid date", name, start)
		}
		deadline, ok := day(r.Deadline)
		if !ok {
			return core.UpdatePlan{}, invalidf("Ring %q: deadline %q is not a valid date", name, deadline)
		}
		out.Rings = append(out.Rings, core.PlanRing{Name: name, Devices: devices, Start: start, Deadline: deadline})
	}
	if len(out.Rings) == 0 {
		return core.UpdatePlan{}, invalidf("Add at least one ring")
	}
	for _, r := range out.Rings {
		if r.Start != "" && r.Deadline != "" && r.Deadline < r.Start {
			return core.UpdatePlan{}, invalidf("Ring %q: the deadline is before the start", r.Name)
		}
	}
	if planIDRe.MatchString(in.ID) {
		out.ID = in.ID
	} else {
		out.ID = newPlanID()
	}
	switch in.Platform {
	case string(core.PlatformWindows), string(core.PlatformMacOS):
		out.Platform = in.Platform
	}
	out.Owner = clip(in.Owner, maxPlanOwner)
	out.Notes = clip(in.Notes, maxPlanNotes)
	switch in.Status {
	case core.PlanStatusDraft, core.PlanStatusActive, core.PlanStatusPaused, core.PlanStatusDone:
		out.Status = in.Status
	default:
		out.Status = core.PlanStatusActive
	}
	return out, nil
}

// planMatchers are the compiled conditions of a plan: appMatch tells
// whether an installed app is the plan's software, ringMatch[i] whether a
// device belongs to ring i (nil = everyone not in an earlier ring).
type planMatchers struct {
	appMatch  func(core.SourceApp) bool
	ringMatch []func(*core.FleetDevice) bool
}

func compilePlan(p core.UpdatePlan, now time.Time) (*planMatchers, error) {
	app, err := engine.app(p.App, now)
	if err != nil {
		if isNotImplemented(err) {
			return nil, err
		}
		return nil, invalidf("Software: %s", err.Error())
	}
	m := &planMatchers{appMatch: app}
	for _, r := range p.Rings {
		if strings.TrimSpace(r.Devices) == "" {
			m.ringMatch = append(m.ringMatch, nil)
			continue
		}
		match, err := engine.device(r.Devices, now)
		if err != nil {
			if isNotImplemented(err) {
				return nil, err
			}
			return nil, invalidf("Ring %q: %s", r.Name, err.Error())
		}
		m.ringMatch = append(m.ringMatch, match)
	}
	return m, nil
}

// queryEngine is the query language as the plans use it. The production
// engine is internal/posture/query; tests may swap in a small fake so the
// plan logic is tested on its own.
type queryEngine struct {
	// validate checks a Device query (entity "Device") or a clause on entity.
	validate func(src, entity string) error
	app      func(src string, now time.Time) (func(core.SourceApp) bool, error)
	device   func(src string, now time.Time) (func(*core.FleetDevice) bool, error)
}

var realEngine = queryEngine{
	validate: func(src, entity string) error {
		var err error
		if entity == query.EntityDevice {
			_, err = query.Parse(src)
		} else {
			_, err = query.ParseEntityClause(src, entity)
		}
		return err
	},
	app: func(src string, now time.Time) (func(core.SourceApp) bool, error) {
		c, err := query.ParseEntityClause(src, query.EntityApp)
		if err != nil {
			return nil, err
		}
		return func(a core.SourceApp) bool { return query.MatchApp(c, a, now) }, nil
	},
	device: func(src string, now time.Time) (func(*core.FleetDevice) bool, error) {
		q, err := query.Parse(src)
		if err != nil {
			return nil, err
		}
		return func(d *core.FleetDevice) bool { return query.MatchDevice(q, d, now) }, nil
	},
}

var engine = realEngine

// EvaluateUpdatePlan computes ring membership and progress (members always
// included; callers strip them).
func EvaluateUpdatePlan(p core.UpdatePlan, devices []core.FleetDevice, now time.Time, loc *time.Location) (*core.UpdatePlanProgress, error) {
	m, err := compilePlan(p, now)
	if err != nil {
		return nil, err
	}
	return evaluate(p, devices, m, now, loc), nil
}

// installedVersion is the highest installed version of the plan's software
// on a device; ok is false when the software is not installed.
func installedVersion(d *core.FleetDevice, match func(core.SourceApp) bool) (best string, ok bool) {
	for _, a := range d.Apps {
		if !match(a) {
			continue
		}
		if !ok || core.CompareVersions(a.Version, best) > 0 {
			best, ok = a.Version, true
		}
	}
	return best, ok
}

func pct(updated, total int) *float64 {
	if total == 0 {
		return nil
	}
	v := math.Round(float64(updated)/float64(total)*1000) / 10
	return &v
}

// localDate returns the calendar date of t in loc as YYYY-MM-DD.
func localDate(t time.Time, loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	return t.In(loc).Format("2006-01-02")
}

// daysBetween counts calendar days from a to b (both YYYY-MM-DD). It works
// on dates, not durations, so DST changes never shift the result.
func daysBetween(a, b string) (int, bool) {
	ta, err1 := time.Parse("2006-01-02", a)
	tb, err2 := time.Parse("2006-01-02", b)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return int(math.Round(tb.Sub(ta).Hours() / 24)), true
}

func evaluate(p core.UpdatePlan, devices []core.FleetDevice, m *planMatchers, now time.Time, loc *time.Location) *core.UpdatePlanProgress {
	today := localDate(now, loc)
	res := &core.UpdatePlanProgress{UpdatePlan: p, Rings: make([]core.RingProgress, len(p.Rings))}
	for i, r := range p.Rings {
		res.Rings[i] = core.RingProgress{PlanRing: r, Members: []core.PlanMember{}}
	}
	assigned := make(map[string]bool, len(devices))
	for i := range p.Rings {
		var match func(*core.FleetDevice) bool
		if i < len(m.ringMatch) {
			match = m.ringMatch[i]
		}
		ring := &res.Rings[i]
		for di := range devices {
			d := &devices[di]
			if match != nil && !match(d) {
				continue
			}
			if assigned[d.ID] || (p.Platform != "" && d.Platform != p.Platform) {
				continue
			}
			// A device belongs to the first ring it matches, even when the
			// software turns out not to be installed (PatchOps behaviour).
			assigned[d.ID] = true
			var status, version string
			if d.AppsSource == "" {
				status = MemberNoData
			} else {
				v, ok := installedVersion(d, m.appMatch)
				if !ok {
					continue // the software isn't on this device: not part of the rollout
				}
				version = v
				if core.CompareVersions(v, p.TargetVersion) >= 0 {
					status = MemberUpdated
				} else {
					status = MemberPending
				}
			}
			switch status {
			case MemberUpdated:
				ring.Counts.Updated++
			case MemberPending:
				ring.Counts.Pending++
			default:
				ring.Counts.NoData++
			}
			user := d.User.Name
			if user == "" {
				user = d.User.Email
			}
			ring.Members = append(ring.Members, core.PlanMember{DeviceID: d.ID, Hostname: d.Hostname, Platform: d.Platform,
				User: user, Version: version, Status: status, LastSeen: d.LastCheckIn})
		}
	}
	var totals core.PlanTotals
	for i := range res.Rings {
		r := &res.Rings[i]
		r.Total = r.Counts.Updated + r.Counts.Pending
		r.Pct = pct(r.Counts.Updated, r.Total)
		if r.Deadline != "" {
			if n, ok := daysBetween(today, r.Deadline); ok {
				r.DaysLeft = &n
			}
		}
		switch {
		case r.Total == 0:
			r.State = RingEmpty
		case r.Start != "" && today < r.Start:
			r.State = RingUpcoming // not started yet, even if already updated
		case r.Counts.Pending == 0:
			r.State = RingDone
		case r.DaysLeft != nil && *r.DaysLeft < 0:
			r.State = RingOverdue
		default:
			r.State = RingInProgress
		}
		totals.Updated += r.Counts.Updated
		totals.Pending += r.Counts.Pending
		totals.NoData += r.Counts.NoData
	}
	totals.Total = totals.Updated + totals.Pending
	totals.Pct = pct(totals.Updated, totals.Total)
	res.Totals = totals

	anyOverdue := false
	for _, r := range res.Rings {
		anyOverdue = anyOverdue || r.State == RingOverdue
	}
	switch {
	case p.Status != core.PlanStatusActive:
		res.State = p.Status
	case totals.Total > 0 && totals.Pending == 0:
		res.State = PlanComplete
	case anyOverdue:
		res.State = PlanOverdue
	default:
		res.State = PlanOnTrack
	}
	for _, r := range res.Rings {
		if r.State == RingInProgress || r.State == RingOverdue {
			res.CurrentRing = r.Name
			break
		}
	}
	if res.CurrentRing == "" {
		for _, r := range res.Rings {
			if r.State == RingUpcoming {
				res.CurrentRing = r.Name
				break
			}
		}
	}
	return res
}

// stripMembers removes the member lists (list views and previews).
func stripMembers(p *core.UpdatePlanProgress) {
	for i := range p.Rings {
		p.Rings[i].Members = nil
	}
}
