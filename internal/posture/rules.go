package posture

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// clip trims s and cuts it to max characters (PatchOps text()).
func clip(s string, max int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
	}
	return s
}

func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)[:n]
}

// incompleteError marks input PatchOps silently skips (a rule without a
// name or detection, a dashboard without a name). It wraps core.ErrInvalid.
type incompleteError struct{ msg string }

func (e *incompleteError) Error() string { return e.msg }
func (e *incompleteError) Unwrap() error { return core.ErrInvalid }

func isIncomplete(err error) bool {
	var ie *incompleteError
	return errors.As(err, &ie)
}

func invalidf(format string, a ...any) error {
	return &query.Error{Msg: fmt.Sprintf(format, a...), Position: -1}
}

// ---------------------------------------------------------------------------
// Required / prohibited software

var (
	reRuleID     = regexp.MustCompile(`^rule_[\w-]{3,60}$`)
	reBundleID   = regexp.MustCompile(`(?i)^[a-z0-9-]+(\.[a-z0-9-]+){2,}$`)
	reQuoteChars = regexp.MustCompile(`["“”]`)
	reFalconName = regexp.MustCompile(`(?i)crowdstrike|falcon`)
	reRuleWord   = regexp.MustCompile(`(?i)SoftwareRule`)
)

// DetectSourceNone is the value stored for an explicit sensor opt-out
// before core.RuleDetectSource existed. It decodes as
// core.DetectSourceOff.
//
// Deprecated: use core.DetectSourceOff.
const DetectSourceNone = "none"

// PatternsToCondition converts legacy name patterns into an App condition
// ("name contains A" OR "bundle ID contains B" …); "" when none.
func PatternsToCondition(patterns []string) string {
	var list []string
	for _, p := range patterns {
		if p = strings.TrimSpace(reQuoteChars.ReplaceAllString(p, "")); p != "" {
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		return ""
	}
	term := func(p string) string {
		if reBundleID.MatchString(p) && !strings.ContainsAny(p, " \t") {
			return `f/ BundleId contains "` + p + `"`
		}
		return `f/ Name contains "` + p + `"`
	}
	if len(list) == 1 {
		return "e/ Software " + term(list[0])
	}
	parts := make([]string, len(list))
	for i, p := range list {
		parts[i] = "( " + term(p) + " )"
	}
	return "e/ Software " + strings.Join(parts, " OR ")
}

func validCondition(src, entity, label string) (string, error) {
	text := clip(src, 4000)
	if text == "" {
		return "", nil
	}
	var err error
	if entity == query.EntityDevice {
		if _, err = query.Parse(text); err == nil && reRuleWord.MatchString(text) {
			err = errors.New("can't refer to software rules")
		}
	} else {
		_, err = query.ParseEntityClause(text, entity)
	}
	if err != nil {
		return "", invalidf("%s: %s", label, err.Error())
	}
	return text, nil
}

func validSeverity(s, def string) string {
	if core.ValidSeverity(s) {
		return s
	}
	return def
}

func ruleID(id string) string {
	if reRuleID.MatchString(id) {
		return id
	}
	return "rule_" + randomHex(12)
}

// SanitizeSoftwareRule validates and normalizes a rule (PatchOps
// sanitizeSoftwareRule): name required (<= 80), kind software|os, mode,
// severity (default high, prohibited medium), detect conditions must parse
// (App clause for software, Device query for os; Device conditions may not
// mention SoftwareRule), CrowdStrike/Falcon required rules default
// DetectSource "crowdstrike" unless it is core.DetectSourceOff, ID generated
// "rule_" + 12 hex when missing or malformed. Errors wrap core.ErrInvalid.
// Legacy name patterns (in.MacOS / in.Windows) become the Detect condition
// of a platform that has none (software rules only); the result never
// carries patterns.
func SanitizeSoftwareRule(in core.SoftwareRule) (core.SoftwareRule, error) {
	in = upgradePatterns(in)
	name := clip(in.Name, 80)
	if name == "" {
		return core.SoftwareRule{}, &incompleteError{"A rule needs a name"}
	}
	scope := ""
	if in.Scope != "" {
		var err error
		if scope, err = validCondition(in.Scope, query.EntityDevice, "Applies to"); err != nil {
			return core.SoftwareRule{}, err
		}
	}
	detect := map[string]string{}
	if in.Kind == core.RuleKindOS {
		for _, p := range []struct{ key, label string }{{"macos", "Mac requirement"}, {"windows", "Windows requirement"}} {
			c, err := validCondition(in.Detect[p.key], query.EntityDevice, p.label)
			if err != nil {
				return core.SoftwareRule{}, err
			}
			if c != "" {
				detect[p.key] = c
			}
		}
		if len(detect) == 0 {
			return core.SoftwareRule{}, &incompleteError{"Give the rule a name and say how to detect it"}
		}
		return core.SoftwareRule{ID: ruleID(in.ID), Kind: core.RuleKindOS, Name: name, Mode: core.RuleModeRequired,
			Severity: validSeverity(in.Severity, core.SeverityHigh), Scope: scope, Detect: detect,
			Platforms: map[string]bool{"macos": detect["macos"] != "", "windows": detect["windows"] != ""}}, nil
	}
	for _, p := range []struct{ key, label string }{{"macos", "Mac detection"}, {"windows", "Windows detection"}} {
		c, err := validCondition(in.Detect[p.key], query.EntityApp, p.label)
		if err != nil {
			return core.SoftwareRule{}, err
		}
		if c != "" {
			detect[p.key] = c
		}
	}
	mode := core.RuleModeRequired
	if in.Mode == core.RuleModeProhibited {
		mode = core.RuleModeProhibited
	}
	detectSource := in.DetectSource
	switch detectSource {
	case core.DetectSourceUnset:
		if reFalconName.MatchString(name) && mode == core.RuleModeRequired {
			detectSource = core.DetectSourceCrowdStrike
		}
	case core.DetectSourceCrowdStrike:
	default:
		detectSource = core.DetectSourceOff
	}
	sensor := detectSource == core.DetectSourceCrowdStrike
	if len(detect) == 0 && !sensor {
		return core.SoftwareRule{}, &incompleteError{"Give the rule a name and say how to detect it"}
	}
	def := core.SeverityHigh
	if mode == core.RuleModeProhibited {
		def = core.SeverityMedium
	}
	return core.SoftwareRule{ID: ruleID(in.ID), Kind: core.RuleKindSoftware, Name: name, Mode: mode, Severity: validSeverity(in.Severity, def),
		Scope: scope, Detect: detect, DetectSource: detectSource,
		Platforms: map[string]bool{"macos": detect["macos"] != "" || sensor, "windows": detect["windows"] != "" || sensor}}, nil
}

// upgradePatterns converts legacy name patterns into Detect conditions for
// the platforms that have none, and drops the patterns.
func upgradePatterns(r core.SoftwareRule) core.SoftwareRule {
	if len(r.MacOS) == 0 && len(r.Windows) == 0 {
		return r
	}
	detect := make(map[string]string, len(r.Detect)+2)
	for k, v := range r.Detect {
		detect[k] = v
	}
	if r.Kind != core.RuleKindOS {
		for key, patterns := range map[string][]string{"macos": r.MacOS, "windows": r.Windows} {
			if strings.TrimSpace(detect[key]) != "" || len(patterns) == 0 {
				continue
			}
			if c := PatternsToCondition(clipList(patterns, 12)); c != "" {
				detect[key] = c
			}
		}
	}
	r.Detect, r.MacOS, r.Windows = detect, nil, nil
	return r
}

// UpgradeLegacyRule decodes one stored or submitted rule and converts
// PatchOps' legacy "macos"/"windows" name patterns into Detect conditions
// where the rule has no detection for that platform.
func UpgradeLegacyRule(raw json.RawMessage) (core.SoftwareRule, error) {
	var r core.SoftwareRule
	if err := json.Unmarshal(raw, &r); err != nil {
		return core.SoftwareRule{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	return upgradePatterns(r), nil
}

func clipList(list []string, max int) []string {
	var out []string
	for _, s := range list {
		if s = clip(s, 120); s != "" {
			out = append(out, s)
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// DecodeSoftwareRules decodes stored rules (upgrading legacy name-pattern
// rules) and sanitizes them; rules that no longer validate are dropped.
func DecodeSoftwareRules(data []byte) ([]core.SoftwareRule, error) {
	var raws []json.RawMessage
	if err := json.Unmarshal(data, &raws); err != nil {
		return nil, fmt.Errorf("%w: software rules: %v", core.ErrInvalid, err)
	}
	out := []core.SoftwareRule{}
	for _, raw := range raws {
		r, err := UpgradeLegacyRule(raw)
		if err != nil {
			continue
		}
		if r, err = SanitizeSoftwareRule(r); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func legacy(id, name, mode, severity string, detectSource core.RuleDetectSource, macos, windows []string) core.SoftwareRule {
	r, err := SanitizeSoftwareRule(core.SoftwareRule{ID: id, Name: name, Mode: mode, Severity: severity, DetectSource: detectSource,
		MacOS: macos, Windows: windows})
	if err != nil {
		panic(err)
	}
	return r
}

// DefaultSoftwareRules returns the PatchOps defaults: required CrowdStrike
// Falcon (critical, sensor), BeyondTrust EPM, Okta Verify (high);
// prohibited Tenable Nessus Agent, CyberArk EPM (medium).
func DefaultSoftwareRules() []core.SoftwareRule {
	return []core.SoftwareRule{
		legacy("rule_crowdstrike", "CrowdStrike Falcon", "required", "critical", "crowdstrike", []string{"Falcon"}, []string{"CrowdStrike Windows Sensor", "CrowdStrike Falcon"}),
		legacy("rule_beyondtrust", "BeyondTrust EPM", "required", "high", "", []string{"PrivilegeManagement", "Privilege Management", "BeyondTrust"},
			[]string{"BeyondTrust Privilege Management", "Privilege Management for Windows", "Avecto"}),
		legacy("rule_okta_verify", "Okta Verify", "required", "high", "", []string{"Okta Verify"}, []string{"Okta Verify"}),
		legacy("rule_tenable", "Tenable Nessus Agent", "prohibited", "medium", "", []string{"Nessus Agent", "Tenable"}, []string{"Nessus Agent", "Tenable"}),
		legacy("rule_cyberark", "CyberArk EPM", "prohibited", "medium", "", []string{"CyberArk"}, []string{"CyberArk"}),
	}
}

var (
	reTrailingDot   = regexp.MustCompile(`\.$`)
	reNamedLike     = regexp.MustCompile(`whose name contains (“[^”]+”) or whose bundle ID contains (“[^”]+”)`)
	reSoftwareNamed = regexp.MustCompile(`^software \(named like (“[^”]+”(?: or named like “[^”]+”)*)\)$`)
	reOSPrefix      = regexp.MustCompile(`^(Windows|macOS) devices, `)
)

func describeSource(src string) (string, bool) {
	q, err := query.Parse(src)
	if err != nil {
		return "", false
	}
	return query.Describe(q), true
}

// DescribeRule returns the plain-English scope and per-platform detection texts.
func DescribeRule(rule core.SoftwareRule) (scope string, detect map[string]string) {
	detect = map[string]string{}
	for _, platform := range []string{"macos", "windows"} {
		cond := rule.Detect[platform]
		if cond == "" {
			continue
		}
		if rule.Kind == core.RuleKindOS {
			text, ok := describeSource(cond)
			if !ok {
				text = cond
			}
			text = strings.TrimPrefix(text, "Devices, ")
			text = reOSPrefix.ReplaceAllString(text, "")
			detect[platform] = reTrailingDot.ReplaceAllString(text, "")
			continue
		}
		text, ok := describeSource("e/ Device r/ ( " + cond + " )")
		if !ok {
			detect[platform] = cond
			continue
		}
		text = reTrailingDot.ReplaceAllString(strings.TrimPrefix(text, "Devices, with "), "")
		text = reNamedLike.ReplaceAllStringFunc(text, func(m string) string {
			g := reNamedLike.FindStringSubmatch(m)
			if g[1] == g[2] {
				return "named like " + g[1]
			}
			return m
		})
		if g := reSoftwareNamed.FindStringSubmatch(text); g != nil {
			text = "software named like " + strings.ReplaceAll(g[1], " or named like ", " or ")
		}
		detect[platform] = text
	}
	if rule.Scope != "" {
		text, ok := describeSource(rule.Scope)
		if !ok {
			text = rule.Scope
		}
		scope = reTrailingDot.ReplaceAllString(text, "")
	}
	return scope, detect
}

// compiledRule is a rule with its parsed conditions.
type compiledRule struct {
	rule    core.SoftwareRule
	scope   query.Query
	devices map[string]query.Query   // os rules
	apps    map[string]*query.Clause // software rules
	sensor  bool
}

func compileRule(r core.SoftwareRule) (compiledRule, error) {
	cr := compiledRule{rule: r, devices: map[string]query.Query{}, apps: map[string]*query.Clause{}, sensor: r.DetectSource == core.DetectSourceCrowdStrike}
	if cr.rule.Kind == "" {
		cr.rule.Kind = core.RuleKindSoftware
	}
	if r.Scope != "" {
		q, err := query.Parse(r.Scope)
		if err != nil {
			return cr, err
		}
		cr.scope = q
	}
	for platform, cond := range r.Detect {
		if cond == "" {
			continue
		}
		if cr.rule.Kind == core.RuleKindOS {
			q, err := query.Parse(cond)
			if err != nil {
				return cr, err
			}
			cr.devices[platform] = q
		} else {
			c, err := query.ParseEntityClause(cond, query.EntityApp)
			if err != nil {
				return cr, err
			}
			cr.apps[platform] = c
		}
	}
	return cr, nil
}

var (
	compileMu    sync.Mutex
	compileCache = map[string]compiledRule{}
)

func cachedRule(r core.SoftwareRule) (compiledRule, error) {
	key, _ := json.Marshal([]any{r.Kind, r.Scope, r.Detect, r.DetectSource})
	compileMu.Lock()
	cr, ok := compileCache[string(key)]
	compileMu.Unlock()
	if ok {
		cr.rule = r
		if cr.rule.Kind == "" {
			cr.rule.Kind = core.RuleKindSoftware
		}
		return cr, nil
	}
	cr, err := compileRule(r)
	if err != nil {
		return cr, err
	}
	compileMu.Lock()
	if len(compileCache) > 500 {
		compileCache = map[string]compiledRule{}
	}
	compileCache[string(key)] = cr
	compileMu.Unlock()
	return cr, nil
}

func evalRule(cr compiledRule, d *core.FleetDevice, now time.Time) core.RuleResult {
	r := cr.rule
	res := core.RuleResult{RuleID: r.ID, Name: r.Name, Kind: r.Kind, Mode: r.Mode, Severity: r.Severity}
	if cr.sensor {
		res.DetectSource = "crowdstrike"
	}
	set := func(status string, m *core.AppMatch) core.RuleResult {
		res.Status, res.Match = status, m
		return res
	}
	if cr.scope != nil && !query.MatchDevice(cr.scope, d, now) {
		return set("not_applicable", nil)
	}
	if r.Kind == core.RuleKindOS {
		cond, ok := cr.devices[d.Platform]
		if !ok {
			return set("not_applicable", nil)
		}
		if d.OS.Version == "" {
			return set("unknown", nil)
		}
		name := d.OS.Name
		if name == "" {
			name = "Windows"
			if d.Platform == "macos" {
				name = "macOS"
			}
		}
		m := &core.AppMatch{Name: name, Version: d.OS.Version}
		if query.MatchDevice(cond, d, now) {
			return set("installed", m)
		}
		return set("missing", m)
	}
	cond := cr.apps[d.Platform]
	if cond == nil && !cr.sensor {
		return set("not_applicable", nil)
	}
	if cr.sensor && d.CrowdStrikeReporting {
		v := ""
		if d.CrowdStrike != nil {
			v = d.CrowdStrike.Version
		}
		return set("installed", &core.AppMatch{Name: "Falcon sensor (reporting to CrowdStrike)", Version: v})
	}
	if cond != nil && d.AppsSource != "" {
		for _, a := range d.Apps {
			if query.MatchApp(cond, a, now) {
				return set("installed", &core.AppMatch{Name: a.Name, Version: a.Version})
			}
		}
		return set("missing", nil)
	}
	if cr.sensor && d.CrowdStrikeConnected {
		return set("missing", nil)
	}
	return set("unknown", nil)
}

// EvaluateSoftwareRule returns installed / missing / unknown /
// not_applicable for one device. A sensor rule counts a device without a
// reporting Falcon sensor as missing only when d.CrowdStrikeConnected
// (set by Compute from Input.Connected); otherwise it is unknown.
func EvaluateSoftwareRule(rule core.SoftwareRule, d *core.FleetDevice, now time.Time) core.RuleResult {
	cr, err := cachedRule(rule)
	if err != nil {
		return core.RuleResult{RuleID: rule.ID, Name: rule.Name, Kind: rule.Kind, Mode: rule.Mode, Severity: rule.Severity, Status: "unknown"}
	}
	return evalRule(cr, d, now)
}

// ---------------------------------------------------------------------------
// Tracked Windows updates

var (
	reBuildEntry = regexp.MustCompile(`^\d{5}\.\d{1,6}$`)
	reKB         = regexp.MustCompile(`^KB\d{6,8}$`)
	reDate       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reLeadDigit  = regexp.MustCompile(`^(\d)`)
)

// SanitizeTrackedPatch normalizes KB (core.NormalizeKB, 6-8 digits),
// builds ("10.0.26100.7171" or "26100.7171" -> "26100.7171", max 8),
// severity (default high), released date. Invalid KB -> ErrInvalid.
func SanitizeTrackedPatch(in core.TrackedPatch) (core.TrackedPatch, error) {
	kb := reLeadDigit.ReplaceAllString(strings.ToUpper(clip(in.KB, 20)), "KB$1")
	if !reKB.MatchString(kb) {
		return core.TrackedPatch{}, invalidf("%q is not a KB number (KB followed by 6-8 digits)", in.KB)
	}
	var raw []string
	for _, b := range in.Builds {
		raw = append(raw, strings.Split(b, ",")...)
	}
	builds := []string{}
	for _, b := range clipList(raw, 8) {
		b = strings.TrimPrefix(b, "10.0.")
		if reBuildEntry.MatchString(b) {
			builds = append(builds, b)
		}
	}
	released := ""
	if reDate.MatchString(in.Released) {
		released = in.Released
	}
	return core.TrackedPatch{KB: kb, Title: clip(in.Title, 120), Builds: builds, Severity: validSeverity(in.Severity, core.SeverityHigh), Released: released}, nil
}

// EvaluateTrackedPatch infers a KB from the Windows build revision or the
// reported KB list (PatchOps evaluateTrackedPatch). Cumulative updates: a
// device at or above the revision a KB produces has that KB's fixes.
func EvaluateTrackedPatch(p core.TrackedPatch, d *core.FleetDevice) core.PatchState {
	st := core.PatchState{KB: p.KB, Title: p.Title, Severity: p.Severity}
	if d.Platform != "windows" {
		st.Status = "not_applicable"
		return st
	}
	reported := d.ReportedKBs != nil
	for _, kb := range d.ReportedKBs {
		if kb == p.KB {
			st.Status, st.Method = "installed", "reported"
			return st
		}
	}
	build, ubr := windowsBuild(d.OS.Version), windowsUBR(d.OS.Version)
	for _, entry := range p.Builds {
		parts := strings.SplitN(entry, ".", 2)
		fb, _ := strconv.Atoi(parts[0])
		if fb != build || len(parts) < 2 {
			continue
		}
		target, _ := strconv.Atoi(parts[1])
		st.Method = "build"
		if ubr >= target {
			st.Status = "installed"
		} else {
			st.Status = "missing"
			st.RequiredBuild = fmt.Sprintf("%d.%d", fb, target)
		}
		return st
	}
	switch {
	case len(p.Builds) == 0 && reported:
		st.Status, st.Method = "missing", "reported"
	case len(p.Builds) == 0:
		st.Status = "unknown"
	default:
		st.Status = "not_applicable"
	}
	return st
}

// ---------------------------------------------------------------------------
// Dashboards

var (
	reWidgetID = regexp.MustCompile(`^w_[\w-]{3,40}$`)
	reDashID   = regexp.MustCompile(`^dash_[\w-]{3,40}$`)
)

func oneOf(v string, list []string, def string) string {
	for _, x := range list {
		if x == v {
			return v
		}
	}
	return def
}

// SanitizeDashboard validates a dashboard (name <= 80, <= 40 widgets,
// <= 8 series each, known types/tones/sizes, IDs "dash_"/"w_" generated, a
// repeated widget ID replaced so the order is unambiguous); widgets without
// a valid series are dropped. Series queries are NOT parsed here. The order
// of the widgets is the order given (the dashboard layout).
func SanitizeDashboard(in core.Dashboard) (core.Dashboard, error) {
	name := clip(in.Name, 80)
	if name == "" {
		return core.Dashboard{}, &incompleteError{"A dashboard needs a name"}
	}
	out := core.Dashboard{ID: in.ID, Name: name, Widgets: []core.Widget{}}
	if !reDashID.MatchString(out.ID) {
		out.ID = "dash_" + randomHex(10)
	}
	widgets := in.Widgets
	seen := map[string]bool{}
	if len(widgets) > 40 {
		widgets = widgets[:40]
	}
	for _, w := range widgets {
		typ := oneOf(w.Type, core.WidgetTypes, "donut")
		src := w.Series
		if len(src) > 8 {
			src = src[:8]
		}
		var series []core.WidgetSeries
		for _, s := range src {
			q := clip(s.Query, 2000)
			if q == "" {
				continue
			}
			series = append(series, core.WidgetSeries{Label: clip(s.Label, 60), Query: q, Tone: oneOf(s.Tone, core.WidgetTones, "neutral")})
		}
		if len(series) == 0 {
			continue
		}
		nw := core.Widget{ID: w.ID, Type: typ, Size: oneOf(strings.ToLower(strings.TrimSpace(w.Size)), core.WidgetSizes, "normal"), Title: clip(w.Title, 80)}
		if !reWidgetID.MatchString(nw.ID) || seen[nw.ID] {
			nw.ID = "w_" + randomHex(10)
		}
		seen[nw.ID] = true
		if nw.Title == "" {
			nw.Title = series[0].Label
		}
		if nw.Title == "" {
			nw.Title = "Untitled widget"
		}
		if typ == "breakdown" {
			nw.GroupBy = clip(w.GroupBy, 40)
			if nw.GroupBy == "" {
				nw.GroupBy = "Platform"
			}
		}
		for i := range series {
			if series[i].Label == "" {
				series[i].Label = fmt.Sprintf("Series %d", i+1)
			}
		}
		nw.Series = series
		out.Widgets = append(out.Widgets, nw)
	}
	return out, nil
}

var reNeedsQuote = regexp.MustCompile(`[\s,()]`)

func quoteName(v string) string {
	if reNeedsQuote.MatchString(v) {
		return `"` + v + `"`
	}
	return v
}

// CoverageWidget is the ready-made widget of a rule (donut per platform
// installed/missing/no data; trend for prohibited rules).
func CoverageWidget(rule core.SoftwareRule) core.Widget {
	name := quoteName(rule.Name)
	if rule.Mode == core.RuleModeProhibited {
		return core.Widget{Title: rule.Name + " - Removal progress", Type: "trend", Series: []core.WidgetSeries{{
			Label: "Devices with " + rule.Name, Tone: "bad",
			Query: "e/ Device f/ LastSeenAt < 30d r/ ( e/ SoftwareRule f/ Name = " + name + " f/ Status = installed )"}}}
	}
	base := func(platform string) string {
		return "e/ Device f/ Platform = " + platform + " f/ LastSeenAt < 30d r/ ( e/ SoftwareRule f/ Name = " + name
	}
	type plat struct{ key, label string }
	var platforms []plat
	for _, p := range []plat{{"windows", "Windows"}, {"macos", "macOS"}} {
		if rule.Platforms[p.key] {
			platforms = append(platforms, p)
		}
	}
	os := rule.Kind == core.RuleKindOS
	good, bad, title := "Installed", "Missing", rule.Name+" Deployment"
	if os {
		good, bad, title = "Compliant", "Not compliant", rule.Name+" Compliance"
	}
	w := core.Widget{Title: title, Type: "donut"}
	for _, p := range platforms {
		w.Series = append(w.Series, core.WidgetSeries{Label: p.label + " - " + good, Tone: "good", Query: base(p.key) + " f/ Status = installed )"})
	}
	for _, p := range platforms {
		w.Series = append(w.Series, core.WidgetSeries{Label: p.label + " - " + bad, Tone: "bad", Query: base(p.key) + " f/ Status = missing )"})
	}
	for _, p := range platforms {
		w.Series = append(w.Series, core.WidgetSeries{Label: p.label + " - No data", Tone: "neutral", Query: base(p.key) + " f/ Status = unknown )"})
	}
	return w
}

func mustDashboard(d core.Dashboard) core.Dashboard {
	for i := range d.Widgets {
		if d.Widgets[i].ID == "" {
			d.Widgets[i].ID = fmt.Sprintf("w_%s_%d", strings.TrimPrefix(d.ID, "dash_"), i+1)
		}
	}
	out, err := SanitizeDashboard(d)
	if err != nil {
		panic(err)
	}
	return out
}

// DefaultDashboards returns "IT - Security Agents Status" (one coverage
// widget per rule), "Windows Patch Rollout" and "Device Health". Widget IDs
// are stable.
func DefaultDashboards(rules []core.SoftwareRule) []core.Dashboard {
	agents := core.Dashboard{ID: "dash_security_agents", Name: "IT - Security Agents Status"}
	for _, r := range rules {
		agents.Widgets = append(agents.Widgets, CoverageWidget(r))
	}
	s := func(label, tone, q string) core.WidgetSeries {
		return core.WidgetSeries{Label: label, Tone: tone, Query: q}
	}
	patching := core.Dashboard{ID: "dash_windows_patching", Name: "Windows Patch Rollout", Widgets: []core.Widget{
		{Title: "Windows patch status (seen < 7d)", Type: "donut", Series: []core.WidgetSeries{
			s("Win 11 - All tracked updates", "good", "e/ Device f/ Platform = windows f/ OSRelease = 11 f/ LastSeenAt < 7d not r/ ( e/ MissingPatch )"),
			s("Win 11 - Missing an update", "bad", "e/ Device f/ Platform = windows f/ OSRelease = 11 f/ LastSeenAt < 7d r/ ( e/ MissingPatch )"),
			s("Win 10 - Out of support", "warn", "e/ Device f/ Platform = windows f/ OSRelease = 10 f/ LastSeenAt < 7d")}},
		{Title: "Missing tracked updates over time", Type: "trend", Series: []core.WidgetSeries{
			s("Windows devices missing a tracked update", "bad", "e/ Device f/ Platform = windows f/ LastSeenAt < 7d r/ ( e/ MissingPatch )")}},
		{Title: "Windows by release", Type: "breakdown", GroupBy: "OSRelease", Series: []core.WidgetSeries{
			s("Windows seen < 7d", "neutral", "e/ Device f/ Platform = windows f/ LastSeenAt < 7d")}},
		{Title: "Windows 10 still in use", Type: "table", Size: "wide", Series: []core.WidgetSeries{
			s("Windows 10 devices", "bad", "e/ Device f/ Platform = windows f/ OSRelease = 10")}},
	}}
	health := core.Dashboard{ID: "dash_device_health", Name: "Device Health", Widgets: []core.Widget{
		{Title: "Disk encryption", Type: "donut", Series: []core.WidgetSeries{
			s("Windows - Encrypted", "good", "e/ Device f/ Platform = windows f/ Encrypted = true"),
			s("MacOS - Encrypted", "good", "e/ Device f/ Platform = macos f/ Encrypted = true"),
			s("Windows - Not encrypted", "bad", "e/ Device f/ Platform = windows f/ Encrypted = false"),
			s("MacOS - Not encrypted", "bad", "e/ Device f/ Platform = macos f/ Encrypted = false")}},
		{Title: "Devices not checking in (> 14 days)", Type: "trend", Series: []core.WidgetSeries{s("Stale devices", "bad", "e/ Device f/ LastSeenAt > 14d")}},
		{Title: "Devices by risk level", Type: "breakdown", GroupBy: "RiskLevel", Series: []core.WidgetSeries{s("All devices", "neutral", "e/ Device")}},
	}}
	return []core.Dashboard{mustDashboard(agents), mustDashboard(patching), mustDashboard(health)}
}

// CrowdStrike and CVE widget templates (PatchOps posture-service.mjs).
var (
	crowdStrikeSyncWidget = core.Widget{Title: "Devices Not Syncing CrowdStrike", Type: "donut", Series: []core.WidgetSeries{
		{Label: "Windows with CrowdStrike", Tone: "good", Query: "e/ Device f/ Platform = windows f/ LastSeenAt < 7d f/ CrowdStrikeReporting = true"},
		{Label: "MacOS with CrowdStrike", Tone: "good", Query: "e/ Device f/ Platform = macos f/ LastSeenAt < 7d f/ CrowdStrikeReporting = true"},
		{Label: "Windows without CrowdStrike", Tone: "bad", Query: "e/ Device f/ Platform = windows f/ LastSeenAt < 7d f/ CrowdStrikeReporting = false"},
		{Label: "MacOS without CrowdStrike", Tone: "bad", Query: "e/ Device f/ Platform = macos f/ LastSeenAt < 7d f/ CrowdStrikeReporting = false"},
	}}
	crowdStrikeTrendWidget = core.Widget{Title: "Active devices without a reporting Falcon sensor", Type: "trend", Series: []core.WidgetSeries{
		{Label: "Devices without CrowdStrike", Tone: "bad", Query: "e/ Device f/ LastSeenAt < 7d f/ CrowdStrikeReporting = false"}}}
	cveWidgets = []core.Widget{
		{Title: "Devices with critical CVEs", Type: "donut", Series: []core.WidgetSeries{
			{Label: "Windows - Actively exploited", Tone: "bad", Query: "e/ Device f/ Platform = windows f/ ExploitedCVEs > 0"},
			{Label: "MacOS - Actively exploited", Tone: "bad", Query: "e/ Device f/ Platform = macos f/ ExploitedCVEs > 0"},
			{Label: "Windows - Critical CVEs", Tone: "warn", Query: "e/ Device f/ Platform = windows f/ ExploitedCVEs = 0 f/ CriticalCVEs > 0"},
			{Label: "MacOS - Critical CVEs", Tone: "warn", Query: "e/ Device f/ Platform = macos f/ ExploitedCVEs = 0 f/ CriticalCVEs > 0"},
			{Label: "No critical CVEs", Tone: "good", Query: "e/ Device f/ OpenCVEs exists f/ CriticalCVEs = 0"}}},
		{Title: "Devices with actively exploited CVEs", Type: "trend", Series: []core.WidgetSeries{{Label: "Devices exposed", Tone: "bad", Query: "e/ Device f/ ExploitedCVEs > 0"}}},
		{Title: "Devices by highest CVSS", Type: "breakdown", GroupBy: "RiskLevel", Series: []core.WidgetSeries{{Label: "Devices with open CVEs", Tone: "neutral", Query: "e/ Device f/ OpenCVEs > 0"}}},
	}
)

// SuggestedWidgets returns the "Add widget" templates (rule coverage,
// CrowdStrike sync/trend and CVE widgets when CrowdStrike is connected).
func SuggestedWidgets(rules []core.SoftwareRule, crowdstrike bool) []core.SuggestedWidget {
	out := []core.SuggestedWidget{}
	for _, r := range rules {
		out = append(out, core.SuggestedWidget{Rule: r.Name, Widget: CoverageWidget(r)})
	}
	if crowdstrike {
		out = append(out, core.SuggestedWidget{Widget: crowdStrikeSyncWidget}, core.SuggestedWidget{Widget: crowdStrikeTrendWidget})
		for _, w := range cveWidgets {
			out = append(out, core.SuggestedWidget{Widget: w})
		}
	}
	return out
}
