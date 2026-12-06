package query

import (
	"fmt"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"sort"
	"strings"
	"unicode"
)

// Ordinode search: the customer-facing query language.
//
//	os:windows release:11 seen:<7d patch:!9911,9968,7711
//	!app:"Forcepoint*Endpoint" os:windows
//	app:"Okta Verify" app.version:<9.75
//	intune.seen:>14d crowdstrike.seen:<1d
//	laptop-042                      (bare words search name, user and serial)
//
// Terms are AND-ed; OR and ( ) group them. field:value is "is" for
// numbers, yes/no and platforms and "contains" for text; field:=value is an
// exact match; ! (or -, or NOT) negates a term or a value; a,b,c is any of;
// < > <= >= compare numbers, versions and times (seen:<7d = seen in the last
// 7 days); * is a wildcard; "quotes" keep spaces.
//
// A search is translated to the e/ f/ r/ language (still accepted as is
// when it starts with e/) and evaluated by the same engine, so every screen
// that takes a query takes either.

// SearchField documents one field of Ordinode search (autocomplete, help).
type SearchField = core.SearchField

type simpleField struct {
	SearchField
	target   string // Device field, or "" for relation fields
	relation string // entity for relation fields (App, SecurityPatch, ...)
	relField string // field of the related entity
}

var simpleFields = []simpleField{
	{SearchField{Name: "name", Kind: "text", Desc: "Computer name", Examples: []string{"name:LT-0", "name:=MBA-03F4JK"}}, "Hostname", "", ""},
	{SearchField{Name: "serial", Kind: "text", Desc: "Serial number", Examples: []string{"serial:C02"}}, "SerialNumber", "", ""},
	{SearchField{Name: "user", Kind: "text", Desc: "Assigned user (name or email)", Examples: []string{"user:sebastian"}}, "", "", ""},
	{SearchField{Name: "email", Kind: "text", Desc: "User email", Examples: []string{"email:@forcepoint.com"}}, "Email", "", ""},
	{SearchField{Name: "os", Kind: "platform", Desc: "windows or macos", Examples: []string{"os:windows", "os:macos"}}, "Platform", "", ""},
	{SearchField{Name: "osname", Kind: "text", Desc: "OS name, e.g. Windows 11 Enterprise, macOS Tahoe", Examples: []string{"osname:enterprise"}}, "OSName", "", ""},
	{SearchField{Name: "release", Kind: "number", Desc: "Major release: Windows 10 / 11, macOS 15 / 26", Examples: []string{"release:11", "release:<26"}}, "OSRelease", "", ""},
	{SearchField{Name: "version", Kind: "version", Desc: "Full OS version", Examples: []string{"version:<10.0.26100.7171", "version:26.1"}}, "OSVersion", "", ""},
	{SearchField{Name: "build", Kind: "number", Desc: "Windows build, e.g. 26100 (24H2), 22631 (23H2)", Examples: []string{"build:26100"}}, "OSBuild", "", ""},
	{SearchField{Name: "patch", Kind: "number", Desc: "Windows patch level (the number after the build, e.g. 7171 in 10.0.26100.7171)", Examples: []string{"patch:!9911,7711", "patch:<7000"}}, "OSRevision", "", ""},
	{SearchField{Name: "seen", Kind: "date", Desc: "Last check-in from any source", Examples: []string{"seen:<7d", "seen:>30d"}}, "LastSeenAt", "", ""},
	{SearchField{Name: "model", Kind: "text", Desc: "Hardware model", Examples: []string{"model:latitude"}}, "Model", "", ""},
	{SearchField{Name: "manufacturer", Kind: "text", Desc: "Hardware maker", Examples: []string{"manufacturer:dell"}}, "Manufacturer", "", ""},
	{SearchField{Name: "encrypted", Kind: "yesno", Desc: "Disk encryption on", Examples: []string{"encrypted:no"}}, "Encrypted", "", ""},
	{SearchField{Name: "rebooted", Kind: "date", Desc: "Last restart (Ordinode Agent). rebooted:>14d = not restarted in 14 days", Examples: []string{"rebooted:>14d"}}, "LastRebootAt", "", ""},
	{SearchField{Name: "firewall", Kind: "yesno", Desc: "Firewall on", Examples: []string{"firewall:no"}}, "Firewall", "", ""},
	{SearchField{Name: "updates", Kind: "number", Desc: "OS updates waiting to install (Ordinode Agent)", Examples: []string{"updates:>0"}}, "PendingUpdates", "", ""},
	{SearchField{Name: "macos.update", Kind: "text", Desc: "macOS update needed: up_to_date, security_update, major_upgrade, unsupported, unknown", Examples: []string{"macos.update:security_update"}}, "MacOSUpdate", "", ""},
	{SearchField{Name: "macos.cves", Kind: "number", Desc: "OS vulnerabilities the macOS update closes", Examples: []string{"macos.cves:>=10"}}, "MacOSCVEsClosed", "", ""},
	{SearchField{Name: "failing", Kind: "number", Desc: "Compliance baseline rules failing (Ordinode Agent, macOS)", Examples: []string{"failing:>0"}}, "FailedComplianceRules", "", ""},
	{SearchField{Name: "jamf.encrypted", Kind: "yesno", Desc: "FileVault on, as Jamf reports", Examples: []string{"jamf.encrypted:no"}}, "JamfEncrypted", "", ""},
	{SearchField{Name: "intune.encrypted", Kind: "yesno", Desc: "Disk encrypted, as Intune reports", Examples: []string{"intune.encrypted:no"}}, "IntuneEncrypted", "", ""},
	{SearchField{Name: "compliance", Kind: "text", Desc: "Intune compliance state", Examples: []string{"compliance:noncompliant"}}, "Compliance", "", ""},
	{SearchField{Name: "risk", Kind: "text", Desc: "Risk level: critical, high, medium, low, healthy", Examples: []string{"risk:critical,high"}}, "RiskLevel", "", ""},
	{SearchField{Name: "score", Kind: "number", Desc: "Risk score 0-100", Examples: []string{"score:>70"}}, "RiskScore", "", ""},
	{SearchField{Name: "ownership", Kind: "text", Desc: "Corporate or personal", Examples: []string{"ownership:personal"}}, "Ownership", "", ""},
	{SearchField{Name: "source", Kind: "text", Desc: "Seen by: Intune, Jamf, CrowdStrike Falcon, Ordinode MDM, Ordinode Agent", Examples: []string{"source:jamf", "source:!crowdstrike"}}, "DiscoveredBy", "", ""},
	{SearchField{Name: "intune", Kind: "yesno", Desc: "Present in Intune", Examples: []string{"intune:no"}}, "InIntune", "", ""},
	{SearchField{Name: "jamf", Kind: "yesno", Desc: "Present in Jamf", Examples: []string{"jamf:no"}}, "InJamf", "", ""},
	{SearchField{Name: "crowdstrike", Kind: "yesno", Desc: "Present in CrowdStrike Falcon", Examples: []string{"crowdstrike:no"}}, "InCrowdStrike", "", ""},
	{SearchField{Name: "agent", Kind: "yesno", Desc: "Ordinode Agent installed", Examples: []string{"agent:yes"}}, "HasAgent", "", ""},
	{SearchField{Name: "mdm", Kind: "yesno", Desc: "Enrolled in Ordinode MDM", Examples: []string{"mdm:yes"}}, "InMDM", "", ""},
	{SearchField{Name: "intune.version", Kind: "text", Desc: "OS version Intune reports", Examples: []string{"intune.version:26100"}}, "IntuneOSVersion", "", ""},
	{SearchField{Name: "intune.patch", Kind: "number", Desc: "Windows patch level Intune reports", Examples: []string{"intune.patch:!9911,7711"}}, "IntuneOSRevision", "", ""},
	{SearchField{Name: "intune.seen", Kind: "date", Desc: "Last Intune sync", Examples: []string{"intune.seen:>14d"}}, "IntuneLastSeenAt", "", ""},
	{SearchField{Name: "crowdstrike.version", Kind: "text", Desc: "OS version CrowdStrike reports", Examples: []string{"crowdstrike.version:26100"}}, "CrowdStrikeOSVersion", "", ""},
	{SearchField{Name: "crowdstrike.patch", Kind: "number", Desc: "Windows patch level CrowdStrike reports", Examples: []string{"crowdstrike.patch:<7000"}}, "CrowdStrikeOSRevision", "", ""},
	{SearchField{Name: "crowdstrike.seen", Kind: "date", Desc: "Last Falcon sensor report", Examples: []string{"crowdstrike.seen:<1d"}}, "CrowdStrikeLastSeenAt", "", ""},
	{SearchField{Name: "crowdstrike.sensor", Kind: "version", Desc: "Falcon sensor version", Examples: []string{"crowdstrike.sensor:<7.20"}}, "CrowdStrikeSensorVersion", "", ""},
	{SearchField{Name: "crowdstrike.tags", Kind: "text", Desc: "Falcon sensor tags", Examples: []string{"crowdstrike.tags:vip"}}, "CrowdStrikeTags", "", ""},
	{SearchField{Name: "jamf.version", Kind: "text", Desc: "macOS version Jamf reports", Examples: []string{"jamf.version:26.1"}}, "JamfOSVersion", "", ""},
	{SearchField{Name: "jamf.seen", Kind: "date", Desc: "Last Jamf check-in", Examples: []string{"jamf.seen:>14d"}}, "JamfLastSeenAt", "", ""},
	{SearchField{Name: "cves", Kind: "number", Desc: "Open vulnerabilities", Examples: []string{"cves:>0"}}, "OpenCVEs", "", ""},
	{SearchField{Name: "critical", Kind: "number", Desc: "Open critical vulnerabilities", Examples: []string{"critical:>0"}}, "CriticalCVEs", "", ""},
	{SearchField{Name: "exploited", Kind: "number", Desc: "Open vulnerabilities known to be exploited (CISA KEV)", Examples: []string{"exploited:>0"}}, "ExploitedCVEs", "", ""},
	{SearchField{Name: "apps", Kind: "number", Desc: "Number of installed apps", Examples: []string{"apps:0"}}, "AppCount", "", ""},
	{SearchField{Name: "app", Kind: "text", Desc: "Installed application (* wildcard). !app finds computers without it", Examples: []string{`app:"Okta Verify"`, `!app:"Forcepoint*Endpoint"`}}, "", EntityApp, "Name"},
	{SearchField{Name: "app.version", Kind: "version", Desc: "Version of the app in the same search", Examples: []string{`app:"Okta Verify" app.version:<9.75`}}, "", EntityApp, "Version"},
	{SearchField{Name: "app.publisher", Kind: "text", Desc: "Publisher of the app in the same search", Examples: []string{"app.publisher:microsoft"}}, "", EntityApp, "Publisher"},
	{SearchField{Name: "kb", Kind: "text", Desc: "Installed Windows update (KB)", Examples: []string{"kb:KB5070773", "!kb:KB5070773"}}, "", "SecurityPatch", "UniquePatchId"},
	{SearchField{Name: "cve", Kind: "text", Desc: "Open vulnerability by CVE id", Examples: []string{"cve:CVE-2025-1234"}}, "", "Vulnerability", "CVE"},
	{SearchField{Name: "group", Kind: "text", Desc: "The user is in this Microsoft Entra ID group (needs Intune with group read permission)", Examples: []string{`group:"Finance"`}}, "", "Group", "Name"},
}

var simpleByName = func() map[string]*simpleField {
	m := map[string]*simpleField{}
	for i := range simpleFields {
		m[simpleFields[i].Name] = &simpleFields[i]
	}
	for k, v := range map[string]string{"hostname": "name", "computer": "name", "device": "name", "platform": "os", "lastseen": "seen",
		"osversion": "version", "ubr": "patch", "revision": "patch", "maker": "manufacturer", "vendor": "manufacturer",
		"falcon": "crowdstrike", "cs": "crowdstrike", "application": "app", "kev": "exploited", "reboot": "rebooted", "restarted": "rebooted", "uptime": "rebooted", "risklevel": "risk", "vuln": "cve"} {
		m[k] = m[v]
	}
	return m
}()

// SearchFields lists the fields of Ordinode search.
func SearchFields() []SearchField {
	out := make([]SearchField, len(simpleFields))
	for i, f := range simpleFields {
		out[i] = f.SearchField
	}
	return out
}

// IsLegacy reports whether src is written in the e/ f/ r/ language.
func IsLegacy(src string) bool {
	s := strings.TrimLeft(src, " \t\r\n(")
	return len(s) >= 2 && (s[0] == 'e' || s[0] == 'E') && s[1] == '/'
}

// Translate turns an Ordinode search into the e/ f/ r/ language. A legacy
// query is returned unchanged.
func Translate(src string) (string, error) {
	if IsLegacy(src) {
		return src, nil
	}
	if len([]rune(src)) > MaxQueryLength {
		return "", &Error{Msg: fmt.Sprintf("Search is longer than %d characters", MaxQueryLength)}
	}
	toks, err := simpleLex(src)
	if err != nil {
		return "", err
	}
	if len(toks) == 0 {
		return "", &Error{Msg: "Type a search, e.g. os:windows seen:<7d", Position: 0}
	}
	p := &simpleParser{toks: toks}
	expr, err := p.or()
	if err != nil {
		return "", err
	}
	if p.i < len(p.toks) {
		t := p.toks[p.i]
		return "", &Error{Msg: fmt.Sprintf("Unexpected %q", t.text), Position: t.pos}
	}
	return "e/ Device " + expr, nil
}

// --- lexer ---------------------------------------------------------------

type simpleTok struct {
	kind string // term | or | and | lp | rp
	text string
	pos  int
}

func simpleLex(src string) ([]simpleTok, error) {
	in := []rune(src)
	var out []simpleTok
	i := 0
	for i < len(in) {
		r := in[i]
		switch {
		case unicode.IsSpace(r):
			i++
			continue
		case r == '(':
			out = append(out, simpleTok{"lp", "(", i})
			i++
			continue
		case r == ')':
			out = append(out, simpleTok{"rp", ")", i})
			i++
			continue
		}
		start := i
		var quote rune
		for i < len(in) {
			c := in[i]
			if quote != 0 {
				if c == quote || (quote == '“' && c == '”') {
					quote = 0
				}
				i++
				continue
			}
			if c == '"' || c == '\'' || c == '“' {
				quote = c
				i++
				continue
			}
			if unicode.IsSpace(c) || c == ')' || (c == '(' && i > start && in[i-1] != ':' && in[i-1] != ',') {
				break
			}
			if c == '(' {
				return nil, &Error{Msg: "Use a,b,c for a list of values (no parentheses after a field)", Position: i}
			}
			i++
		}
		if quote != 0 {
			return nil, &Error{Msg: "Missing closing quote", Position: start}
		}
		text := string(in[start:i])
		switch strings.ToUpper(text) {
		case "OR", "||":
			out = append(out, simpleTok{"or", text, start})
		case "AND", "&&":
			out = append(out, simpleTok{"and", text, start})
		default:
			out = append(out, simpleTok{"term", text, start})
		}
	}
	return out, nil
}

// --- parser --------------------------------------------------------------

type simpleParser struct {
	toks []simpleTok
	i    int
}

func (p *simpleParser) peek() *simpleTok {
	if p.i < len(p.toks) {
		return &p.toks[p.i]
	}
	return nil
}

func (p *simpleParser) or() (string, error) {
	var parts []string
	for {
		a, err := p.and()
		if err != nil {
			return "", err
		}
		parts = append(parts, a)
		if t := p.peek(); t != nil && t.kind == "or" {
			p.i++
			if p.peek() == nil {
				return "", &Error{Msg: "OR needs a term after it", Position: t.pos}
			}
			continue
		}
		break
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	return "( " + strings.Join(parts, " or ") + " )", nil
}

func (p *simpleParser) and() (string, error) {
	var parts []string
	var app *appTerms
	flushApp := func() {
		if app != nil {
			parts = append(parts, app.render())
			app = nil
		}
	}
	for {
		t := p.peek()
		if t == nil || t.kind == "or" || t.kind == "rp" {
			break
		}
		if t.kind == "and" {
			p.i++
			continue
		}
		if t.kind == "lp" {
			p.i++
			inner, err := p.or()
			if err != nil {
				return "", err
			}
			if c := p.peek(); c == nil || c.kind != "rp" {
				return "", &Error{Msg: "Missing )", Position: t.pos}
			}
			p.i++
			parts = append(parts, wrap(inner))
			continue
		}
		// NOT term
		neg := false
		if strings.EqualFold(t.text, "not") && p.i+1 < len(p.toks) && p.toks[p.i+1].kind == "term" {
			neg = true
			p.i++
			t = p.peek()
		}
		p.i++
		f, ok := parseSimpleTerm(t.text, t.pos, neg)
		if ok != nil {
			return "", ok
		}
		if f.rel == EntityApp && !f.negated {
			// app, app.version and app.publisher in one AND group describe one app.
			if app == nil {
				app = &appTerms{}
			}
			if f.relField == "Name" && app.has("Name") {
				flushApp()
				app = &appTerms{}
			}
			app.filters = append(app.filters, f)
			continue
		}
		parts = append(parts, f.render())
	}
	flushApp()
	if len(parts) == 0 {
		t := p.peek()
		pos := 0
		if t != nil {
			pos = t.pos
		}
		return "", &Error{Msg: "Expected a search term", Position: pos}
	}
	return strings.Join(parts, " "), nil
}

func wrap(s string) string {
	if strings.HasPrefix(s, "( ") && strings.HasSuffix(s, " )") {
		return s
	}
	if !strings.Contains(s, " f/ ") && !strings.Contains(s, " r/ ") && strings.Count(s, "f/")+strings.Count(s, "r/") <= 1 {
		return s
	}
	return "( " + s + " )"
}

type appTerms struct{ filters []simpleFilter }

func (a *appTerms) has(field string) bool {
	for _, f := range a.filters {
		if f.relField == field {
			return true
		}
	}
	return false
}

func (a *appTerms) render() string {
	var b []string
	for _, f := range a.filters {
		b = append(b, f.cond("f/ "+f.relField))
	}
	return "r/ ( e/ App " + strings.Join(b, " ") + " )"
}

type simpleFilter struct {
	field    *simpleField
	rel      string
	relField string
	op       string
	values   []string
	negated  bool // whole term negated (relations: not r/)
}

func (f simpleFilter) cond(lhs string) string {
	if len(f.values) == 0 {
		return lhs + " " + f.op
	}
	if len(f.values) > 1 || f.op == "in" || f.op == "not_in" || f.op == "contains_any" || f.op == "not_contains_any" || f.op == "contains_all" {
		q := make([]string, len(f.values))
		for i, v := range f.values {
			q[i] = quoteSimple(v)
		}
		return lhs + " " + f.op + " ( " + strings.Join(q, ", ") + " )"
	}
	return lhs + " " + f.op + " " + quoteSimple(f.values[0])
}

func (f simpleFilter) render() string {
	switch {
	case f.rel != "":
		inner := f.cond("f/ " + f.relField)
		prefix := "r/"
		if f.negated {
			prefix = "not r/"
		}
		if f.rel == EntityGroup {
			// Groups belong to the device's user (Device > User > Group).
			return prefix + " ( e/ " + EntityUser + " r/ ( e/ " + EntityGroup + " " + inner + " ) )"
		}
		return prefix + " ( e/ " + f.rel + " " + inner + " )"
	case f.field.Name == "_any":
		parts := []string{f.cond("f/ Hostname"), f.cond("f/ User"), f.cond("f/ Email"), f.cond("f/ SerialNumber")}
		if strings.HasPrefix(f.op, "not_") {
			return "( " + strings.Join(parts, " ") + " )"
		}
		return "( " + strings.Join(parts, " or ") + " )"
	case f.field.Name == "user":
		a, b := f.cond("f/ User"), f.cond("f/ Email")
		if strings.HasPrefix(f.op, "not_") || f.op == "!=" {
			return "( " + a + " " + b + " )"
		}
		return "( " + a + " or " + b + " )"
	}
	return f.cond("f/ " + f.field.target)
}

func quoteSimple(v string) string {
	if v == "" {
		return `""`
	}
	if strings.ContainsAny(v, " \t,()'\"“”") {
		if strings.Contains(v, `"`) {
			return "'" + v + "'"
		}
		return `"` + v + `"`
	}
	return v
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		f, l := v[0], v[len(v)-1]
		if (f == '"' && l == '"') || (f == '\'' && l == '\'') {
			return v[1 : len(v)-1]
		}
	}
	if strings.HasPrefix(v, "“") && strings.HasSuffix(v, "”") {
		return strings.TrimSuffix(strings.TrimPrefix(v, "“"), "”")
	}
	return v
}

// splitList splits a,b,c outside quotes.
func splitList(v string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, c := range v {
		switch {
		case quote != 0:
			if c == quote || (quote == '“' && c == '”') {
				quote = 0
			}
			cur.WriteRune(c)
		case c == '"' || c == '\'' || c == '“':
			quote = c
			cur.WriteRune(c)
		case c == ',':
			out = append(out, unquote(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(c)
		}
	}
	out = append(out, unquote(cur.String()))
	var clean []string
	for _, s := range out {
		if s = strings.TrimSpace(s); s != "" {
			clean = append(clean, s)
		}
	}
	return clean
}

func parseSimpleTerm(text string, pos int, neg bool) (simpleFilter, error) {
	raw := text
	if strings.HasPrefix(raw, "!") || (strings.HasPrefix(raw, "-") && len(raw) > 1 && strings.Contains(raw, ":")) {
		neg = !neg
		raw = raw[1:]
	}
	name, val, hasColon := strings.Cut(raw, ":")
	if !hasColon || strings.ContainsAny(name, `"'“ `) {
		// Bare word: computer name, user or serial.
		v := unquote(raw)
		if v == "" {
			return simpleFilter{}, &Error{Msg: "Empty search term", Position: pos}
		}
		op := "contains"
		if neg {
			op = "not_contains"
		}
		return simpleFilter{field: &simpleField{SearchField: SearchField{Name: "_any"}}, op: op, values: []string{v}}, nil
	}
	key := strings.ToLower(strings.TrimSpace(name))
	f := simpleByName[key]
	if f == nil {
		return simpleFilter{}, &Error{Msg: fmt.Sprintf("Unknown field %q.%s", name, didYouMean(key)), Position: pos}
	}
	sf := simpleFilter{field: f, rel: f.relation, relField: f.relField}
	val = strings.TrimSpace(val)
	if val == "" {
		return simpleFilter{}, &Error{Msg: fmt.Sprintf("%s: needs a value, e.g. %s", f.Name, firstExample(f)), Position: pos}
	}
	// Value-level operators.
	op := ""
	for _, cand := range []string{"<=", ">=", "!=", "<", ">", "=", "!"} {
		if strings.HasPrefix(val, cand) {
			op = cand
			val = strings.TrimSpace(val[len(cand):])
			break
		}
	}
	if op == "!" || op == "!=" {
		neg = !neg
		if op == "!=" {
			op = "="
		} else {
			op = ""
		}
	}
	values := splitList(val)
	if len(values) == 0 {
		return simpleFilter{}, &Error{Msg: fmt.Sprintf("%s: needs a value", f.Name), Position: pos}
	}
	kind := f.Kind
	if (op == "<" || op == ">" || op == "<=" || op == ">=") && (kind == "text" || kind == "yesno" || kind == "platform") && f.target != "IntuneOSVersion" && f.target != "CrowdStrikeOSVersion" && f.target != "JamfOSVersion" {
		return simpleFilter{}, &Error{Msg: fmt.Sprintf("%s: %s only works on numbers, versions and times", f.Name, op), Position: pos}
	}
	if op == "<" || op == ">" || op == "<=" || op == ">=" {
		if len(values) > 1 {
			return simpleFilter{}, &Error{Msg: fmt.Sprintf("%s: use one value with %s", f.Name, op), Position: pos}
		}
		if neg {
			op = map[string]string{"<": ">=", ">": "<=", "<=": ">", ">=": "<"}[op]
			neg = false
		}
		sf.op, sf.values = op, values
		return sf, nil
	}
	if kind == "yesno" {
		for i, v := range values {
			switch strings.ToLower(v) {
			case "yes", "y", "true", "on", "1":
				values[i] = "true"
			case "no", "n", "false", "off", "0":
				values[i] = "false"
			default:
				return simpleFilter{}, &Error{Msg: fmt.Sprintf("%s: use yes or no", f.Name), Position: pos}
			}
		}
	}
	exact := op == "=" || kind == "number" || kind == "yesno" || kind == "platform" || kind == "version" || kind == "date"
	wild := false
	for _, v := range values {
		if strings.Contains(v, "*") {
			wild = true
		}
	}
	switch {
	case wild && len(values) == 1:
		v := values[0]
		parts := strings.FieldsFunc(v, func(r rune) bool { return r == '*' })
		switch {
		case len(parts) == 0:
			sf.op, sf.values = "exists", nil
		case len(parts) == 1 && strings.HasSuffix(v, "*") && !strings.HasPrefix(v, "*"):
			sf.op, sf.values = "starts_with", parts
		case len(parts) == 1 && strings.HasPrefix(v, "*") && !strings.HasSuffix(v, "*"):
			sf.op, sf.values = "ends_with", parts
		case len(parts) == 1:
			sf.op, sf.values = "contains", parts
		default:
			sf.op, sf.values = "contains_all", parts
		}
	case wild:
		return simpleFilter{}, &Error{Msg: fmt.Sprintf("%s: * works with one value at a time", f.Name), Position: pos}
	case exact && len(values) > 1:
		sf.op, sf.values = "in", values
	case exact:
		sf.op, sf.values = "=", values
	case len(values) > 1:
		sf.op, sf.values = "contains_any", values
	default:
		sf.op, sf.values = "contains", values
	}
	if neg {
		if sf.rel != "" {
			sf.negated = true
		} else {
			sf.op = negateOp(sf.op)
		}
	}
	return sf, nil
}

func negateOp(op string) string {
	switch op {
	case "=":
		return "!="
	case "in":
		return "not_in"
	case "contains":
		return "not_contains"
	case "exists":
		return "not_exists"
	}
	if n, ok := negatedOp(op); ok {
		return n
	}
	return op
}

func firstExample(f *simpleField) string {
	if len(f.Examples) > 0 {
		return f.Examples[0]
	}
	return f.Name + ":value"
}

func didYouMean(key string) string {
	best, bestD := "", 4
	names := make([]string, 0, len(simpleByName))
	for n := range simpleByName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if d := editDistance(key, n); d < bestD {
			best, bestD = n, d
		}
	}
	if best != "" {
		return fmt.Sprintf(" Did you mean %s?", simpleByName[best].Name)
	}
	return " Type a field name to see the list."
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			c := 1
			if ra[i-1] == rb[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev = cur
	}
	return prev[len(rb)]
}
