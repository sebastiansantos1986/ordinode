package query

import (
	"context"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var (
	reDuration = regexp.MustCompile(`(?i)^(\d+(?:\.\d+)?)\s*(min|mo|m|h|d|w|y)$`)
	reTruthy   = regexp.MustCompile(`(?i)^(true|yes|1|on)$`)
	reFalsy    = regexp.MustCompile(`(?i)^(false|no|0|off)$`)
)

var unitMS = map[string]float64{"m": 60_000, "min": 60_000, "h": 3_600_000, "d": 86_400_000, "w": 604_800_000, "mo": 2_592_000_000, "y": 31_536_000_000}

const dayMS = 86_400_000

var platformAliases = map[string]string{"win": "windows", "windows": "windows", "mac": "macos", "macos": "macos", "osx": "macos", "mac os": "macos"}

// isoTime renders a time like JavaScript's toISOString.
func isoTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// toString mimics JavaScript String(value ?? "").
func toString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case time.Time:
		return isoTime(x)
	case []string:
		return strings.Join(x, ",")
	}
	return ""
}

func norm(v any) string { return strings.ToLower(toString(v)) }

// jsNumber mimics Number(s) for a query value.
func jsNumber(s string) (float64, bool) {
	s = strings.TrimFunc(s, isSpace)
	if s == "" {
		return 0, true
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return math.NaN(), false
	}
	return f, true
}

// parseDate accepts the absolute date forms a query may use.
func parseDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func isNull(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && s == ""
}

// validateValue reports the value errors PatchOps raises while evaluating
// (bad bool, number or date values), at parse time instead.
func validateValue(f *fieldDef, op string, values []string) error {
	if f.typ == typeList || unaryOp(op) {
		return nil
	}
	switch op {
	case "contains_any", "contains_all", "contains", "~", "not_contains", "starts_with", "ends_with",
		"not_contains_any", "not_contains_all", "not_starts_with", "not_ends_with":
		return nil
	}
	if op != "in" && op != "not_in" {
		if len(values) > 1 {
			values = values[:1]
		}
	}
	if len(values) == 0 {
		values = []string{""}
	}
	for _, v := range values {
		switch f.typ {
		case typeBool:
			if op != "=" && op != "!=" && op != "in" && op != "not_in" {
				return &Error{Msg: "Operator " + op + " is not supported for true/false fields"}
			}
			if !reTruthy.MatchString(v) && !reFalsy.MatchString(v) {
				return &Error{Msg: `"` + v + `" is not true or false`}
			}
		case typeNumber:
			if _, ok := jsNumber(v); !ok {
				return &Error{Msg: `"` + v + `" is not a number`}
			}
		case typeDate:
			if !reDuration.MatchString(strings.TrimSpace(v)) {
				if _, ok := parseDate(v); !ok {
					return &Error{Msg: `"` + v + `" is not a date or duration like 7d`}
				}
			}
		}
	}
	return nil
}

func cmpResult(op string, order int) bool {
	switch op {
	case "=":
		return order == 0
	case "!=":
		return order != 0
	case "<":
		return order < 0
	case "<=":
		return order <= 0
	case ">":
		return order > 0
	case ">=":
		return order >= 0
	}
	return false
}

func floatOrder(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// compare is PatchOps' compare(): actual is a field value, expected the
// filter's value (one element) or value list.
func compare(typ string, actual any, op string, expected []string, list bool, now time.Time) bool {
	switch op {
	case "not_contains_any", "not_contains_all", "not_starts_with", "not_ends_with":
		return !compare(typ, actual, strings.TrimPrefix(op, "not_"), expected, list, now)
	}
	// A multi-valued string field (Vulnerability.Source) compares like a
	// list: "=" matches any value, "!=" none; it keeps the string
	// operators (starts_with, not_contains, exists).
	if _, multi := actual.([]string); multi || typ == typeList {
		items, _ := actual.([]string)
		switch op {
		case "exists":
			return len(items) > 0
		case "not_exists":
			return len(items) == 0
		}
		if op == "contains_all" {
			// Every expected value is contained by some value ("found by
			// both scanners": Source contains_all (crowdstrike, ordinode)).
			for _, want := range expected {
				found := false
				for _, item := range items {
					if compare(typeString, item, "contains", []string{want}, false, now) {
						found = true
						break
					}
				}
				if !found {
					return false
				}
			}
			return true
		}
		negative := op == "!=" || op == "not_in" || op == "not_contains"
		positive := map[string]string{"!=": "=", "not_in": "in", "not_contains": "contains"}[op]
		if positive == "" {
			positive = op
		}
		hit := false
		for _, item := range items {
			if compare(typeString, item, positive, expected, list, now) {
				hit = true
				break
			}
		}
		return hit != negative
	}
	switch op {
	case "exists":
		return !isNull(actual)
	case "not_exists":
		return isNull(actual)
	}
	values := expected
	if !list {
		values = expected[:min(1, len(expected))]
	}
	switch op {
	case "contains_any", "in", "not_in":
		hit := false
		for _, v := range values {
			if op == "contains_any" {
				hit = strings.Contains(norm(actual), strings.ToLower(v))
			} else {
				hit = compare(typ, actual, "=", []string{v}, false, now)
			}
			if hit {
				break
			}
		}
		if op == "not_in" {
			return !hit
		}
		return hit
	case "contains_all":
		for _, v := range values {
			if !strings.Contains(norm(actual), strings.ToLower(v)) {
				return false
			}
		}
		return true
	}
	value := ""
	if len(expected) > 0 {
		value = expected[0]
	}
	lv := strings.ToLower(value)
	switch op {
	case "contains", "~":
		return strings.Contains(norm(actual), lv)
	case "not_contains":
		return !strings.Contains(norm(actual), lv)
	case "starts_with":
		return strings.HasPrefix(norm(actual), lv)
	case "ends_with":
		return strings.HasSuffix(norm(actual), lv)
	}
	switch typ {
	case typeDate:
		t, ok := actual.(time.Time)
		if !ok {
			return false
		}
		if m := reDuration.FindStringSubmatch(strings.TrimSpace(value)); m != nil {
			n, _ := strconv.ParseFloat(m[1], 64)
			age := float64(now.Sub(t).Milliseconds())
			limit := n * unitMS[strings.ToLower(m[2])]
			switch op {
			case "<":
				return age < limit
			case "<=":
				return age <= limit
			case ">":
				return age > limit
			case ">=":
				return age >= limit
			case "=":
				return math.Abs(age-limit) < dayMS
			case "!=":
				return math.Abs(age-limit) >= dayMS
			}
			return false
		}
		right, ok := parseDate(value)
		if !ok {
			return false
		}
		if op == "=" || op == "!=" {
			l := isoTime(t)[:10]
			r := value
			if len(r) > 10 {
				r = r[:10]
			}
			return (l == r) == (op == "=")
		}
		return cmpResult(op, floatOrder(float64(t.UnixMilli()), float64(right.UnixMilli())))
	case typeBool:
		var wanted bool
		switch {
		case reTruthy.MatchString(value):
			wanted = true
		case reFalsy.MatchString(value):
			wanted = false
		default:
			return false
		}
		b, isBool := actual.(bool)
		eq := isBool && b == wanted
		switch op {
		case "=":
			return eq
		case "!=":
			return !eq
		}
		return false
	case typeNumber, typeVersion:
		if isNull(actual) {
			return op == "!="
		}
		if typ == typeVersion {
			return cmpResult(op, core.CompareVersions(toString(actual), value))
		}
		a, _ := jsNumber(toString(actual))
		b, ok := jsNumber(value)
		if !ok || math.IsNaN(a) {
			return op == "!="
		}
		return cmpResult(op, floatOrder(a, b))
	}
	left := norm(actual)
	right := lv
	if alias, ok := platformAliases[right]; ok && (left == "windows" || left == "macos") {
		right = alias
	}
	return cmpResult(op, strings.Compare(left, right))
}

func matchExpr(rec any, e *entityDef, n *Node, now time.Time) bool {
	if n == nil {
		return true
	}
	switch n.Type {
	case "and":
		for i := range n.Items {
			if !matchExpr(rec, e, &n.Items[i], now) {
				return false
			}
		}
		return true
	case "or":
		for i := range n.Items {
			if matchExpr(rec, e, &n.Items[i], now) {
				return true
			}
		}
		return false
	case "filter":
		f := e.field(n.Field)
		if f == nil {
			return false
		}
		expected := n.expected()
		if f.expect != nil {
			mapped := make([]string, len(expected))
			for i, v := range expected {
				mapped[i] = f.expect(v)
			}
			expected = mapped
		}
		return compare(f.typ, f.get(rec), n.Op, expected, n.isList(), now)
	case "relation":
		if n.Clause == nil {
			return false
		}
		rel := e.relation(n.Clause.Entity)
		if rel == nil {
			return false
		}
		found := false
		for _, item := range rel.get(rec) {
			if matchClause(item, n.Clause, now) {
				found = true
				break
			}
		}
		return found != n.Negate
	}
	return false
}

func matchClause(rec any, c *Clause, now time.Time) bool {
	e := entityByName[c.Entity]
	if e == nil {
		return false
	}
	return matchExpr(rec, e, c.Expr, now)
}

// MatchDevice reports whether one device matches q.
func MatchDevice(q Query, d *core.FleetDevice, now time.Time) bool {
	if d == nil || len(q) == 0 {
		return false
	}
	result := false
	for i := range q {
		m := matchClause(d, &q[i].Clause, now)
		switch {
		case i == 0:
			result = m
		case q[i].Join == "and":
			result = result && m
		default:
			result = result || m
		}
	}
	return result
}

// Run returns the indexes of the devices matching q (in input order).
func Run(q Query, devices []core.FleetDevice, now time.Time) []int {
	out := []int{}
	for i := range devices {
		if MatchDevice(q, &devices[i], now) {
			out = append(out, i)
		}
	}
	return out
}

// RunContext is Run that stops when ctx is done (returning ctx.Err()).
func RunContext(ctx context.Context, q Query, devices []core.FleetDevice, now time.Time) ([]int, error) {
	out := []int{}
	for i := range devices {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if MatchDevice(q, &devices[i], now) {
			out = append(out, i)
		}
	}
	return out, nil
}

// MatchApp reports whether an app matches an App clause.
func MatchApp(c *Clause, app core.SourceApp, now time.Time) bool {
	if c == nil || c.Entity != EntityApp {
		return false
	}
	return matchClause(app, c, now)
}

// GroupValue is the breakdown bucket of a Device field: bools Yes/No/Unknown,
// dates "≤ 1 day" / "≤ 7 days" / "≤ 30 days" / "> 30 days" / "Never",
// empty -> "Unknown". Unknown field -> *Error.
func GroupValue(d *core.FleetDevice, field string, now time.Time) (string, error) {
	f, err := resolveField(entityByName[EntityDevice], field, -1)
	if err != nil {
		return "", err
	}
	v := f.get(d)
	switch f.typ {
	case typeBool:
		if b, ok := v.(bool); ok {
			if b {
				return "Yes", nil
			}
			return "No", nil
		}
		return "Unknown", nil
	case typeDate:
		t, ok := v.(time.Time)
		if !ok {
			return "Never", nil
		}
		days := now.Sub(t).Hours() / 24
		switch {
		case days <= 1:
			return "≤ 1 day", nil
		case days <= 7:
			return "≤ 7 days", nil
		case days <= 30:
			return "≤ 30 days", nil
		}
		return "> 30 days", nil
	}
	if isNull(v) {
		return "Unknown", nil
	}
	return toString(v), nil
}

var opsByType = map[string][]string{
	typeString:  {"=", "!=", "contains", "not_contains", "starts_with", "in", "exists", "not_exists"},
	typeVersion: {"=", "!=", "<", "<=", ">", ">=", "starts_with"},
	typeNumber:  {"=", "!=", "<", "<=", ">", ">="},
	typeDate:    {"<", ">"},
	typeBool:    {"="},
	typeList:    {"=", "!=", "contains", "in"},
}

var suggestions = map[string][]string{
	"Device.Platform": {"windows", "macos"}, "Device.RiskLevel": {"critical", "high", "medium", "low", "healthy"},
	"Device.OSStatus":    {"current", "update_available", "older_release", "below_minimum", "unsupported", "unknown"},
	"Device.MacOSUpdate": {"up_to_date", "security_update", "major_upgrade", "unsupported", "unknown"},
	"Device.Compliance":  {"compliant", "noncompliant", "ingraceperiod"}, "Device.Ownership": {"company", "personal"},
	"Device.DiscoveredBy":        {"Ordinode MDM", "Ordinode Agent", "Intune", "Jamf", "CrowdStrike Falcon"},
	"Device.MDMStatus":           {"pending", "enrolled", "unenrolling", "unmanaged"},
	"Device.CrowdStrikeHostType": {"Workstation", "Server", "Domain Controller"},
	"Device.Architecture":        {"arm64", "x86_64"}, "Device.OSRelease": {"11", "10", "27", "26", "15"},
	"Vulnerability.Severity":      {"critical", "high", "medium", "low"},
	"Vulnerability.ExploitStatus": {"Actively used", "Easily accessible", "Available", "Unproven"},
	"Vulnerability.Source":        {"ordinode", "crowdstrike", "apple", "microsoft", "nvd"}, "Vulnerability.Feed": {"apple", "microsoft", "nvd"},
	"MissingPatch.Method": {"build", "spotlight"},
	"SoftwareRule.Status": {"installed", "missing", "unknown"}, "Issue.Severity": {"critical", "high", "medium", "low"},
}

// Reference documents every entity, field, operator and suggestion
// (GET /api/v1/posture/config "reference").
func Reference() map[string]core.QueryEntity {
	out := make(map[string]core.QueryEntity, len(entities))
	for _, e := range entities {
		qe := core.QueryEntity{Description: e.desc}
		for _, f := range e.fields {
			ops := opsByType[f.typ]
			sug := suggestions[e.name+"."+f.name]
			if sug == nil {
				switch f.typ {
				case typeDate:
					sug = []string{"1d", "7d", "14d", "30d", "90d"}
				case typeBool:
					sug = []string{"true", "false"}
				}
			}
			qe.Fields = append(qe.Fields, core.QueryField{Name: f.name, Type: f.typ, Description: f.desc,
				Operators: append([]string(nil), ops...), Suggestions: append([]string(nil), sug...)})
		}
		for _, r := range e.relations {
			qe.Relations = append(qe.Relations, r.entity)
		}
		out[e.name] = qe
	}
	return out
}

var reGroupWord = regexp.MustCompile(`(?i)group`)

// ReferencedGroups extracts the Group conditions of the sources (queries
// that fail to parse are ignored), deduplicated.
func ReferencedGroups(sources []string) []core.GroupCondition {
	wanted := map[string]core.GroupCondition{}
	var visit func(entity string, n *Node)
	visit = func(entity string, n *Node) {
		if n == nil {
			return
		}
		switch n.Type {
		case "and", "or":
			for i := range n.Items {
				visit(entity, &n.Items[i])
			}
		case "relation":
			if n.Clause != nil {
				visit(n.Clause.Entity, n.Clause.Expr)
			}
		case "filter":
			if entity != EntityGroup || n.Field != "Name" {
				return
			}
			var op string
			switch n.Op {
			case "contains", "contains_any", "~":
				op = "contains"
			case "starts_with":
				op = "starts_with"
			case "=", "in":
				op = "="
			default:
				return
			}
			for _, v := range n.expected() {
				if strings.TrimSpace(v) != "" {
					wanted[op+"|"+strings.ToLower(v)] = core.GroupCondition{Op: op, Value: v}
				}
			}
		}
	}
	for _, src := range sources {
		if src == "" || !reGroupWord.MatchString(src) {
			continue
		}
		q, err := Parse(src)
		if err != nil {
			continue
		}
		for i := range q {
			visit(q[i].Clause.Entity, q[i].Clause.Expr)
		}
	}
	out := make([]core.GroupCondition, 0, len(wanted))
	for _, c := range wanted {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Op+out[i].Value < out[j].Op+out[j].Value })
	return out
}

// PrioritizedGroups orders group conditions for a resolver that only
// honours the first limit conditions: every condition referenced by the
// configured sources (rules, dashboards) comes first, then ad-hoc
// conditions (newest source, i.e. last in adhoc, first) only while the
// total stays within limit. Ad-hoc queries can therefore never push a
// configured group out of the resolver's budget.
func PrioritizedGroups(configured, adhoc []string, limit int) []core.GroupCondition {
	out := ReferencedGroups(configured)
	seen := map[string]bool{}
	for _, w := range out {
		seen[w.Op+"|"+strings.ToLower(w.Value)] = true
	}
	for i := len(adhoc) - 1; i >= 0 && len(out) < limit; i-- {
		for _, w := range ReferencedGroups([]string{adhoc[i]}) {
			k := w.Op + "|" + strings.ToLower(w.Value)
			if seen[k] || len(out) >= limit {
				continue
			}
			seen[k] = true
			out = append(out, w)
		}
	}
	return out
}
