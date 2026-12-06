package query

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Plain-English descriptions (PatchOps describeQuery), e.g. "Windows
// workstations, seen in the last 7 days, with software whose name contains
// “Forcepoint Agent”, excluding devices whose user is in group “GRP-…”."

var fieldWords = map[string]string{
	"Hostname": "name", "SerialNumber": "serial number", "OSName": "operating system", "OSVersion": "OS version", "OSRelease": "OS release",
	"OSBuild": "Windows build", "OSRevision": "Windows patch level",
	"IntuneOSVersion": "Intune OS version", "IntuneOSRevision": "Intune patch level", "CrowdStrikeOSVersion": "CrowdStrike OS version",
	"CrowdStrikeOSRevision": "CrowdStrike patch level", "JamfOSVersion": "Jamf OS version", "JamfEncrypted": "FileVault on (Jamf)", "IntuneEncrypted": "encrypted (Intune)", "AppCount": "installed app count", "OSStatus": "OS status", "MacOSUpdate": "macOS update", "MacOSCVEsClosed": "CVEs the macOS update closes", "MacOSExploitedClosed": "exploited CVEs the macOS update closes", "User": "user", "Email": "user email",
	"LastSeenAt": "last seen", "Encrypted": "disk encrypted", "Compliance": "Intune compliance", "RiskLevel": "risk level", "RiskScore": "risk score",
	"InIntune": "in Intune", "InJamf": "in Jamf", "HasAgent": "Ordinode Agent installed", "InMDM": "in Ordinode MDM", "MDMStatus": "MDM status",
	"InCrowdStrike": "in CrowdStrike", "CrowdStrikeReporting": "Falcon sensor reporting", "CrowdStrikeLastSeenAt": "Falcon last seen",
	"CrowdStrikeSensorVersion": "Falcon sensor version", "CrowdStrikeHostType": "host type", "CrowdStrikeRFM": "Falcon reduced functionality",
	"DiscoveredBy": "seen by", "IntuneLastSeenAt": "last Intune sync", "JamfLastSeenAt": "last Jamf check-in", "Ownership": "ownership",
	"Architecture": "architecture", "OpenCVEs": "open CVEs", "CriticalCVEs": "critical CVEs", "ExploitedCVEs": "exploited CVEs",
	"HighestCVSS": "highest CVSS", "Name": "name", "Version": "version", "Publisher": "publisher", "BundleId": "bundle ID",
	"UniquePatchId": "KB", "CVE": "CVE", "Severity": "severity", "Status": "status", "Value": "value",
}

var entityWords = map[string]string{
	EntityApp: "software", EntitySecurityPatch: "installed update", EntityMissingPatch: "missing update", EntitySoftwareRule: "software rule result",
	EntityVulnerability: "open vulnerability", EntityIssue: "issue", EntityExtensionAttribute: "Jamf extension attribute", EntityUser: "user", EntityGroup: "group",
}

var opWords = map[string]string{
	"=": "is", "!=": "is not", "<": "is below", "<=": "is at most", ">": "is above", ">=": "is at least", "contains": "contains", "~": "contains",
	"not_contains": "does not contain", "contains_any": "contains any of", "contains_all": "contains all of", "in": "is one of", "not_in": "is none of",
	"starts_with": "starts with", "ends_with": "ends with", "exists": "is set", "not_exists": "is not set",
	"not_contains_any": "contains none of", "not_contains_all": "does not contain all of", "not_starts_with": "does not start with", "not_ends_with": "does not end with",
}

var platformWords = map[string]string{"windows": "Windows", "macos": "macOS", "mac": "macOS", "win": "Windows"}

var (
	reStartsDigit = regexp.MustCompile(`^\d`)
	reDurD        = regexp.MustCompile(`(?i)(\d+)\s*d$`)
	reDurH        = regexp.MustCompile(`(?i)(\d+)\s*h$`)
	reDurW        = regexp.MustCompile(`(?i)(\d+)\s*w$`)
	reDurM        = regexp.MustCompile(`(?i)(\d+)\s*m$`)
	reDurMo       = regexp.MustCompile(`(?i)(\d+)\s*mo$`)
	reTrueWord    = regexp.MustCompile(`(?i)^(true|yes|1)$`)
	reAnConsonant = regexp.MustCompile(`^an ([^aeiou])`)
)

type part struct{ adjective, noun, phrase string }

func (p part) text() string {
	switch {
	case p.phrase != "":
		return p.phrase
	case p.adjective != "":
		return p.adjective
	}
	return p.noun
}

func word(field string) string {
	if w, ok := fieldWords[field]; ok {
		return w
	}
	return field
}

// valueText is String(value) for one value or a list.
func valueText(n *Node) string {
	if n.isList() {
		return strings.Join(n.Values, ",")
	}
	if n.Value != nil {
		return *n.Value
	}
	return ""
}

func quoteValue(n *Node) string {
	if n.isList() {
		q := make([]string, len(n.Values))
		for i, v := range n.Values {
			q[i] = "“" + v + "”"
		}
		return strings.Join(q, ", ")
	}
	return "“" + valueText(n) + "”"
}

func describeFilter(e *entityDef, n *Node) part {
	field, op, value := n.Field, n.Op, valueText(n)
	typ := ""
	if f := e.field(field); f != nil {
		typ = f.typ
	}
	if e.name == EntityDevice {
		switch {
		case field == "Platform" && op == "=":
			if w, ok := platformWords[strings.ToLower(value)]; ok {
				return part{adjective: w}
			}
			return part{adjective: value}
		case field == "CrowdStrikeHostType" && op == "=":
			return part{noun: strings.ToLower(value) + "s"}
		case field == "OSRelease" && op == "=":
			return part{phrase: "on release " + value}
		}
		if typ == typeDate && reStartsDigit.MatchString(value) {
			what := "seen"
			if field != "LastSeenAt" {
				what = word(field)
			}
			d := reDurD.ReplaceAllString(value, "$1 days")
			d = reDurH.ReplaceAllString(d, "$1 hours")
			d = reDurW.ReplaceAllString(d, "$1 weeks")
			d = reDurM.ReplaceAllString(d, "$1 minutes")
			d = reDurMo.ReplaceAllString(d, "$1 months")
			switch op {
			case "<", "<=":
				if field == "LastSeenAt" {
					return part{phrase: "seen in the last " + d}
				}
				return part{phrase: "with " + what + " in the last " + d}
			case ">", ">=":
				if field == "LastSeenAt" {
					return part{phrase: "not seen for more than " + d}
				}
				return part{phrase: "with " + what + " more than " + d + " ago"}
			}
		}
		if typ == typeBool {
			prefix := "not "
			if reTrueWord.MatchString(value) == (op == "=") {
				prefix = ""
			}
			return part{phrase: prefix + word(field)}
		}
		if field == "DiscoveredBy" {
			prefix := ""
			if op == "!=" || op == "not_in" {
				prefix = "not "
			}
			v := value
			if n.isList() {
				v = strings.Join(n.Values, " or ")
			}
			return part{phrase: prefix + "seen by " + v}
		}
	}
	if op == "exists" || op == "not_exists" {
		return part{phrase: "whose " + word(field) + " " + opWords[op]}
	}
	ow, ok := opWords[op]
	if !ok {
		ow = op
	}
	return part{phrase: "whose " + word(field) + " " + ow + " " + quoteValue(n)}
}

func describeExpr(e *entityDef, n *Node) []part {
	if n == nil || e == nil {
		return nil
	}
	switch n.Type {
	case "and":
		var out []part
		for i := range n.Items {
			out = append(out, describeExpr(e, &n.Items[i])...)
		}
		return out
	case "or":
		alts := make([]string, len(n.Items))
		for i := range n.Items {
			parts := describeExpr(e, &n.Items[i])
			texts := make([]string, len(parts))
			for j, p := range parts {
				texts[j] = p.text()
			}
			alts[i] = strings.Join(texts, " and ")
		}
		return []part{{phrase: "(" + strings.Join(alts, " or ") + ")"}}
	case "filter":
		return []part{describeFilter(e, n)}
	case "relation":
		inner := n.Clause
		if inner == nil {
			return nil
		}
		ie := entityByName[inner.Entity]
		if e.name == EntityDevice && inner.Entity == EntityUser {
			var groups []string
			for _, p := range describeExpr(ie, inner.Expr) {
				groups = append(groups, p.phrase)
			}
			lead := "whose user is"
			if n.Negate {
				lead = "excluding devices whose user is"
			}
			return []part{{phrase: lead + " " + strings.Join(groups, " and ")}}
		}
		if e.name == EntityUser && inner.Entity == EntityGroup {
			var names []string
			for _, p := range describeExpr(ie, inner.Expr) {
				if strings.HasPrefix(p.phrase, "whose name is “") {
					names = append(names, "group "+strings.TrimPrefix(p.phrase, "whose name is "))
				} else {
					names = append(names, "a group "+p.phrase)
				}
			}
			prefix := ""
			if n.Negate {
				prefix = "not "
			}
			return []part{{phrase: prefix + "in " + strings.Join(names, " and ")}}
		}
		if inner.Entity == EntitySoftwareRule {
			var filters []*Node
			var collect func(x *Node)
			collect = func(x *Node) {
				if x == nil {
					return
				}
				if x.Type == "filter" {
					filters = append(filters, x)
				} else if x.Type == "and" {
					for i := range x.Items {
						collect(&x.Items[i])
					}
				}
			}
			collect(inner.Expr)
			var name, status string
			var haveStatus bool
			for _, f := range filters {
				if f.Field == "Name" && name == "" {
					name = valueText(f)
				}
				if f.Field == "Status" && !haveStatus {
					status, haveStatus = valueText(f), true
				}
			}
			if name != "" {
				state := "evaluated"
				if haveStatus {
					switch strings.ToLower(status) {
					case "installed":
						state = "installed"
					case "missing":
						state = "missing"
					case "unknown":
						state = "without app data"
					default:
						state = status
					}
				}
				if n.Negate {
					return []part{{phrase: "where " + name + " is not " + state}}
				}
				return []part{{phrase: "where " + name + " is " + state}}
			}
		}
		var details []string
		for _, p := range describeExpr(ie, inner.Expr) {
			t := p.phrase
			if t == "" {
				t = p.adjective
			}
			details = append(details, t)
		}
		detail := strings.Join(details, " and ")
		noun, ok := entityWords[inner.Entity]
		if !ok {
			noun = inner.Entity
		}
		obj := "software"
		if noun != "software" {
			obj = reAnConsonant.ReplaceAllString("an "+noun, "a $1")
		}
		lead := "with"
		if n.Negate {
			lead = "without"
		}
		text := lead + " " + obj
		if detail != "" {
			text += " " + detail
		}
		return []part{{phrase: text}}
	}
	return nil
}

// DescribeClause renders one clause.
func DescribeClause(c *Clause) string {
	if c == nil {
		return ""
	}
	parts := describeExpr(entityByName[c.Entity], c.Expr)
	var adjectives, nouns, phrases []string
	for _, p := range parts {
		switch {
		case p.adjective != "":
			adjectives = append(adjectives, p.adjective)
		case p.noun != "":
			nouns = append(nouns, p.noun)
		case p.phrase != "":
			phrases = append(phrases, p.phrase)
		}
	}
	noun := ""
	switch {
	case len(nouns) > 0:
		noun = nouns[0]
	case c.Entity == EntityDevice:
		noun = "devices"
	default:
		if w, ok := entityWords[c.Entity]; ok {
			noun = w
		} else {
			noun = c.Entity
		}
	}
	subject := strings.TrimSpace(strings.Join(adjectives, " ") + " " + noun)
	text := strings.Join(append([]string{subject}, phrases...), ", ")
	if strings.HasPrefix(text, "macOS") {
		return text
	}
	return upperFirst(text)
}

func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

// Describe renders a plain-English summary ("Windows devices, seen in the
// last 7 days, with software whose name contains “chrome”.").
func Describe(q Query) string {
	var b strings.Builder
	for i := range q {
		text := DescribeClause(&q[i].Clause)
		if i > 0 {
			if q[i].Join == "and" {
				b.WriteString(" and also ")
			} else {
				b.WriteString(" or ")
			}
			text = lowerFirst(text)
		}
		b.WriteString(text)
	}
	b.WriteString(".")
	return b.String()
}
