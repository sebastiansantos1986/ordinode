package setup

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
)

// Finding is one line of the builder's Checks list. Level "error" blocks
// publishing; "warn" is shown but does not.
type Finding struct {
	Level    string `json:"level"` // ok | warn | error
	Code     string `json:"code"`
	Text     string `json:"text"`
	StepID   string `json:"step_id,omitempty"`
	Platform string `json:"platform,omitempty"`
}

// Secret detection. A Setup workflow is shown to admins and sent to devices;
// it must never carry a password, token or key. web/static/setupmodel.js
// has the same patterns (kept in step by web/setupmodel_test.go).
var (
	// name=value or name: value where the name looks secret. The name test
	// is the connectors' secret attribute detector (Jamf "LAPS Password",
	// "Recovery Key", ...), so both places agree on what a secret name is.
	assignRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_.-]{1,40})\s*[:=]\s*("[^"]{4,}"|'[^']{4,}'|[^\s"',;]{4,})`)
	// Flags such as --password x or -p:x.
	flagRe = regexp.MustCompile(`(?i)(?:^|\s)--?(?:password|passwd|pwd|secret|token|api-?key|client-?secret)(?:\s+|[=:])(\S{4,})`)
	// Well-known token formats.
	tokenRes = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),                        // AWS access key
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{30,}\b`),              // GitHub
		regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),            // Slack
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.`), // JWT
		regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}`),
		regexp.MustCompile(`(?i)[?&]sig=[A-Za-z0-9%+/=]{20,}`), // Azure SAS
		regexp.MustCompile(`://[^/\s:@]+:[^/\s@]{3,}@`),        // user:password@host
	}
	// A long run of base64/hex with letters and digits mixed (an API key
	// pasted alone).
	blobRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}`)
)

// LooksSecret returns why s looks like it holds a secret, or "".
func LooksSecret(s string) string {
	if s == "" {
		return ""
	}
	for _, re := range tokenRes {
		if re.MatchString(s) {
			return "a key or token"
		}
	}
	if flagRe.MatchString(s) {
		return "a password option"
	}
	for _, m := range assignRe.FindAllStringSubmatch(s, -1) {
		if connectors.SecretAttributeName.MatchString(m[1]) {
			return "a value for " + m[1]
		}
	}
	for _, b := range blobRe.FindAllString(s, -1) {
		if strings.ContainsAny(b, "0123456789") && strings.IndexFunc(b, func(r rune) bool { return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' }) >= 0 && !strings.Contains(b, "--") {
			return "a long key-like value"
		}
	}
	return ""
}

// Check returns the builder's Checks list for both plans.
func Check(w *Workflow, set Settings) []Finding {
	var out []Finding
	add := func(level, code, platform, stepID, format string, a ...any) {
		out = append(out, Finding{Level: level, Code: code, Platform: platform, StepID: stepID, Text: fmt.Sprintf(format, a...)})
	}
	secretIn := func(platform, stepID, what, v string) bool {
		if why := LooksSecret(v); why != "" {
			add("error", "secret", platform, stepID, "%s looks like it contains %s. Remove it: secrets never go in a workflow.", what, why)
			return true
		}
		return false
	}
	secrets := secretIn("", "", "The workflow name", w.Name)
	for _, c := range w.Scope {
		secrets = secretIn("", "", "A scope condition", c.Value) || secrets
	}
	missing, unsigned, noTimeout := 0, 0, 0
	for _, pp := range []struct {
		platform string
		plan     *Plan
	}{{"macos", w.MacOS}, {"windows", w.Windows}} {
		if pp.plan == nil {
			continue
		}
		lib := sourceIndex(pp.platform)
		steps := append(append([]Step{}, pp.plan.Essentials...), pp.plan.Background...)
		for i, st := range steps {
			label := fmt.Sprintf("%q", st.Label)
			secrets = secretIn(pp.platform, st.ID, "Step "+label, st.Label+"\n"+st.Detail+"\n"+st.Source.Ref) || secrets
			for k, v := range st.Params {
				secrets = secretIn(pp.platform, st.ID, "Step "+label+" ("+k+")", k+"="+v) || secrets
			}
			for _, c := range st.Conditions {
				secrets = secretIn(pp.platform, st.ID, "A condition of "+label, c.Value) || secrets
			}
			if needsSource(st.Type) {
				src, ok := lib[st.Source.Kind+":"+st.Source.Ref]
				switch {
				case st.Source.Ref == "":
					missing++
					add("error", "source_missing", pp.platform, st.ID, "%s has no source. Pick one in the inspector.", label)
				case !ok:
					missing++
					add("error", "source_unknown", pp.platform, st.ID, "%s uses %s, which no longer exists.", label, st.Source.Ref)
				case (st.Type == "package" || st.Type == "script" || src.Kind == "package" || src.Kind == "script") && !src.Signed:
					unsigned++
					add("error", "unsigned", pp.platform, st.ID, "%s is not signed by a trusted developer.", label)
				}
			}
			if st.TimeoutMin == nil && timeoutMatters(st.Type) {
				noTimeout++
				add("warn", "no_timeout", pp.platform, st.ID, "%s has no timeout set (default %d min).", label, set.DefaultTimeoutMin)
			}
			if st.Type == "restart" && i != len(pp.plan.Essentials)-1 && i != len(steps)-1 {
				add("warn", "restart_early", pp.platform, st.ID, "%s is not the last step of its lane: the steps after it wait for the restart.", label)
			}
			if st.Type == "condition" && len(st.Conditions) == 0 {
				add("warn", "condition_empty", pp.platform, st.ID, "%s has no conditions: it always runs.", label)
			}
		}
		if len(pp.plan.Essentials) == 0 {
			add("warn", "no_essentials", pp.platform, "", "The %s Essentials lane is empty: the user starts working right away.", platformName(pp.platform))
		}
	}
	if missing == 0 {
		add("ok", "sources", "", "", "Every step has a source that exists")
	}
	if !secrets {
		add("ok", "secrets", "", "", "No passwords or secrets in this workflow")
	}
	if unsigned == 0 {
		add("ok", "signed", "", "", "Packages and scripts signed by a trusted developer")
	}
	if noTimeout == 0 {
		add("ok", "timeouts", "", "", "Every step has a timeout")
	}
	return out
}

func needsSource(t string) bool { return t == "app" || t == "package" || t == "script" }

func timeoutMatters(t string) bool {
	return t == "app" || t == "package" || t == "script" || t == "wait"
}

func platformName(p string) string {
	if p == "windows" {
		return "Windows"
	}
	return "Mac"
}

func sourceIndex(platform string) map[string]LibrarySource {
	m := map[string]LibrarySource{}
	for _, s := range SampleSources() {
		if s.Platform == platform || s.Platform == "" {
			m[s.Kind+":"+s.Ref] = s
		}
	}
	return m
}
