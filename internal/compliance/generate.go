package compliance

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

// EAName is the Jamf extension attribute the check script's results are
// reported through.
const EAName = "Ordinode Compliance"

// resultPlist is where the check script stores its last result.
const resultPlist = "/Library/Preferences/org.ordinode.compliance.plist"

// uuidFor returns a stable UUID for a name, so regenerated profiles keep
// their identity (re-uploading replaces instead of duplicating).
func uuidFor(name string) string {
	h := sha1.Sum([]byte("ordinode-compliance:" + name))
	h[6] = (h[6] & 0x0f) | 0x50
	h[8] = (h[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16]))
}

// substituteValue replaces "$ODV" in a payload value, keeping the ODV's
// type when the whole value is "$ODV" (a number stays a number).
func substituteValue(v, odv any) any {
	switch x := v.(type) {
	case string:
		if odv != nil && x == "$ODV" {
			return odv
		}
		return substitute(x, odv)
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = substituteValue(e, odv)
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = substituteValue(e, odv)
		}
		return out
	}
	return v
}

type payloadGroup struct {
	key     string // PayloadType, or "mcx:<domain>"
	ptype   string
	domain  string
	keys    map[string]any
	ruleIDs []string
}

// Profiles implements core.ComplianceService: one .mobileconfig per
// payload type (Managed Client preferences: one per preference domain),
// like mSCP generates them, zipped.
func (s *Service) Profiles(baseline, macos string, only []string) ([]byte, string, error) {
	d, rs, err := s.resolve(baseline, macos)
	if err != nil {
		return nil, "", err
	}
	want := map[string]bool{}
	for _, id := range only {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	groups := map[string]*payloadGroup{}
	for _, r := range rs {
		v := r.Versions[macos]
		if !r.scored() || len(v.Mobileconfig) == 0 || (len(want) > 0 && !want[r.ID]) {
			continue
		}
		odv := odvValue(r, baseline)
		for _, p := range v.Mobileconfig {
			for _, content := range p.PayloadContent {
				if p.PayloadType == "com.apple.ManagedClient.preferences" {
					for domain, prefs := range content {
						key := "mcx:" + domain
						g := groups[key]
						if g == nil {
							g = &payloadGroup{key: key, ptype: p.PayloadType, domain: domain, keys: map[string]any{}}
							groups[key] = g
						}
						if m, ok := substituteValue(prefs, odv).(map[string]any); ok {
							for k, val := range m {
								g.keys[k] = val
							}
						}
						g.ruleIDs = appendOnce(g.ruleIDs, r.ID)
					}
					continue
				}
				g := groups[p.PayloadType]
				if g == nil {
					g = &payloadGroup{key: p.PayloadType, ptype: p.PayloadType, keys: map[string]any{}}
					groups[p.PayloadType] = g
				}
				for k, val := range content {
					g.keys[k] = substituteValue(val, odv)
				}
				g.ruleIDs = appendOnce(g.ruleIDs, r.ID)
			}
		}
	}
	if len(groups) == 0 {
		return nil, "", invalidf("no configuration profile settings in this selection")
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	title := baselineTitle(d, baseline)
	stamp := s.now().UTC()
	readme := &strings.Builder{}
	fmt.Fprintf(readme, "Ordinode compliance profiles: %s, macOS %s\nGenerated %s from the macOS Security Compliance Project (%s).\n\n",
		title, macos, stamp.Format(time.RFC3339), d.Source)
	fmt.Fprintf(readme, "Upload each .mobileconfig to Jamf Pro (Computers > Configuration Profiles > Upload) and scope it to a test group first.\nUnsigned: Jamf signs profiles when it deploys them.\n\n")
	for _, k := range keys {
		g := groups[k]
		name := g.ptype
		if g.domain != "" {
			name = g.domain
		}
		data, err := s.mobileconfig(baseline, macos, title, name, g)
		if err != nil {
			return nil, "", err
		}
		fname := fmt.Sprintf("ordinode-%s-macos%s-%s.mobileconfig", baseline, macos, strings.NewReplacer("/", "_", " ", "_").Replace(name))
		w, err := zw.Create(fname)
		if err != nil {
			return nil, "", err
		}
		if _, err := w.Write(data); err != nil {
			return nil, "", err
		}
		fmt.Fprintf(readme, "%s\n  rules: %s\n", fname, strings.Join(g.ruleIDs, ", "))
	}
	w, _ := zw.Create("README.txt")
	w.Write([]byte(readme.String()))
	if err := zw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), fmt.Sprintf("ordinode-%s-macos%s-profiles.zip", baseline, macos), nil
}

func appendOnce(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func (s *Service) mobileconfig(baseline, macos, title, name string, g *payloadGroup) ([]byte, error) {
	base := "org.ordinode.compliance." + baseline + "." + name
	inner := map[string]any{
		"PayloadType":        g.ptype,
		"PayloadIdentifier":  base + ".payload",
		"PayloadUUID":        uuidFor(base + ".payload"),
		"PayloadVersion":     int64(1),
		"PayloadDisplayName": name,
	}
	if g.domain != "" {
		inner["PayloadContent"] = map[string]any{
			g.domain: map[string]any{"Forced": []any{map[string]any{"mcx_preference_settings": g.keys}}},
		}
	} else {
		for k, v := range g.keys {
			inner[k] = v
		}
	}
	outer := map[string]any{
		"PayloadContent":           []any{inner},
		"PayloadDescription":       fmt.Sprintf("%s (macOS %s): %s. Rules: %s. Generated by Ordinode from the macOS Security Compliance Project.", title, macos, name, strings.Join(g.ruleIDs, ", ")),
		"PayloadDisplayName":       fmt.Sprintf("Ordinode · %s · %s", title, name),
		"PayloadIdentifier":        base,
		"PayloadOrganization":      s.cfg.Organization,
		"PayloadScope":             "System",
		"PayloadType":              "Configuration",
		"PayloadUUID":              uuidFor(base),
		"PayloadVersion":           int64(1),
		"PayloadRemovalDisallowed": true,
	}
	return plist.Marshal(outer)
}

// shellQuote quotes a value for zsh single quotes.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// Script implements core.ComplianceService.
func (s *Service) Script(baseline, macos, kind string) (string, string, error) {
	d, rs, err := s.resolve(baseline, macos)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case "ea":
		return eaScript(), "ordinode-compliance-ea.sh", nil
	case "check", "":
	default:
		return "", "", invalidf("kind must be check or ea")
	}
	var b strings.Builder
	title := baselineTitle(d, baseline)
	fmt.Fprintf(&b, `#!/bin/zsh --no-rcs
# Ordinode compliance check: %s, macOS %s
# Generated %s from the macOS Security Compliance Project (%s, %s).
#
# Read-only: it checks settings and changes nothing. Run it as root from a
# Jamf policy (recurring check-in, once a day). It saves the result to
# %s; the "%s" extension attribute sends it to Jamf,
# and Ordinode reads it from there.

if [[ $EUID -ne 0 ]]; then
  echo "Run as root"
  exit 1
fi

baseline=%s
macos=%s
os_major=$(/usr/bin/sw_vers -productVersion | /usr/bin/cut -d. -f1)
if [[ "$os_major" != "$macos" ]]; then
  echo "This script is for macOS $macos; this Mac runs macOS $os_major. Skipping."
  exit 0
fi
arch=$(/usr/bin/arch)
CURRENT_USER=$( /usr/bin/defaults read /Library/Preferences/com.apple.loginwindow lastUserName 2>/dev/null )
CURR_USER_UID=$(/usr/bin/id -u $CURRENT_USER 2>/dev/null)

typeset -a failed
checked=0

check() {
  local rule_id=$1 expected=$2 rule_arch=$3 result_value
  if [[ -n "$rule_arch" && "$arch" != "$rule_arch" ]]; then
    return
  fi
  result_value=$(eval "$4" 2>/dev/null)
  (( checked++ ))
  if [[ "$result_value" != "$expected" ]]; then
    failed+=("$rule_id")
  fi
}

`, title, macos, s.now().UTC().Format(time.RFC3339), d.Source, d.Revision, resultPlist, EAName, shellQuote(baseline), shellQuote(macos))
	n := 0
	for _, r := range rs {
		v := r.Versions[macos]
		if !checkable(r, v) {
			continue
		}
		odv := odvValue(r, baseline)
		arch := ""
		if r.has("arm64") {
			arch = "arm64"
		} else if r.has("i386") {
			arch = "i386"
		}
		fmt.Fprintf(&b, "# %s: %s\ncheck %s %s %s %s\n\n", r.ID, strings.ReplaceAll(substitute(r.Title, odv), "\n", " "), r.ID,
			shellQuote(substitute(v.Result.Value, odv)), shellQuote(arch), shellQuote(substitute(v.Check, odv)))
		n++
	}
	fmt.Fprintf(&b, `when=$(/bin/date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)
/usr/bin/defaults write %s baseline -string "$baseline"
/usr/bin/defaults write %s macos -string "$macos"
/usr/bin/defaults write %s checked_at -string "$when"
/usr/bin/defaults write %s checked -int $checked
/usr/bin/defaults write %s failed -string "${(j:,:)failed}"
echo "Ordinode compliance ($baseline, macOS $macos): $checked checked, ${#failed} failed"
[[ ${#failed} -gt 0 ]] && echo "Failed: ${(j:, :)failed}"
exit 0
`, resultPlist, resultPlist, resultPlist, resultPlist, resultPlist)
	_ = n
	return b.String(), fmt.Sprintf("ordinode-compliance-%s-macos%s.sh", baseline, macos), nil
}

func eaScript() string {
	return fmt.Sprintf(`#!/bin/zsh --no-rcs
# Jamf Pro extension attribute "%s" (data type: String, input: Script).
# Reports the last Ordinode compliance check result to Jamf; Ordinode reads it.
p=%s
if [[ ! -f "$p" ]]; then
  echo "<result>not run</result>"
  exit 0
fi
r() { /usr/bin/defaults read "$p" "$1" 2>/dev/null }
echo "<result>ordinode-compliance v1 baseline=$(r baseline) macos=$(r macos) checked_at=$(r checked_at) checked=$(r checked) failed=$(r failed)</result>"
`, EAName, resultPlist)
}
