// Package compliance serves the macOS Security Compliance Project (mSCP)
// baselines: CIS Benchmark levels 1/2, CIS Controls v8, NIST 800-53 low /
// moderate / high, NIST 800-171, CMMC and DISA STIG, for macOS 27, 26 and
// 15. The rules (checks, expected results, configuration profile payloads,
// organization-defined values) are imported by tools/mscp/import.py into
// mscp.json.gz (CC BY 4.0, github.com/usnistgov/macos_security).
//
// It scores the fleet from two sources: the Ordinode compliance check
// script (deployed through a Jamf policy; its result reaches Ordinode
// through the "Ordinode Compliance" extension attribute) and, before that
// is deployed, the Jamf security fields (FileVault, Gatekeeper, SIP,
// firewall). It generates the .mobileconfig profiles that enforce a
// baseline, the check script and the extension attribute.
package compliance

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed mscp.json.gz
var catalogGz []byte

// Versions are the supported macOS majors, newest first.
var Versions = []string{"27", "26", "15"}

type result struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type ruleVersion struct {
	Baselines    []string          `json:"baselines"`
	Severity     map[string]string `json:"severity"`
	Check        string            `json:"check"`
	Result       *result           `json:"result"`
	Fix          string            `json:"fix"`
	FixShell     string            `json:"fix_shell"`
	Mobileconfig []payloadInfo     `json:"mobileconfig"`
	CIS          []string          `json:"cis"`
}

type payloadInfo struct {
	PayloadType    string           `json:"PayloadType"`
	PayloadContent []map[string]any `json:"PayloadContent"`
}

type rule struct {
	ID         string                  `json:"id"`
	Title      string                  `json:"title"`
	Discussion string                  `json:"discussion"`
	Section    string                  `json:"section"`
	NIST       []string                `json:"nist"`
	CISv8      []string                `json:"cisv8"`
	ODV        map[string]any          `json:"odv"`
	ODVHint    string                  `json:"odv_hint"`
	Flags      []string                `json:"flags"`
	Versions   map[string]*ruleVersion `json:"versions"`
}

type catalogDoc struct {
	Source    string            `json:"source"`
	Revision  string            `json:"revision"`
	Baselines map[string]string `json:"baselines"`
	Rules     []rule            `json:"rules"`
}

// baselineOrder is the display order.
var baselineOrder = []string{"cis_lvl1", "cis_lvl2", "cisv8", "800-53r5_low", "800-53r5_moderate", "800-53r5_high", "800-171", "cmmc_lvl1", "cmmc_lvl2", "disa_stig"}

var (
	loadOnce sync.Once
	catalog  *catalogDoc
	loadErr  error
)

func load() (*catalogDoc, error) {
	loadOnce.Do(func() {
		zr, err := gzip.NewReader(bytes.NewReader(catalogGz))
		if err != nil {
			loadErr = err
			return
		}
		dec := json.NewDecoder(zr)
		dec.UseNumber()
		var d catalogDoc
		if err := dec.Decode(&d); err != nil {
			loadErr = fmt.Errorf("compliance catalog: %w", err)
			return
		}
		for i := range d.Rules {
			for _, v := range d.Rules[i].Versions {
				for j := range v.Mobileconfig {
					for k := range v.Mobileconfig[j].PayloadContent {
						v.Mobileconfig[j].PayloadContent[k] = normalize(v.Mobileconfig[j].PayloadContent[k]).(map[string]any)
					}
				}
			}
			for k, x := range d.Rules[i].ODV {
				d.Rules[i].ODV[k] = normalize(x)
			}
		}
		catalog = &d
	})
	return catalog, loadErr
}

// normalize turns json.Number into int64 or float64 (plist integer/real).
func normalize(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = normalize(e)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = normalize(e)
		}
		return x
	}
	return v
}

func (r *rule) has(flag string) bool {
	for _, f := range r.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

// scored: the rule can pass or fail (not inherent / permanent / n/a).
func (r *rule) scored() bool {
	return !r.has("inherent") && !r.has("permanent") && !r.has("n_a") && !r.has("not_applicable")
}

func inBaseline(v *ruleVersion, baseline string) bool {
	if v == nil {
		return false
	}
	for _, b := range v.Baselines {
		if b == baseline {
			return true
		}
	}
	return false
}

// rulesFor returns the rules of a baseline on a macOS major, in catalog
// order (section, then ID).
func rulesFor(d *catalogDoc, baseline, macos string) []*rule {
	var out []*rule
	for i := range d.Rules {
		r := &d.Rules[i]
		if inBaseline(r.Versions[macos], baseline) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Section != out[j].Section {
			return sectionRank(out[i].Section) < sectionRank(out[j].Section)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func sectionRank(s string) int {
	for i, x := range []string{"Operating System", "System Settings", "Password Policy", "Authentication", "Auditing", "iCloud"} {
		if x == s {
			return i
		}
	}
	return 99
}

// odvValue returns the organization-defined value of a rule for a
// baseline (or its recommended value); nil when the rule has none.
func odvValue(r *rule, baseline string) any {
	if len(r.ODV) == 0 {
		return nil
	}
	if v, ok := r.ODV[baseline]; ok {
		return v
	}
	return r.ODV["recommended"]
}

func odvString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	}
	return fmt.Sprint(v)
}

// substitute replaces $ODV in a string.
func substitute(s string, odv any) string {
	if odv == nil || !strings.Contains(s, "$ODV") {
		return s
	}
	return strings.ReplaceAll(s, "$ODV", odvString(odv))
}

func enforcement(r *rule, v *ruleVersion) string {
	switch {
	case !r.scored():
		return "inherent"
	case len(v.Mobileconfig) > 0:
		return "profile"
	case v.Check != "" && !r.has("manual"):
		return "script"
	}
	return "manual"
}

// checkable: the compliance script evaluates it.
func checkable(r *rule, v *ruleVersion) bool {
	return r.scored() && !r.has("manual") && v.Check != "" && v.Result != nil
}

// baselineTitle returns the display title.
func baselineTitle(d *catalogDoc, id string) string {
	if t, ok := d.Baselines[id]; ok {
		return t
	}
	return id
}
