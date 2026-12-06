package query

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Field types (drive comparison).
const (
	typeString  = "string"
	typeNumber  = "number"
	typeVersion = "version"
	typeDate    = "date"
	typeBool    = "bool"
	typeList    = "list"
)

// fieldDef is one queryable field. get returns nil, string, float64, bool,
// time.Time or []string.
type fieldDef struct {
	name string
	typ  string
	get  func(rec any) any
	desc string
	// expect rewrites an expected value before comparison (aliases).
	expect func(string) string
}

type relationDef struct {
	entity string
	get    func(rec any) []any
}

type entityDef struct {
	name      string
	desc      string
	fields    []fieldDef
	relations []relationDef
}

func (e *entityDef) field(name string) *fieldDef {
	for i := range e.fields {
		if e.fields[i].name == name {
			return &e.fields[i]
		}
	}
	return nil
}

func (e *entityDef) relation(entity string) *relationDef {
	for i := range e.relations {
		if e.relations[i].entity == entity {
			return &e.relations[i]
		}
	}
	return nil
}

func (e *entityDef) fieldNames() string {
	names := make([]string, len(e.fields))
	for i, f := range e.fields {
		names[i] = f.name
	}
	return strings.Join(names, ", ")
}

func (e *entityDef) relationNames() string {
	names := make([]string, len(e.relations))
	for i, r := range e.relations {
		names[i] = r.entity
	}
	return strings.Join(names, ", ")
}

// Records of the non-device entities that have no core type.
type userRec struct {
	name, email string
	groups      []string
}

type groupRec struct{ name string }

// Value helpers (nil = JS null).
func str(s string) any { return s }

func timeVal(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

func boolPtr(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

func numOrNil(n int) any {
	if n == 0 {
		return nil
	}
	return float64(n)
}

func versionParts(v string) []string { return strings.Split(v, ".") }

// jsNumber mimics Number(x) || null for a version component.
func partNum(v string, i int) int {
	p := versionParts(v)
	if i >= len(p) {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(p[i]))
	if err != nil {
		return 0
	}
	return n
}

func windowsRelease(d *core.FleetDevice) string {
	build := partNum(d.OS.Version, 2)
	if build == 0 {
		return ""
	}
	if build >= 22000 {
		return "11"
	}
	return "10"
}

var (
	reAppleSilicon = regexp.MustCompile(`(?i)\bM\d|Apple silicon`)
	reIntel        = regexp.MustCompile(`(?i)Intel`)
)

// sourceNames are the DiscoveredBy values, in display order.
var sourceOrder = []core.SourceKind{core.SourceMDM, core.SourceAgent, core.SourceIntune, core.SourceJamf, core.SourceCrowdStrike}

var sourceNames = map[core.SourceKind]string{
	core.SourceMDM:         "Ordinode MDM",
	core.SourceAgent:       "Ordinode Agent",
	core.SourceIntune:      "Intune",
	core.SourceJamf:        "Jamf",
	core.SourceCrowdStrike: "CrowdStrike Falcon",
}

func has(d *core.FleetDevice, k core.SourceKind) bool {
	_, ok := d.Sources[k]
	return ok
}

func presenceSeen(d *core.FleetDevice, k core.SourceKind) any {
	p, ok := d.Sources[k]
	if !ok {
		return nil
	}
	return timeVal(p.LastCheckIn)
}

func presenceOS(d *core.FleetDevice, k core.SourceKind) any {
	if p, ok := d.Sources[k]; ok && p.OSVersion != "" {
		return p.OSVersion
	}
	return nil
}

func presenceEnc(d *core.FleetDevice, k core.SourceKind) any {
	if p, ok := d.Sources[k]; ok && p.Encrypted != nil {
		return *p.Encrypted
	}
	return nil
}

// presenceRevision is the fourth part of a Windows version a source
// reports (10.0.26100.7171 -> 7171), or nil.
func presenceRevision(d *core.FleetDevice, k core.SourceKind) any {
	p, ok := d.Sources[k]
	if !ok {
		return nil
	}
	parts := strings.Split(strings.TrimSpace(p.OSVersion), ".")
	if len(parts) < 4 {
		return nil
	}
	n, err := strconv.Atoi(parts[3])
	if err != nil {
		return nil
	}
	return float64(n)
}

func dev(rec any) *core.FleetDevice { return rec.(*core.FleetDevice) }

func vulnSummaryInt(d *core.FleetDevice, pick func(*core.VulnSummary) int) any {
	if d.VulnSummary == nil {
		return nil
	}
	return float64(pick(d.VulnSummary))
}

func discoveredByAlias(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), "PatchOps Agent") {
		return sourceNames[core.SourceAgent]
	}
	return v
}

var entities []*entityDef
var entityByName map[string]*entityDef

func init() {
	device := &entityDef{
		name: EntityDevice,
		desc: "One merged device (Ordinode MDM + Ordinode Agent + Intune + Jamf + CrowdStrike).",
		fields: []fieldDef{
			{name: "Hostname", typ: typeString, get: func(r any) any { return dev(r).Hostname }, desc: "Device name"},
			{name: "SerialNumber", typ: typeString, get: func(r any) any { return dev(r).SerialNumber }, desc: "Hardware serial number"},
			{name: "Platform", typ: typeString, get: func(r any) any { return dev(r).Platform }, desc: "windows or macos"},
			{name: "OSName", typ: typeString, get: func(r any) any { return dev(r).OS.Name }, desc: "e.g. Windows 11, macOS"},
			{name: "OSVersion", typ: typeVersion, get: func(r any) any { return dev(r).OS.Version }, desc: "Full version, compared as a version (e.g. 10.0.26100.7171, 26.1)"},
			{name: "OSRelease", typ: typeNumber, get: func(r any) any {
				d := dev(r)
				if d.Platform == "windows" {
					n, _ := strconv.Atoi(windowsRelease(d))
					return numOrNil(n)
				}
				return numOrNil(partNum(d.OS.Version, 0))
			}, desc: "Windows: 10 or 11. macOS: major version (e.g. 26)"},
			{name: "OSBuild", typ: typeNumber, get: func(r any) any {
				d := dev(r)
				if d.Platform != "windows" {
					return nil
				}
				return numOrNil(partNum(d.OS.Version, 2))
			}, desc: "Windows feature build (e.g. 26100)"},
			{name: "OSRevision", typ: typeNumber, get: func(r any) any {
				d := dev(r)
				if d.Platform != "windows" {
					return nil
				}
				return numOrNil(partNum(d.OS.Version, 3))
			}, desc: "Windows update build revision (UBR, e.g. 7171)"},
			{name: "User", typ: typeString, get: func(r any) any { return dev(r).User.Name }, desc: "Primary user's name"},
			{name: "Email", typ: typeString, get: func(r any) any { return dev(r).User.Email }, desc: "Primary user's email / UPN"},
			{name: "Model", typ: typeString, get: func(r any) any { return dev(r).Model }, desc: "Hardware model"},
			{name: "Architecture", typ: typeString, get: func(r any) any {
				d := dev(r)
				switch {
				case d.Architecture != "":
					return d.Architecture
				case reAppleSilicon.MatchString(d.Model):
					return "arm64"
				case reIntel.MatchString(d.Model):
					return "x86_64"
				}
				return ""
			}, desc: "arm64 (Apple silicon / ARM) or x86_64 (Intel / AMD)"},
			{name: "OSStatus", typ: typeString, get: func(r any) any { return dev(r).OSStatus }, desc: "current, update_available, older_release, below_minimum, unsupported or unknown"},
			{name: "MacOSUpdate", typ: typeString, get: func(r any) any {
				if u := dev(r).MacOSUpdate; u != nil {
					return u.Status
				}
				return nil
			}, desc: "Macs: up_to_date, security_update, major_upgrade, unsupported (hardware) or unknown"},
			{name: "MacOSCVEsClosed", typ: typeNumber, get: func(r any) any {
				if u := dev(r).MacOSUpdate; u != nil && u.Status != core.MacUpdateUnknown {
					return float64(u.CVEsClosed)
				}
				return nil
			}, desc: "Macs: OS vulnerabilities the macOS update closes"},
			{name: "MacOSExploitedClosed", typ: typeNumber, get: func(r any) any {
				if u := dev(r).MacOSUpdate; u != nil && u.Status != core.MacUpdateUnknown {
					return float64(u.ExploitedClosed)
				}
				return nil
			}, desc: "Macs: actively exploited OS vulnerabilities the macOS update closes"},
			{name: "Manufacturer", typ: typeString, get: func(r any) any { return dev(r).Manufacturer }, desc: "Hardware manufacturer"},
			{name: "LastSeenAt", typ: typeDate, get: func(r any) any { return timeVal(dev(r).LastCheckIn) }, desc: "Most recent check-in. LastSeenAt < 7d = seen in the last 7 days"},
			{name: "Encrypted", typ: typeBool, get: func(r any) any { return boolPtr(dev(r).Encrypted) }, desc: "FileVault / BitLocker on"},
			{name: "LastRebootAt", typ: typeDate, get: func(r any) any { return timeVal(dev(r).LastRebootAt) }, desc: "Last restart (Ordinode Agent). LastRebootAt > 14d = not restarted in 14 days"},
			{name: "Firewall", typ: typeBool, get: func(r any) any { return boolPtr(dev(r).Security.Firewall) }, desc: "Firewall on"},
			{name: "PendingUpdates", typ: typeNumber, get: func(r any) any {
				d := dev(r)
				if d.UpdatesAt == nil {
					return nil
				}
				return float64(len(d.PendingUpdates))
			}, desc: "OS updates waiting to install (Ordinode Agent)"},
			{name: "FailedComplianceRules", typ: typeNumber, get: func(r any) any {
				d := dev(r)
				if d.AgentCompliance == nil {
					return nil
				}
				return float64(len(d.AgentCompliance.Failed))
			}, desc: "Compliance baseline rules failing (Ordinode Agent, macOS)"},
			{name: "Compliance", typ: typeString, get: func(r any) any { return dev(r).Compliance }, desc: "Intune compliance state (compliant, noncompliant, ingraceperiod…)"},
			{name: "RiskLevel", typ: typeString, get: func(r any) any { return dev(r).RiskLevel }, desc: "critical, high, medium, low or healthy"},
			{name: "RiskScore", typ: typeNumber, get: func(r any) any { return float64(dev(r).RiskScore) }, desc: "0-100"},
			{name: "IssueCount", typ: typeNumber, get: func(r any) any { return float64(len(dev(r).Issues)) }, desc: "Number of open issues"},
			{name: "InMDM", typ: typeBool, get: func(r any) any { return has(dev(r), core.SourceMDM) }, desc: "Enrolled in Ordinode MDM"},
			{name: "MDMStatus", typ: typeString, get: func(r any) any { return string(dev(r).MDMStatus) }, desc: "Ordinode device status: pending, enrolled, unenrolling or unmanaged (agent only)"},
			{name: "InIntune", typ: typeBool, get: func(r any) any { return has(dev(r), core.SourceIntune) }, desc: "Present in Intune"},
			{name: "InJamf", typ: typeBool, get: func(r any) any { return has(dev(r), core.SourceJamf) }, desc: "Present in Jamf"},
			{name: "HasAgent", typ: typeBool, get: func(r any) any { return dev(r).AgentActionable() }, desc: "Ordinode Agent installed (not an unconfirmed serial claim)"},
			{name: "DiscoveredBy", typ: typeList, get: func(r any) any {
				d := dev(r)
				out := []string{}
				for _, k := range sourceOrder {
					if has(d, k) && (k != core.SourceAgent || d.AgentActionable()) { // a claim-joined agent is not "seen by the agent" (criteria "Seen by", source:)
						out = append(out, sourceNames[k])
					}
				}
				return out
			}, desc: "Which systems report the device: Ordinode MDM, Ordinode Agent (not an unconfirmed serial claim), Intune, Jamf, CrowdStrike Falcon", expect: discoveredByAlias},
			{name: "CrowdStrikeHostType", typ: typeString, get: func(r any) any {
				if cs := dev(r).CrowdStrike; cs != nil {
					return cs.ProductType
				}
				return nil
			}, desc: "Falcon host type: Workstation, Server, Domain Controller"},
			{name: "IntuneOSVersion", typ: typeString, get: func(r any) any { return presenceOS(dev(r), core.SourceIntune) }, desc: "OS version Intune reports (e.g. 10.0.26100.7171). AzureActiveDirectoryOSVersion is read as this"},
			{name: "JamfEncrypted", typ: typeBool, get: func(r any) any { return presenceEnc(dev(r), core.SourceJamf) }, desc: "FileVault on, as Jamf reports"},
			{name: "IntuneEncrypted", typ: typeBool, get: func(r any) any { return presenceEnc(dev(r), core.SourceIntune) }, desc: "Disk encrypted, as Intune reports"},
			{name: "IntuneOSRevision", typ: typeNumber, get: func(r any) any { return presenceRevision(dev(r), core.SourceIntune) }, desc: "Windows patch level (UBR) Intune reports: 7171 in 10.0.26100.7171"},
			{name: "CrowdStrikeOSRevision", typ: typeNumber, get: func(r any) any { return presenceRevision(dev(r), core.SourceCrowdStrike) }, desc: "Windows patch level (UBR) CrowdStrike reports"},
			{name: "CrowdStrikeOSVersion", typ: typeString, get: func(r any) any { return presenceOS(dev(r), core.SourceCrowdStrike) }, desc: "OS version the Falcon sensor reports"},
			{name: "JamfOSVersion", typ: typeString, get: func(r any) any { return presenceOS(dev(r), core.SourceJamf) }, desc: "macOS version Jamf reports"},
			{name: "IntuneLastSeenAt", typ: typeDate, get: func(r any) any { return presenceSeen(dev(r), core.SourceIntune) }, desc: "Last Intune sync"},
			{name: "JamfLastSeenAt", typ: typeDate, get: func(r any) any { return presenceSeen(dev(r), core.SourceJamf) }, desc: "Last Jamf check-in"},
			{name: "InCrowdStrike", typ: typeBool, get: func(r any) any { return has(dev(r), core.SourceCrowdStrike) }, desc: "Has a CrowdStrike Falcon host record"},
			{name: "CrowdStrikeReporting", typ: typeBool, get: func(r any) any { return dev(r).CrowdStrikeReporting }, desc: "Falcon sensor seen in the last 7 days"},
			{name: "CrowdStrikeLastSeenAt", typ: typeDate, get: func(r any) any { return presenceSeen(dev(r), core.SourceCrowdStrike) }, desc: "When the Falcon sensor last reported"},
			{name: "CrowdStrikeSensorVersion", typ: typeVersion, get: func(r any) any {
				if cs := dev(r).CrowdStrike; cs != nil {
					return cs.Version
				}
				return nil
			}, desc: "Falcon sensor version"},
			{name: "CrowdStrikeRFM", typ: typeBool, get: func(r any) any {
				if cs := dev(r).CrowdStrike; cs != nil {
					return cs.RFM
				}
				return nil
			}, desc: "Sensor in reduced functionality mode"},
			{name: "CrowdStrikeContained", typ: typeBool, get: func(r any) any {
				if cs := dev(r).CrowdStrike; cs != nil {
					return cs.Contained
				}
				return nil
			}, desc: "Host network-contained"},
			{name: "CrowdStrikeTags", typ: typeString, get: func(r any) any {
				if cs := dev(r).CrowdStrike; cs != nil {
					return strings.Join(cs.Tags, ", ")
				}
				return ""
			}, desc: "Falcon sensor/grouping tags"},
			{name: "OpenCVEs", typ: typeNumber, get: func(r any) any {
				return vulnSummaryInt(dev(r), func(v *core.VulnSummary) int { return v.Total })
			}, desc: "Open CVEs (CrowdStrike Spotlight and the Apple / Microsoft feeds)"},
			{name: "CriticalCVEs", typ: typeNumber, get: func(r any) any {
				return vulnSummaryInt(dev(r), func(v *core.VulnSummary) int { return v.Critical })
			}, desc: "Open critical CVEs"},
			{name: "HighCVEs", typ: typeNumber, get: func(r any) any {
				return vulnSummaryInt(dev(r), func(v *core.VulnSummary) int { return v.High })
			}, desc: "Open high CVEs"},
			{name: "ExploitedCVEs", typ: typeNumber, get: func(r any) any {
				return vulnSummaryInt(dev(r), func(v *core.VulnSummary) int { return v.Exploited })
			}, desc: "CVEs on CISA KEV or actively used"},
			{name: "HighestCVSS", typ: typeNumber, get: func(r any) any {
				d := dev(r)
				if d.VulnSummary == nil || d.VulnSummary.MaxScore == nil {
					return nil
				}
				return *d.VulnSummary.MaxScore
			}, desc: "Highest CVSS base score on the device"},
			{name: "Ownership", typ: typeString, get: func(r any) any { return dev(r).Ownership }, desc: "Intune ownership (company / personal)"},
			{name: "AppCount", typ: typeNumber, get: func(r any) any { return float64(len(dev(r).Apps)) }, desc: "Installed applications"},
		},
		relations: []relationDef{
			{entity: EntityApp, get: func(r any) []any {
				d := dev(r)
				out := make([]any, len(d.Apps))
				for i := range d.Apps {
					out[i] = d.Apps[i]
				}
				return out
			}},
			{entity: EntitySecurityPatch, get: func(r any) []any {
				d := dev(r)
				var out []any
				for _, p := range d.Patches {
					if p.Status == "installed" {
						out = append(out, p)
					}
				}
				for _, kb := range d.ReportedKBs {
					known := false
					for _, p := range d.Patches {
						if p.KB == kb {
							known = true
							break
						}
					}
					if !known {
						out = append(out, core.PatchState{KB: kb, Status: "installed", Method: "reported"})
					}
				}
				return out
			}},
			{entity: EntityMissingPatch, get: func(r any) []any {
				var out []any
				for _, p := range dev(r).Patches {
					if p.Status == "missing" {
						out = append(out, p)
					}
				}
				return out
			}},
			{entity: EntitySoftwareRule, get: func(r any) []any {
				d := dev(r)
				out := make([]any, len(d.Rules))
				for i := range d.Rules {
					out[i] = d.Rules[i]
				}
				return out
			}},
			{entity: EntityVulnerability, get: func(r any) []any {
				d := dev(r)
				out := make([]any, len(d.Vulnerabilities))
				for i := range d.Vulnerabilities {
					out[i] = d.Vulnerabilities[i]
				}
				return out
			}},
			{entity: EntityExtensionAttribute, get: func(r any) []any {
				d := dev(r)
				out := make([]any, len(d.ExtensionAttributes))
				for i := range d.ExtensionAttributes {
					out[i] = d.ExtensionAttributes[i]
				}
				return out
			}},
			{entity: EntityUser, get: func(r any) []any {
				d := dev(r)
				if d.User.Email == "" && d.User.Name == "" {
					return nil
				}
				return []any{userRec{name: d.User.Name, email: d.User.Email, groups: d.UserGroups}}
			}},
			{entity: EntityIssue, get: func(r any) []any {
				d := dev(r)
				out := make([]any, len(d.Issues))
				for i := range d.Issues {
					out[i] = d.Issues[i]
				}
				return out
			}},
		},
	}
	app := func(r any) core.SourceApp { return r.(core.SourceApp) }
	patch := func(r any) core.PatchState { return r.(core.PatchState) }
	vuln := func(r any) core.Vulnerability { return r.(core.Vulnerability) }
	entities = []*entityDef{
		device,
		{name: EntityApp, desc: "An installed application on the device.", fields: []fieldDef{
			{name: "Name", typ: typeString, get: func(r any) any { return app(r).Name }, desc: "Application name"},
			{name: "Version", typ: typeVersion, get: func(r any) any { return app(r).Version }, desc: "Installed version"},
			{name: "Publisher", typ: typeString, get: func(r any) any { return app(r).Publisher }, desc: "Publisher (Windows)"},
			{name: "BundleId", typ: typeString, get: func(r any) any { return app(r).BundleID }, desc: "Bundle identifier (macOS)"},
		}},
		{name: EntitySecurityPatch, desc: "A Windows update (KB) installed on the device: tracked KBs inferred from the build number, plus any KBs reported by the Ordinode Agent or the Intune Remediation script.", fields: []fieldDef{
			{name: "UniquePatchId", typ: typeString, get: func(r any) any { return patch(r).KB }, desc: "KB number, e.g. KB5032190"},
			{name: "Title", typ: typeString, get: func(r any) any { return patch(r).Title }, desc: "Tracked update title"},
			{name: "Method", typ: typeString, get: func(r any) any { return patch(r).Method }, desc: "build (inferred) or reported (exact)"},
		}},
		{name: EntityMissingPatch, desc: "A Windows update the device lacks: tracked KBs (by build number) plus KBs CrowdStrike Spotlight recommends.", fields: []fieldDef{
			{name: "UniquePatchId", typ: typeString, get: func(r any) any { return patch(r).KB }, desc: "KB number"},
			{name: "Title", typ: typeString, get: func(r any) any { return patch(r).Title }, desc: "Tracked update title, or the CVEs it fixes"},
			{name: "Severity", typ: typeString, get: func(r any) any { return patch(r).Severity }, desc: "Tracked update severity, or the highest CVE severity it fixes"},
			{name: "Method", typ: typeString, get: func(r any) any { return patch(r).Method }, desc: "build (tracked update) or spotlight (CrowdStrike)"},
		}},
		{name: EntityVulnerability, desc: "An open vulnerability: found by Ordinode's own scanner (OS CVEs from Apple and Microsoft security data, app CVEs from NIST NVD, plus CISA KEV) or reported by CrowdStrike Spotlight.", fields: []fieldDef{
			{name: "CVE", typ: typeString, get: func(r any) any { return vuln(r).CVE }, desc: "CVE id, e.g. CVE-2025-21298"},
			{name: "Severity", typ: typeString, get: func(r any) any { return vuln(r).Severity }, desc: "critical, high, medium or low"},
			{name: "Score", typ: typeNumber, get: func(r any) any {
				if s := vuln(r).Score; s != nil {
					return *s
				}
				return nil
			}, desc: "CVSS base score"},
			{name: "ExPRT", typ: typeString, get: func(r any) any { return vuln(r).ExPRT }, desc: "CrowdStrike ExPRT.AI rating"},
			{name: "ExploitStatus", typ: typeString, get: func(r any) any { return vuln(r).Exploit }, desc: "Unproven, Available, Easily accessible or Actively used"},
			{name: "KEV", typ: typeBool, get: func(r any) any { return vuln(r).KEV }, desc: "On the CISA Known Exploited Vulnerabilities list"},
			{name: "Product", typ: typeString, get: func(r any) any { return vuln(r).Product }, desc: "Affected product and version"},
			{name: "Remediation", typ: typeString, get: func(r any) any { return strings.Join(vuln(r).Remediation, " | ") }, desc: "Recommended fix"},
			{name: "KB", typ: typeString, get: func(r any) any { return strings.Join(vuln(r).KBs, ", ") }, desc: "KBs that fix it (Windows)"},
			{name: "FirstSeen", typ: typeDate, get: func(r any) any { return timeVal(vuln(r).FirstSeen) }, desc: "When Spotlight first saw it on this device"},
			{name: "Source", typ: typeString, get: func(r any) any {
				// Several values: "Source = ordinode" matches a CVE that
				// CrowdStrike reports too. The feed is one of them, so
				// queries saved when the feeds were the sources
				// ("Source = apple", "Source in microsoft, nvd") keep
				// matching; feed and source names never overlap.
				v := vuln(r)
				list := append([]string(nil), v.Sources...)
				if len(list) == 0 && v.Source != "" {
					list = append(list, v.Source)
				}
				if v.Feed != "" {
					list = append(list, v.Feed)
				}
				return list
			}, desc: "crowdstrike or ordinode (any of them matches); apple, microsoft or nvd also match the feed of an Ordinode finding (older queries)"},
			{name: "Feed", typ: typeString, get: func(r any) any { return vuln(r).Feed }, desc: "Public data of an Ordinode finding: apple, microsoft or nvd"},
			{name: "App", typ: typeString, get: func(r any) any { return vuln(r).App }, desc: "Affected app (Ordinode app findings), e.g. Google Chrome"},
			{name: "FixedIn", typ: typeVersion, get: func(r any) any { return vuln(r).FixedIn }, desc: "OS version or build that fixes it (Apple / Microsoft feeds)"},
		}},
		{name: EntityUser, desc: "The device's primary user (from Intune, Jamf or the Ordinode Agent).", fields: []fieldDef{
			{name: "Name", typ: typeString, get: func(r any) any { return r.(userRec).name }, desc: "Display name"},
			{name: "Email", typ: typeString, get: func(r any) any { return r.(userRec).email }, desc: "Email / user principal name"},
		}, relations: []relationDef{{entity: EntityGroup, get: func(r any) []any {
			u := r.(userRec)
			out := make([]any, len(u.groups))
			for i, g := range u.groups {
				out[i] = groupRec{name: g}
			}
			return out
		}}}},
		{name: EntityGroup, desc: "A Microsoft Entra ID group the user belongs to (directly or nested). Needs Intune connected with group read permission.", fields: []fieldDef{
			{name: "Name", typ: typeString, get: func(r any) any { return r.(groupRec).name }, desc: "Group display name"},
		}},
		{name: EntityExtensionAttribute, desc: "A Jamf Pro extension attribute value on the Mac (e.g. installed Java versions).", fields: []fieldDef{
			{name: "Name", typ: typeString, get: func(r any) any { return r.(core.ExtensionAttribute).Name }, desc: "Extension attribute name as defined in Jamf"},
			{name: "Value", typ: typeString, get: func(r any) any { return r.(core.ExtensionAttribute).Value }, desc: "Reported value (multiple values joined with commas)"},
		}},
		{name: EntitySoftwareRule, desc: "The device's status for each required / prohibited software rule.", fields: []fieldDef{
			{name: "Name", typ: typeString, get: func(r any) any { return r.(core.RuleResult).Name }, desc: "Rule name, e.g. CrowdStrike Falcon"},
			{name: "Status", typ: typeString, get: func(r any) any { return r.(core.RuleResult).Status }, desc: "installed, missing or unknown (no app inventory)"},
			{name: "Mode", typ: typeString, get: func(r any) any { return r.(core.RuleResult).Mode }, desc: "required or prohibited"},
		}},
		{name: EntityIssue, desc: "An open posture issue on the device.", fields: []fieldDef{
			{name: "Id", typ: typeString, get: func(r any) any { return r.(core.PostureIssue).ID }, desc: "Issue id, e.g. not_encrypted, stale, noncompliant"},
			{name: "Title", typ: typeString, get: func(r any) any { return r.(core.PostureIssue).Title }, desc: "Issue title"},
			{name: "Severity", typ: typeString, get: func(r any) any { return r.(core.PostureIssue).Severity }, desc: "critical, high, medium or low"},
		}},
	}
	entityByName = map[string]*entityDef{}
	for _, e := range entities {
		entityByName[e.name] = e
	}
}

// Field names used by Cyclops / CrowdStrike, mapped onto Ordinode fields so
// existing queries can be pasted in unchanged (keys lower-case).
var fieldAliases = map[string]map[string]string{
	"user":  {"entityname": "Name", "displayname": "Name", "upn": "Email", "userprincipalname": "Email", "mail": "Email"},
	"group": {"entityname": "Name", "displayname": "Name", "groupname": "Name"},
	"device": {"crowdstrikefalconhosttype": "CrowdStrikeHostType", "falconhosttype": "CrowdStrikeHostType", "hosttype": "CrowdStrikeHostType",
		"producttype": "CrowdStrikeHostType", "crowdstrikefalconlastseenat": "CrowdStrikeLastSeenAt", "falconlastseenat": "CrowdStrikeLastSeenAt",
		"intunemanageddeviceownertype": "Ownership", "ownertype": "Ownership", "manageddeviceownertype": "Ownership", "discoveredby": "DiscoveredBy",
		"source": "DiscoveredBy", "sources": "DiscoveredBy", "intunelastseenat": "IntuneLastSeenAt", "intunelastsyncdatetime": "IntuneLastSeenAt",
		"jamflastseenat": "JamfLastSeenAt", "jamflastcontacttime": "JamfLastSeenAt", "entityname": "Hostname", "hostname": "Hostname",
		"crowdstrikefalconosdistribution": "OSRelease", "falconspotlightostype": "Platform", "ostype": "Platform", "lastseen": "LastSeenAt",
		"lastseenat": "LastSeenAt", "name": "Hostname", "devicename": "Hostname", "serial": "SerialNumber", "os": "OSName",
		"osdistribution": "OSRelease", "user": "User", "username": "User", "upn": "Email", "falconlastseen": "CrowdStrikeLastSeenAt",
		"crowdstrikelastseen": "CrowdStrikeLastSeenAt", "sensorversion": "CrowdStrikeSensorVersion", "agentversion": "CrowdStrikeSensorVersion",
		"falconsensorversion": "CrowdStrikeSensorVersion", "reducedfunctionalitymode": "CrowdStrikeRFM",
		"azureactivedirectoryosversion": "IntuneOSVersion", "entraosversion": "IntuneOSVersion", "aadosversion": "IntuneOSVersion",
		"intuneosversion": "IntuneOSVersion", "falconosversion": "CrowdStrikeOSVersion", "crowdstrikefalconosversion": "CrowdStrikeOSVersion",
		"jamfosversion": "JamfOSVersion"},
	"vulnerability": {"id": "CVE", "cveid": "CVE", "severity": "Severity", "cvss": "Score", "basescore": "Score", "exprtrating": "ExPRT",
		"product": "Product", "cisakev": "KEV", "iskev": "KEV"},
	"securitypatch": {"kb": "UniquePatchId", "patchid": "UniquePatchId", "id": "UniquePatchId"},
	"missingpatch":  {"kb": "UniquePatchId", "patchid": "UniquePatchId", "id": "UniquePatchId"},
	"app": {"application": "Name", "displayname": "Name", "entityname": "Name", "softwarename": "Name", "productname": "Name",
		"bundleidentifier": "BundleId", "vendor": "Publisher", "manufacturer": "Publisher", "softwareversion": "Version"},
	"softwarerule": {"rule": "Name", "state": "Status"},
}

var entityAliases = map[string]string{
	"user": "User", "users": "User", "group": "Group", "groups": "Group", "extensionattribute": "ExtensionAttribute", "ea": "ExtensionAttribute",
	"vulnerability": "Vulnerability", "vulnerabilities": "Vulnerability", "vuln": "Vulnerability", "cve": "Vulnerability",
	"device": "Device", "devices": "Device", "app": "App", "apps": "App", "application": "App", "software": "App",
	"securitypatch": "SecurityPatch", "patch": "SecurityPatch", "patches": "SecurityPatch", "missingpatch": "MissingPatch",
	"softwarerule": "SoftwareRule", "rule": "SoftwareRule", "issue": "Issue", "issues": "Issue",
}

func entityNames() string {
	names := make([]string, len(entities))
	for i, e := range entities {
		names[i] = e.name
	}
	return strings.Join(names, ", ")
}

func resolveEntity(name string, pos int) (*entityDef, error) {
	canon, ok := entityAliases[strings.ToLower(name)]
	if !ok {
		return nil, &Error{Msg: `Unknown entity "` + name + `". Use one of: ` + entityNames(), Position: pos}
	}
	return entityByName[canon], nil
}

func resolveField(e *entityDef, name string, pos int) (*fieldDef, error) {
	for i := range e.fields {
		if strings.EqualFold(e.fields[i].name, name) {
			return &e.fields[i], nil
		}
	}
	if alias, ok := fieldAliases[strings.ToLower(e.name)][strings.ToLower(name)]; ok {
		return e.field(alias), nil
	}
	return nil, &Error{Msg: `Unknown field "` + name + `" on ` + e.name + `. Available: ` + e.fieldNames(), Position: pos}
}
