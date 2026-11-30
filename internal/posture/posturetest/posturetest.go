// Package posturetest holds deterministic fixtures for posture, patching and
// API tests: a port of PatchOps' sample fleet generator
// (services/control-plane/src/integrations/sample-fleet.mjs) that returns
// SourceRecords for every source. It is for tests and local demos only and
// is never wired into the server (Ordinode shows no sample data).
//
// OWNER: module M1 "feeds+posture". Imports allowed: standard library,
// internal/core. May be imported by any *_test.go file.
package posturetest

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// mulberry32, as PatchOps' seededRandom.
func seededRandom(seed uint32) func() float64 {
	state := seed
	return func() float64 {
		state += 0x6d2b79f5
		v := state
		v = (v ^ (v >> 15)) * (v | 1)
		v ^= v + (v^(v>>7))*(v|61)
		return float64(v^(v>>14)) / 4294967296
	}
}

var people = []string{
	"Avery Brooks", "Jordan Lee", "Priya Natarajan", "Marcus Hill", "Sofia Alvarez", "Liam O'Connor", "Hana Kim", "Diego Ramos",
	"Chloe Martin", "Noah Patel", "Emma Schultz", "Ethan Wright", "Isabella Rossi", "Lucas Silva", "Mia Johansson", "Oliver Grant",
	"Zara Ahmed", "Caleb Turner", "Nina Petrova", "Samuel Okafor", "Grace Liu", "Henry Adams", "Leah Cohen", "Mateo Garcia",
	"Ava Thompson", "Ryan Murphy", "Elena Popescu", "Daniel Park", "Maya Singh", "Owen Fischer", "Julia Novak", "Aaron Mensah",
	"Ivy Chen", "Felix Wagner", "Layla Haddad", "Tyler Brooks", "Camila Torres", "Victor Dubois", "Ruby Evans", "Kai Nakamura",
	"Sara Lindqvist", "Ben Carter", "Amara Nwosu", "Leo Moretti", "Hannah Weiss", "Omar Farouk", "Clara Jensen", "Nathan Cole",
	"Yuki Tanaka", "Paige Reynolds", "Rafael Costa", "Tessa Byrne", "Arjun Mehta", "Lily Foster", "Jonas Berg", "Eva Horvat",
	"Miles Bennett", "Nora Quinn", "Theo Laurent", "Alina Kowalski", "Ian Douglas", "Bianca Ferreira", "Gavin Shaw", "Selin Kaya",
	"Hugo Martins", "Stella Price", "Kofi Asante", "Freya Holm", "Dylan Ross", "Mei Wong", "Adrian Vega", "Quinn Harper",
	"Elsa Lund", "Rohan Das", "Vera Ivanova", "Cole Jenkins", "Ines Duarte", "Max Becker", "Lina Saleh", "Pablo Ortiz",
}

var macModels = []string{"MacBook Pro (14-inch, M3)", "MacBook Pro (16-inch, M4 Pro)", "MacBook Air (13-inch, M2)", "MacBook Air (15-inch, M3)", "Mac mini (M4)", "MacBook Pro (13-inch, 2020, Intel)"}
var winModels = [][2]string{{"Dell", "Latitude 7450"}, {"Lenovo", "ThinkPad T14 Gen 5"}, {"HP", "EliteBook 840 G11"}, {"Microsoft", "Surface Laptop 6"}, {"Dell", "OptiPlex 7020"}}

type osEntry struct {
	version, build string
	weight         float64
}

var macOS = []osEntry{{"26.1", "25B78", 22}, {"26.0.1", "25A362", 9}, {"15.7.2", "24G325", 7}, {"14.8.2", "23J126", 3}, {"13.7.8", "22H730", 2}}
var winOS = []osEntry{{"10.0.26100.7171", "", 20}, {"10.0.26100.6899", "", 8}, {"10.0.22631.6199", "", 5}, {"10.0.19045.6456", "", 3}}

type appDef struct {
	name, bundle, publisher string
	versions                []string
}

var macApps = []appDef{
	{"Google Chrome", "com.google.Chrome", "Google", []string{"142.0.7444.135", "142.0.7444.60", "141.0.7390.123", "138.0.7204.184"}},
	{"Slack", "com.tinyspeck.slackmacgap", "Slack Technologies", []string{"4.47.59", "4.46.101", "4.43.51"}},
	{"zoom.us", "us.zoom.xos", "Zoom", []string{"6.6.6", "6.6.2", "6.4.10", "6.1.11"}},
	{"Microsoft Teams", "com.microsoft.teams2", "Microsoft", []string{"25290.205.4069", "25275.2601.4002", "25212.2202.3801"}},
	{"Microsoft Word", "com.microsoft.Word", "Microsoft", []string{"16.103", "16.102", "16.99"}},
	{"Adobe Acrobat Reader", "com.adobe.Reader", "Adobe", []string{"25.001.20844", "25.001.20693", "24.005.20421"}},
	{"Firefox", "org.mozilla.firefox", "Mozilla", []string{"145.0", "144.0.2", "140.4.0"}},
	{"1Password", "com.1password.1password", "AgileBits", []string{"8.11.16", "8.11.14", "8.10.80"}},
	{"Visual Studio Code", "com.microsoft.VSCode", "Microsoft", []string{"1.106.2", "1.105.1", "1.101.2"}},
	{"Docker", "com.docker.docker", "Docker", []string{"4.51.0", "4.49.0", "4.42.1"}},
}

var winApps = []appDef{
	{"Google Chrome", "", "Google LLC", []string{"142.0.7444.135", "142.0.7444.60", "141.0.7390.123", "138.0.7204.184"}},
	{"Microsoft Edge", "", "Microsoft Corporation", []string{"142.0.3595.80", "142.0.3595.53", "141.0.3537.99"}},
	{"Zoom Workplace (64-bit)", "", "Zoom Communications, Inc.", []string{"6.6.6", "6.6.2", "6.4.10", "6.1.11"}},
	{"Microsoft Teams", "", "Microsoft Corporation", []string{"25290.205.4069", "25275.2601.4002", "25212.2202.3801"}},
	{"Microsoft 365 Apps for enterprise", "", "Microsoft Corporation", []string{"16.0.19328.20190", "16.0.19231.20216", "16.0.18925.20184"}},
	{"Adobe Acrobat Reader", "", "Adobe", []string{"25.001.20844", "25.001.20693", "24.005.20421"}},
	{"Slack", "", "Slack Technologies", []string{"4.47.59", "4.46.101", "4.43.51"}},
	{"Java 8 Update 471", "", "Oracle Corporation", []string{"8.0.4710.9", "8.0.4510.10"}},
	{"7-Zip 25.01 (x64)", "", "Igor Pavlov", []string{"25.01", "24.09", "23.01"}},
	{"Cisco Secure Client", "", "Cisco Systems, Inc.", []string{"5.1.12.146", "5.1.10.233", "5.0.05040"}},
}

type agentDef struct {
	name, bundle, publisher, version string
	rate                             float64
}

var macAgents = []agentDef{{"Falcon", "com.crowdstrike.falcon.App", "CrowdStrike", "7.30.20103", 0.96}, {"PrivilegeManagement", "com.beyondtrust.privilegemanagement", "BeyondTrust", "25.6.1", 0.93},
	{"Okta Verify", "com.okta.mobile.auth-service-extension", "Okta", "9.52.0", 0.9}, {"Nessus Agent", "com.tenablesecurity.nessus.agent", "Tenable", "11.0.1", 0.22},
	{"CyberArk EPM", "com.cyberark.CyberArkEPM", "CyberArk", "25.9.0", 0.12}, {"Forcepoint DLP Endpoint", "com.forcepoint.dlp.endpoint", "Forcepoint", "30.9.750", 0.8}}
var winAgents = []agentDef{{"CrowdStrike Windows Sensor", "", "CrowdStrike, Inc.", "7.30.20105.0", 0.97}, {"BeyondTrust Privilege Management for Windows", "", "BeyondTrust Corporation", "25.6.214.0", 0.92},
	{"Okta Verify", "", "Okta, Inc.", "6.6.1.0", 0.84}, {"Nessus Agent (x64)", "", "Tenable, Inc.", "11.0.1.20015", 0.3},
	{"CyberArk Endpoint Privilege Manager Agent", "", "CyberArk", "25.9.0.1120", 0.18}, {"Forcepoint Agent 30.9.750", "", "Forcepoint", "30.9.750", 0.7},
	{"Forcepoint Agent 29.4.12", "", "Forcepoint", "29.4.12", 0.12}}

// SampleTrackedPatches returns the sample tracked KBs (with build numbers).
func SampleTrackedPatches() []core.TrackedPatch {
	return []core.TrackedPatch{
		{KB: "KB5099701", Title: "Sample: November cumulative update (24H2 / 25H2)", Builds: []string{"26100.7171", "26200.7171"}, Severity: "high"},
		{KB: "KB5099702", Title: "Sample: November cumulative update (23H2)", Builds: []string{"22631.6200"}, Severity: "high"},
	}
}

type sampleCVE struct {
	cve, severity  string
	score          float64
	exprt, exploit string
	kev            bool
	product        string
	remediation    string
	kbs            []string
	windows, mac   bool
	rate           float64
}

var sampleCVEs = []sampleCVE{
	{"CVE-2099-0001", "critical", 9.8, "critical", "Actively used", true, "Sample Browser 141", "Update Sample Browser to 142", nil, true, true, 0.12},
	{"CVE-2099-0002", "critical", 9.1, "high", "Available", false, "Windows 11 24H2", "Install KB5099701", []string{"KB5099701"}, true, false, 0.25},
	{"CVE-2099-0003", "high", 8.1, "medium", "Unproven", false, "Sample PDF Reader 24", "Update Sample PDF Reader", nil, true, true, 0.3},
	{"CVE-2099-0004", "high", 7.5, "high", "Easily accessible", false, "macOS 26.0.1", "Update macOS to 26.1", nil, false, true, 0.28},
	{"CVE-2099-0005", "medium", 5.4, "low", "Unproven", false, "Sample Chat 4.43", "Update Sample Chat", nil, true, true, 0.35},
	{"CVE-2099-0006", "low", 3.3, "low", "Unproven", false, "Sample Zip 23", "Update Sample Zip", nil, true, false, 0.2},
}

func hoursAgo(now time.Time, h float64) *time.Time {
	t := now.Add(-time.Duration(h * float64(time.Hour))).UTC()
	return &t
}

func bp(b bool) *bool { return &b }

func weighted(random func() float64, entries []osEntry) osEntry {
	total := 0.0
	for _, e := range entries {
		total += e.weight
	}
	roll := random() * total
	for _, e := range entries {
		roll -= e.weight
		if roll <= 0 {
			return e
		}
	}
	return entries[len(entries)-1]
}

func pickVersion(random func() float64, versions []string) string {
	if random() < 0.86 {
		return versions[0]
	}
	return versions[1+int(math.Floor(random()*float64(len(versions)-1)))]
}

func padStart(s string, n int, pad string) string {
	for len(s) < n {
		s = pad + s
	}
	return s
}

var reNonEmail = regexp.MustCompile(`[^a-z.]`)
var reNonHost = regexp.MustCompile(`[^A-Z0-9-]`)

func sampleFalcon(base core.SourceRecord, index int, lastSeen *time.Time, now time.Time, random func() float64) core.SourceRecord {
	stale := index%13 == 5
	platformKey := base.Platform == "windows"
	r := base
	r.Source, r.SourceID = core.SourceCrowdStrike, "cs-"+strconv.Itoa(index)
	r.OSApproximate = true
	r.Managed, r.Compliance, r.Encrypted, r.Security, r.Ownership = bp(true), "unknown", nil, core.SourceSecurity{}, ""
	r.AppsCollected, r.Apps = false, nil
	r.VulnerabilitiesCollected = true
	r.Vulnerabilities = []core.Vulnerability{}
	for _, c := range sampleCVEs {
		applies := c.mac
		if platformKey {
			applies = c.windows
		}
		if applies && random() < c.rate {
			score := c.score
			kbs := append([]string{}, c.kbs...)
			r.Vulnerabilities = append(r.Vulnerabilities, core.Vulnerability{CVE: c.cve, Source: "crowdstrike", Severity: c.severity, Score: &score,
				ExPRT: c.exprt, Exploit: c.exploit, KEV: c.kev, Product: c.product, Status: "open", Remediation: []string{c.remediation}, KBs: kbs,
				Description: "Sample vulnerability used to demonstrate the dashboard.", FirstSeen: hoursAgo(now, 24*(3+random()*40))})
		}
	}
	if stale {
		r.LastCheckIn = hoursAgo(now, 24*(9+random()*20))
	} else {
		t := lastSeen.Add(time.Hour)
		if t.After(now) {
			t = now
		}
		r.LastCheckIn = &t
	}
	platformName := "Mac"
	if platformKey {
		platformName = "Windows"
	}
	r.Raw, _ = json.Marshal(map[string]any{"device_id": r.SourceID, "hostname": base.Hostname, "serial_number": base.SerialNumber, "platform_name": platformName,
		"os_version": base.OS.Name, "agent_version": "7.30.20103", "product_type_desc": "Workstation", "status": "normal",
		"reduced_functionality_mode": "no", "note": "Sample record."})
	version := "7.28.19708"
	if random() < 0.8 {
		version = "7.30.20103"
	}
	status := "normal"
	if index == 111 {
		status = "contained"
	}
	r.Sensor = &core.SensorInfo{Version: version, RFM: index%29 == 7, Status: status, Contained: index == 111, ProductType: "Workstation"}
	return r
}

// SampleDeviceIDs maps the sample mdm/agent records ("<source>:<source_id>")
// to their Ordinode Device.ID (for posture.Merge / posture.Input.DeviceIDs).
func SampleDeviceIDs(records []core.SourceRecord) map[string]string {
	out := map[string]string{}
	for _, r := range records {
		switch r.Source {
		case core.SourceMDM:
			out["mdm:"+r.SourceID] = r.SourceID
		case core.SourceAgent:
			out["agent:"+r.SourceID] = "dev_sample_" + strings.TrimPrefix(r.SourceID, "agt_sample_")
		}
	}
	return out
}

// SampleFleet returns a deterministic fleet of about 80 devices (Intune,
// Jamf, CrowdStrike, Ordinode MDM and agent records, ~70% correlated by
// serial) relative to now. Same now -> same records.
func SampleFleet(now time.Time) []core.SourceRecord {
	now = now.UTC()
	random := seededRandom(4242)
	var records []core.SourceRecord
	checkInHours := func() float64 {
		roll := random()
		switch {
		case roll < 0.78:
			return random() * 20
		case roll < 0.9:
			return 24 + random()*24*9
		case roll < 0.96:
			return 24 * (15 + random()*15)
		}
		return 24 * (35 + random()*40)
	}
	email := func(person string) string {
		parts := strings.SplitN(person, " ", 2)
		return reNonEmail.ReplaceAllString(strings.ToLower(parts[0]+"."+parts[1]), "") + "@example.com"
	}
	for index := 0; index < 44; index++ {
		person := people[index]
		parts := strings.SplitN(person, " ", 2)
		first, last := parts[0], parts[1]
		serial := ("C02" + padStart(strings.ToUpper(strconv.FormatInt(int64(index*7919+104729), 36)), 6, "X") + "MD6T")[:12]
		hostname := reNonHost.ReplaceAllString("MAC-"+strings.ToUpper(first)+last[:1], "")
		osv := weighted(random, macOS)
		model := macModels[int(math.Floor(random()*float64(len(macModels))))]
		var apps []core.SourceApp
		for _, a := range macApps {
			if random() < 0.72 {
				apps = append(apps, core.SourceApp{Name: a.name, Version: pickVersion(random, a.versions), Publisher: a.publisher, BundleID: a.bundle})
			}
		}
		for _, a := range macAgents {
			if random() < a.rate {
				apps = append(apps, core.SourceApp{Name: a.name, Version: a.version, Publisher: a.publisher, BundleID: a.bundle})
			}
		}
		encrypted := random() > 0.07
		lastSeen := hoursAgo(now, checkInHours())
		security := core.SourceSecurity{SIP: bp(random() > 0.04), Gatekeeper: bp(random() > 0.06), Firewall: bp(random() > 0.22)}
		inJamf := index != 41 && index != 43
		inIntune := index%3 != 2 || !inJamf
		hasAgent := index%4 == 0
		// The agent correlates only through the MDM device it is linked to
		// (posture.Merge), so sample agents run on MDM-enrolled Macs.
		inMDM := index%5 == 1 || hasAgent
		base := core.SourceRecord{Hostname: hostname, SerialNumber: serial, Platform: "macos", Model: model, Manufacturer: "Apple",
			OS: core.SourceOS{Name: "macOS", Version: osv.version, Build: osv.build}, User: core.SourceUser{Name: person, Email: email(person)}}
		if inJamf {
			r := base
			r.Source, r.SourceID, r.LastCheckIn = core.SourceJamf, strconv.Itoa(1000+index), lastSeen
			r.EnrolledAt = hoursAgo(now, 24*(60+random()*600))
			r.Managed, r.Compliance, r.Encrypted, r.Security = bp(index != 17), "unknown", bp(encrypted), security
			r.AppsCollected, r.Apps = true, append([]core.SourceApp(nil), apps...)
			records = append(records, r)
		}
		if inIntune {
			compliant := encrypted && *security.Firewall && random() > 0.1
			compliance := "noncompliant"
			if compliant {
				compliance = "compliant"
			} else if random() < 0.3 {
				compliance = "ingraceperiod"
			}
			r := base
			r.Source, r.SourceID = core.SourceIntune, "mac-"+strconv.Itoa(index)
			r.LastCheckIn = hoursAgo(now, math.Max(0, now.Sub(*lastSeen).Hours()+random()*6))
			r.Managed, r.Compliance, r.Encrypted = bp(true), compliance, bp(encrypted)
			r.Security, r.Ownership = core.SourceSecurity{Jailbroken: bp(false)}, "company"
			records = append(records, r)
		}
		if hasAgent {
			r := base
			r.Source, r.SourceID = core.SourceAgent, "agt_sample_"+strconv.Itoa(index)
			r.LastCheckIn = hoursAgo(now, random()*2)
			r.Managed, r.Compliance = bp(true), "unknown"
			r.AppsCollected, r.Apps = true, append([]core.SourceApp(nil), apps...)
			records = append(records, r)
		}
		if inMDM {
			r := base
			r.Source, r.SourceID = core.SourceMDM, "dev_sample_"+strconv.Itoa(index)
			r.LastCheckIn = hoursAgo(now, 3)
			r.Managed, r.Compliance, r.Encrypted = bp(true), "unknown", bp(encrypted)
			r.Security = core.SourceSecurity{SIP: security.SIP, Firewall: security.Firewall}
			r.Raw, _ = json.Marshal(map[string]any{"id": r.SourceID, "status": "enrolled", "platform": "macos"})
			records = append(records, r)
		}
		for _, a := range apps {
			if a.Name == "Falcon" {
				records = append(records, sampleFalcon(base, index, lastSeen, now, random))
				break
			}
		}
	}
	for index := 0; index < 36; index++ {
		person := people[44+index]
		last := strings.SplitN(person, " ", 2)[1]
		m := winModels[int(math.Floor(random()*float64(len(winModels))))]
		serial := strings.ToUpper(m[0][:2]) + padStart(strings.ToUpper(strconv.FormatInt(int64(index*6151+92821), 36)), 7, "0")
		hostname := "WIN-" + strconv.Itoa(1000+index*37) + last[:1]
		osv := weighted(random, winOS)
		build, _ := strconv.Atoi(strings.Split(osv.version, ".")[2])
		var apps []core.SourceApp
		for _, a := range winApps {
			if random() < 0.7 {
				apps = append(apps, core.SourceApp{Name: a.name, Version: pickVersion(random, a.versions), Publisher: a.publisher})
			}
		}
		for _, a := range winAgents {
			if random() < a.rate {
				apps = append(apps, core.SourceApp{Name: a.name, Version: a.version, Publisher: a.publisher})
			}
		}
		ubr, _ := strconv.Atoi(strings.Split(osv.version, ".")[3])
		var reported []string
		var reportedAt *time.Time
		if index%3 == 0 {
			kb := "KB5094001"
			switch {
			case ubr >= 7171:
				kb = "KB5099701"
			case ubr >= 6899:
				kb = "KB5099601"
			}
			reported = []string{kb, "KB5098950", "KB5097800"}
			reportedAt = hoursAgo(now, 6+random()*30)
		}
		encrypted := random() > 0.06
		lastSeen := hoursAgo(now, checkInHours())
		inIntune := index != 33 && index != 35
		hasAgent := index%4 == 1 || !inIntune
		inMDM := index%6 == 2 || hasAgent
		osName := "Windows 10"
		if build >= 22000 {
			osName = "Windows 11"
		}
		base := core.SourceRecord{Hostname: hostname, SerialNumber: serial, Platform: "windows", Model: m[1], Manufacturer: m[0],
			OS: core.SourceOS{Name: osName, Version: osv.version}, User: core.SourceUser{Name: person, Email: email(person)}}
		if inIntune {
			compliant := encrypted && build >= 22000 && random() > 0.12
			compliance := "noncompliant"
			if compliant {
				compliance = "compliant"
			} else if random() < 0.25 {
				compliance = "ingraceperiod"
			}
			r := base
			r.Source, r.SourceID, r.LastCheckIn = core.SourceIntune, "win-"+strconv.Itoa(index), lastSeen
			r.EnrolledAt = hoursAgo(now, 24*(30+random()*500))
			r.Managed, r.Compliance, r.Encrypted = bp(true), compliance, bp(encrypted)
			r.Security = core.SourceSecurity{Jailbroken: bp(false)}
			r.Ownership = "company"
			if index == 20 {
				r.Ownership = "personal"
			}
			r.AppsCollected, r.Apps = true, append([]core.SourceApp(nil), apps...)
			if reported != nil {
				r.KBsCollected, r.ReportedKBs, r.ReportedKBsAt = true, reported, reportedAt
			}
			records = append(records, r)
		}
		for _, a := range apps {
			if a.Name == "CrowdStrike Windows Sensor" {
				records = append(records, sampleFalcon(base, 100+index, lastSeen, now, random))
				break
			}
		}
		if hasAgent {
			r := base
			r.Source, r.SourceID = core.SourceAgent, "agt_sample_w"+strconv.Itoa(index)
			r.LastCheckIn = hoursAgo(now, random()*3)
			r.Managed, r.Compliance = bp(true), "unknown"
			if !inIntune {
				r.Encrypted = bp(random() > 0.5)
			}
			r.AppsCollected, r.Apps = true, append([]core.SourceApp(nil), apps...)
			records = append(records, r)
		}
		if inMDM {
			r := base
			r.Source, r.SourceID = core.SourceMDM, "dev_sample_w"+strconv.Itoa(index)
			r.LastCheckIn = hoursAgo(now, 2)
			r.Managed, r.Compliance, r.Encrypted = bp(true), "unknown", bp(encrypted)
			r.Raw, _ = json.Marshal(map[string]any{"id": r.SourceID, "status": "enrolled", "platform": "windows"})
			records = append(records, r)
		}
	}
	return records
}
