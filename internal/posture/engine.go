package posture

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Pure engine (no I/O). Exported so internal/patching tests and the
// posturetest fixtures can build snapshots without a store.

const day = 24 * time.Hour

var severityOrder = []string{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo}

// Field precedence per platform (first non-empty wins).
var sourcePriority = map[string][]core.SourceKind{
	"macos":   {core.SourceMDM, core.SourceJamf, core.SourceAgent, core.SourceIntune, core.SourceCrowdStrike},
	"windows": {core.SourceIntune, core.SourceMDM, core.SourceAgent, core.SourceCrowdStrike, core.SourceJamf},
}
var defaultPriority = []core.SourceKind{core.SourceIntune, core.SourceJamf, core.SourceMDM, core.SourceAgent, core.SourceCrowdStrike}

// Where installed-app inventory is taken from, best first.
var appPriority = map[string][]core.SourceKind{
	"macos":   {core.SourceAgent, core.SourceMDM, core.SourceJamf, core.SourceCrowdStrike, core.SourceIntune},
	"windows": {core.SourceAgent, core.SourceCrowdStrike, core.SourceIntune, core.SourceMDM, core.SourceJamf},
}

// Apps that are frequently targeted or handle untrusted content.
var watchlist = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range []string{`chrome`, `firefox`, `edge`, `safari`, `brave`, `zoom`, `slack`, `teams`, `webex`, `acrobat`, `adobe reader`,
		`java\b|jre|jdk`, `microsoft 365|office|word|excel|powerpoint|outlook`, `1password|lastpass|bitwarden`,
		`anyconnect|secure client|globalprotect|forticlient`, `citrix|workspace app`, `docker`, `visual studio code|vscode`,
		`7-zip|winrar`, `notepad\+\+`, `vlc`, `putty`, `node\.?js`, `python`} {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}()

func isWatchlisted(key string) bool {
	for _, re := range watchlist {
		if re.MatchString(key) {
			return true
		}
	}
	return false
}

func severityIndex(s string) int {
	for i, v := range severityOrder {
		if v == s {
			return i
		}
	}
	return len(severityOrder)
}

func maxSeverity(list []string) string {
	best := ""
	for _, s := range list {
		if severityIndex(s) < len(severityOrder) && (best == "" || severityIndex(s) < severityIndex(best)) {
			best = s
		}
	}
	return best
}

func pct(part, whole int) *float64 {
	if whole == 0 {
		return nil
	}
	v := math.Round(float64(part)/float64(whole)*1000) / 10
	return &v
}

func majorOf(version string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(strings.Split(version, ".")[0]))
	return n
}

func versionPart(version string, i int) int {
	p := strings.Split(version, ".")
	if i >= len(p) {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(p[i]))
	return n
}

func windowsBuild(v string) int { return versionPart(v, 2) }
func windowsUBR(v string) int   { return versionPart(v, 3) }

func newest(values []string) string {
	best := ""
	for _, v := range values {
		if v != "" && (best == "" || core.CompareVersions(v, best) > 0) {
			best = v
		}
	}
	return best
}

// ---------------------------------------------------------------------------
// Ordinode MDM and agent records

// mdmRaw is the raw record of an Ordinode MDM device (shown in the device
// panel; Merge reads the status from it).
type mdmRaw struct {
	ID           string            `json:"id"`
	Identifier   string            `json:"identifier"`
	Status       core.DeviceStatus `json:"status"`
	Platform     core.Platform     `json:"platform"`
	SerialNumber string            `json:"serial_number"`
	DeviceName   string            `json:"device_name"`
	Model        string            `json:"model"`
	OSVersion    string            `json:"os_version"`
	EnrolledAt   *time.Time        `json:"enrolled_at,omitempty"`
	LastSeenAt   *time.Time        `json:"last_seen_at,omitempty"`
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// appVersion is the version of an MDM/agent app: ShortVersion when set,
// else Version (the same rule as internal/patching).
func appVersion(a core.InstalledApp) string { return firstNonEmpty(a.ShortVersion, a.Version) }

func convertApps(apps []core.InstalledApp) []core.SourceApp {
	out := make([]core.SourceApp, 0, len(apps))
	for _, a := range apps {
		if strings.TrimSpace(a.Name) == "" {
			continue
		}
		out = append(out, core.SourceApp{Name: a.Name, Version: appVersion(a), Publisher: a.Publisher, BundleID: a.Identifier, InstallSource: a.InstallSource})
	}
	return out
}

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func boolp(b bool) *bool { return &b }

// reModelIdentifier matches an Apple model identifier ("Mac14,2",
// "MacBookPro18,3").
var reModelIdentifier = regexp.MustCompile(`^[A-Za-z]+\d+,\d+$`)

// modelIdentifier is the Apple model identifier of an Ordinode MDM device
// (DeviceInformation ProductName, else Model when it is one), "" if none.
func modelIdentifier(d core.Device) string {
	if d.Apple != nil && reModelIdentifier.MatchString(d.Apple.ProductName) {
		return d.Apple.ProductName
	}
	if reModelIdentifier.MatchString(d.Model) {
		return d.Model
	}
	return ""
}

// osSourceKind: the source of the OS version a merged device shows ("" when
// no record reports one).
func osSourceKind(r *core.SourceRecord) core.SourceKind {
	if r == nil || r.OS.Version == "" {
		return ""
	}
	return r.Source
}

// MDMRecords converts Ordinode MDM devices and their inventory snapshots
// (newest first, any sources) into SourceRecords with Source core.SourceMDM.
// Devices with status unenrolled or unmanaged produce no record.
func MDMRecords(devices []core.Device, inventory map[string][]core.InventorySnapshot) []core.SourceRecord {
	out := make([]core.SourceRecord, 0, len(devices))
	for _, d := range devices {
		if d.Status == core.DeviceStatusUnenrolled || d.Status == core.DeviceStatusUnmanaged {
			continue
		}
		var snaps []core.InventorySnapshot
		for _, s := range inventory[d.ID] {
			if s.Source != core.InventorySourceAgent {
				snaps = append(snaps, s)
			}
		}
		pick := func(f func(s *core.InventorySnapshot) string) string {
			for i := range snaps {
				if v := strings.TrimSpace(f(&snaps[i])); v != "" {
					return v
				}
			}
			return ""
		}
		pickBool := func(f func(s *core.InventorySnapshot) *bool) *bool {
			for i := range snaps {
				if v := f(&snaps[i]); v != nil {
					b := *v
					return &b
				}
			}
			return nil
		}
		platform := string(d.Platform)
		osName := pick(func(s *core.InventorySnapshot) string { return s.OSName })
		manufacturer := pick(func(s *core.InventorySnapshot) string { return s.Manufacturer })
		switch {
		case osName == "" && d.Platform == core.PlatformMacOS:
			osName = "macOS"
		case osName == "" && d.Platform == core.PlatformWindows:
			osName = "Windows"
		}
		if manufacturer == "" && d.Platform == core.PlatformMacOS {
			manufacturer = "Apple"
		}
		r := core.SourceRecord{
			Source: core.SourceMDM, SourceID: d.ID, Platform: platform,
			Hostname:     firstNonEmpty(d.DeviceName, pick(func(s *core.InventorySnapshot) string { return s.DeviceName })),
			SerialNumber: firstNonEmpty(d.SerialNumber, pick(func(s *core.InventorySnapshot) string { return s.SerialNumber })),
			Model: firstNonEmpty(pick(func(s *core.InventorySnapshot) string { return s.ModelName }), d.Model,
				pick(func(s *core.InventorySnapshot) string { return s.Model })),
			ModelIdentifier: modelIdentifier(d),
			Manufacturer:    manufacturer,
			OS: core.SourceOS{Name: osName, Version: firstNonEmpty(pick(func(s *core.InventorySnapshot) string { return s.OSVersion }), d.OSVersion),
				Build: pick(func(s *core.InventorySnapshot) string { return s.BuildVersion })},
			LastCheckIn: copyTime(d.LastSeenAt), EnrolledAt: copyTime(d.EnrolledAt),
			Managed:    boolp(d.Status == core.DeviceStatusEnrolled),
			Compliance: "unknown",
			Encrypted: pickBool(func(s *core.InventorySnapshot) *bool {
				if s.DiskEncryptionEnabled != nil {
					return s.DiskEncryptionEnabled
				}
				return s.FileVaultEnabled
			}),
			Security: core.SourceSecurity{
				Firewall: pickBool(func(s *core.InventorySnapshot) *bool { return s.FirewallEnabled }),
				SIP:      pickBool(func(s *core.InventorySnapshot) *bool { return s.SystemIntegrityProtectionEnabled }),
			},
		}
		for i := range snaps {
			if snaps[i].Source == core.CommandInstalledApplicationList || len(snaps[i].InstalledApps) > 0 {
				r.AppsCollected = true
				r.Apps = convertApps(snaps[i].InstalledApps)
				break
			}
		}
		r.Raw, _ = json.Marshal(mdmRaw{ID: d.ID, Identifier: d.Identifier, Status: d.Status, Platform: d.Platform, SerialNumber: d.SerialNumber,
			DeviceName: d.DeviceName, Model: d.Model, OSVersion: d.OSVersion, EnrolledAt: d.EnrolledAt, LastSeenAt: d.LastSeenAt})
		out = append(out, r)
	}
	return out
}

// AgentRecords converts active agents into SourceRecords with Source
// core.SourceAgent; inventory maps Device.ID to the newest
// InventorySourceAgent snapshot of that device.
func AgentRecords(agents []core.Agent, inventory map[string]*core.InventorySnapshot) []core.SourceRecord {
	out := make([]core.SourceRecord, 0, len(agents))
	for _, a := range agents {
		if a.Status != core.AgentStatusActive {
			continue
		}
		snap := inventory[a.DeviceID]
		if snap != nil && snap.Extra["agent_id"] != "" && snap.Extra["agent_id"] != a.ID {
			snap = nil // written by another (earlier) agent of the device
		}
		hasInv := snap != nil
		if snap == nil {
			snap = &core.InventorySnapshot{}
		}
		h := a.Health
		manufacturer := snap.Manufacturer
		if a.Platform == core.PlatformMacOS {
			manufacturer = "Apple"
		}
		r := core.SourceRecord{
			Source: core.SourceAgent, SourceID: a.ID, Platform: string(a.Platform),
			Hostname:     firstNonEmpty(a.Hostname, snap.DeviceName),
			SerialNumber: firstNonEmpty(a.SerialNumber, snap.SerialNumber),
			Model:        firstNonEmpty(h.Model, snap.Model),
			Manufacturer: manufacturer,
			Architecture: firstNonEmpty(h.Architecture, snap.Extra["architecture"]),
			OS:           core.SourceOS{Name: snap.OSName, Version: snap.OSVersion, Build: snap.BuildVersion},
			User:         core.SourceUser{Name: firstNonEmpty(h.AssignedUser, snap.Extra["assigned_user"])},
			LastCheckIn:  copyTime(a.LastSeenAt),
			Managed:      boolp(true),
			Compliance:   "unknown",
		}
		r.TrustSerial = a.TrustSerial && a.PendingLink == nil
		if sec := h.Security; sec != nil {
			r.Security = core.SourceSecurity{Firewall: sec.Firewall, Gatekeeper: sec.Gatekeeper, SIP: sec.SIP,
				SecureBoot: sec.SecureBoot, Antivirus: sec.Antivirus, TPM: sec.TPM, AutoLogin: sec.AutoLogin}
		}
		r.LastRebootAt = copyTime(h.LastRebootAt)
		if h.PendingUpdates != nil {
			r.PendingUpdates = append([]core.AgentPendingUpdate{}, h.PendingUpdates...)
			r.UpdatesAt = copyTime(h.UpdatesAt)
		}
		if c := h.Compliance; c != nil {
			cc := *c
			cc.Failed = append([]string(nil), c.Failed...)
			r.AgentCompliance = &cc
			r.ExtensionAttributes = append(r.ExtensionAttributes, core.ExtensionAttribute{Name: core.ComplianceEAName, Value: core.ComplianceEAValue(*c)})
		}
		if a.PendingLink != nil {
			// Unconfirmed serial claim (serial-spoofing protection). Merge
			// never correlates agents by serial or hostname anyway; the
			// claimed serial is not shown as the device's either.
			r.SerialNumber = ""
		}
		switch {
		case h.DiskEncrypted != nil:
			r.Encrypted = boolp(*h.DiskEncrypted)
		case snap.DiskEncryptionEnabled != nil:
			r.Encrypted = boolp(*snap.DiskEncryptionEnabled)
		}
		if h.InstalledKBs != nil {
			r.KBsCollected = true
			r.ReportedKBs = append([]string{}, h.InstalledKBs...)
			r.ReportedKBsAt = copyTime(h.InstalledKBsAt)
			if r.ReportedKBsAt == nil {
				r.ReportedKBsAt = copyTime(a.LastSeenAt)
			}
		}
		if hasInv {
			r.AppsCollected = true
			r.Apps = convertApps(snap.InstalledApps)
		}
		r.Raw, _ = json.Marshal(map[string]any{"id": a.ID, "device_id": a.DeviceID, "status": a.Status, "platform": a.Platform,
			"hostname": a.Hostname, "serial_number": a.SerialNumber, "agent_version": a.AgentVersion, "enrolled_at": a.EnrolledAt,
			"last_seen_at": a.LastSeenAt, "cert_not_after": a.CertNotAfter, "health": a.Health, "pending_link": a.PendingLink})
		out = append(out, r)
	}
	return out
}

// ---------------------------------------------------------------------------
// Correlation

var reHostSuffix = regexp.MustCompile(`\.local$|\..*$`)

// DeviceKey is the correlation key of a record ("sn:", "host:", "src:").
//
// Ordinode Agent records never correlate by what the agent reports (serial
// number, hostname): anyone holding an unbound agent token can claim
// those. Their key is their own ("src:agent:<id>"), also with TrustSerial;
// Merge attaches an agent to another record only through the Ordinode
// Device it is linked to (deviceIDs: a device-bound token, an approved
// link or an MDM adoption), or, for the agent of an agent-only device,
// through the corroborated serial match of joinAgentOnlyDevices.
func DeviceKey(r core.SourceRecord) string {
	if r.Source == core.SourceAgent {
		return "src:" + string(r.Source) + ":" + r.SourceID
	}
	if s := core.NormalizeSerial(r.SerialNumber); s != "" {
		return "sn:" + s
	}
	host := strings.TrimSpace(reHostSuffix.ReplaceAllString(strings.ToLower(r.Hostname), ""))
	if host != "" {
		return "host:" + host
	}
	return "src:" + string(r.Source) + ":" + r.SourceID
}

var (
	reAppSuffix   = regexp.MustCompile(`\.app$`)
	reAppArch     = regexp.MustCompile(`\((x64|x86|64-bit|32-bit)\)`)
	reAppNumber   = regexp.MustCompile(`\b\d+(?:\.\d+)*\b`)
	reAppUpdate   = regexp.MustCompile(`\bupdate \d+$`)
	reWhitespaces = regexp.MustCompile(`\s+`)
)

// appKeys memoizes AppKey. A snapshot build calls it for every app of
// every device several times (baselines, findings, rules, conflicts), and
// the same few thousand names repeat across the fleet; the five regexps
// made it the most expensive step of a build (issue #12: ~4 s of ~6 s on
// 1,600 devices). The cache is cleared when it grows past appKeyCacheMax
// so odd names cannot grow it without bound.
var appKeys struct {
	sync.RWMutex
	m map[string]string
}

const appKeyCacheMax = 50000

// AppKey normalizes an app display name for fleet-wide comparison (".app",
// "(x64)", trailing versions such as "7-Zip 25.01", "update N" removed).
func AppKey(name string) string {
	appKeys.RLock()
	k, ok := appKeys.m[name]
	appKeys.RUnlock()
	if ok {
		return k
	}
	k = appKey(name)
	appKeys.Lock()
	if appKeys.m == nil || len(appKeys.m) >= appKeyCacheMax {
		appKeys.m = make(map[string]string, 1024)
	}
	appKeys.m[name] = k
	appKeys.Unlock()
	return k
}

func appKey(name string) string {
	s := strings.ToLower(name)
	s = reAppSuffix.ReplaceAllString(s, "")
	s = reAppArch.ReplaceAllString(s, "")
	// Version numbers followed by "(" or the end (PatchOps uses a lookahead).
	locs := reAppNumber.FindAllStringIndex(s, -1)
	for i := len(locs) - 1; i >= 0; i-- {
		rest := strings.TrimLeft(s[locs[i][1]:], " \t\n\r\f\v")
		if rest == "" || strings.HasPrefix(rest, "(") {
			s = s[:locs[i][0]] + s[locs[i][1]:]
		}
	}
	s = reAppUpdate.ReplaceAllString(s, "")
	s = reWhitespaces.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

var macSystemAppNames = map[string]bool{}

func init() {
	for _, n := range []string{"contacts", "findmy", "find my", "digital color meter", "calendar", "mail", "messages", "facetime", "maps", "notes", "photos",
		"preview", "reminders", "music", "tv", "podcasts", "books", "news", "stocks", "home", "weather", "clock", "freeform", "shortcuts", "system settings",
		"system preferences", "app store", "calculator", "chess", "dictionary", "font book", "image capture", "launchpad", "mission control", "photo booth",
		"quicktime player", "siri", "stickies", "textedit", "time machine", "voice memos", "activity monitor", "terminal", "console", "disk utility",
		"keychain access", "migration assistant", "screenshot", "system information", "voiceover utility", "bluetooth file exchange", "colorsync utility",
		"audio midi setup", "directory utility", "automator", "script editor", "grapher", "boot camp assistant", "airport utility", "passwords",
		"iphone mirroring", "journal", "games", "image playground", "tips", "magnifier", "screen sharing", "ticket viewer", "wireless diagnostics",
		"feedback assistant", "archive utility", "about this mac", "finder"} {
		macSystemAppNames[n] = true
	}
}

// IsMacSystemApp reports built-in Apple apps (com.apple.* except Safari,
// or a known system app name without bundle id).
func IsMacSystemApp(app core.SourceApp) bool {
	bundle := strings.ToLower(app.BundleID)
	if bundle == "com.apple.safari" {
		return false
	}
	if strings.HasPrefix(bundle, "com.apple.") {
		return true
	}
	return bundle == "" && macSystemAppNames[AppKey(app.Name)]
}

var reMacPointZero = regexp.MustCompile(`^(\d+\.\d+)\.0$`)

func keyRank(k string) int {
	switch {
	case strings.HasPrefix(k, "sn:"):
		return 0
	case strings.HasPrefix(k, "host:"):
		return 1
	}
	return 2
}

func sourceIndex(list []core.SourceKind, k core.SourceKind) int {
	for i, s := range list {
		if s == k {
			return i
		}
	}
	return -1
}

func timeOrZero(t *time.Time) int64 {
	if t == nil {
		return math.MinInt64
	}
	return t.UnixNano()
}

// Merge groups records into FleetDevices (unevaluated: Issues nil).
// deviceIDs maps "<source>:<source_id>" of mdm/agent records to the
// Ordinode Device.ID so those groups get it as FleetDevice.ID.
//
// External and MDM records correlate by serial / hostname (DeviceKey). An
// agent record joins the group of the MDM record of the Ordinode Device it
// is linked to (its deviceIDs entry). The agent(s) of an agent-only device
// (linked device without an MDM record, key "dev:<device ID>") join a
// Jamf / Intune / CrowdStrike record only under the corroborated serial
// rule of joinAgentOnlyDevices; a pending-link placeholder (no serial) or
// an agent without a device stays alone ("src:agent:<id>"), whatever
// serial or hostname it reports.
func Merge(records []core.SourceRecord, deviceIDs map[string]string) []core.FleetDevice {
	keys := make([]string, len(records))
	devOf := make([]string, len(records))
	best := map[string]string{} // Ordinode Device.ID -> best key among its MDM records
	for i, r := range records {
		keys[i] = DeviceKey(r)
		if r.Source == core.SourceMDM || r.Source == core.SourceAgent {
			devOf[i] = deviceIDs[string(r.Source)+":"+r.SourceID]
		}
		if id := devOf[i]; id != "" && r.Source == core.SourceMDM {
			if b, ok := best[id]; !ok || keyRank(keys[i]) < keyRank(b) {
				best[id] = keys[i]
			}
		}
	}
	var order []string
	groups := map[string][]int{}
	for i := range records {
		k := keys[i]
		if id := devOf[i]; id != "" {
			if b, ok := best[id]; ok {
				k = b
			} else {
				k = "dev:" + id // agent-only device: its agent(s) alone
			}
		}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	j := joinAgentOnlyDevices(records, groups)
	out := make([]core.FleetDevice, 0, len(order))
	for _, key := range order {
		if _, gone := j.moved[key]; gone {
			continue
		}
		idx := append([]int(nil), groups[key]...)
		claimed := map[int]bool{} // agent records joined by an unconfirmed claim
		for _, from := range j.joined[key] {
			idx = append(idx, groups[from]...)
			if j.mode[key] == core.AgentJoinClaim {
				for _, i := range groups[from] {
					claimed[i] = true
				}
			}
		}
		var group []*core.SourceRecord
		deviceID, mdmDeviceID := "", ""
		for _, i := range idx {
			group = append(group, &records[i])
			if devOf[i] == "" || claimed[i] {
				continue // a claim does not give the record its Device.ID
			}
			if deviceID == "" {
				deviceID = devOf[i]
			}
			if records[i].Source == core.SourceMDM && mdmDeviceID == "" {
				mdmDeviceID = devOf[i]
			}
		}
		if mdmDeviceID != "" {
			deviceID = mdmDeviceID
		}
		d := mergeGroup(key, group, j.mode[key])
		if d.Platform != "macos" && d.Platform != "windows" {
			continue
		}
		d.Conflicts = append(d.Conflicts, j.conflicts[key]...)
		d.DeviceID = deviceID
		d.ID = "ext:" + key
		if deviceID != "" {
			d.ID = deviceID
		}
		out = append(out, d)
	}
	return out
}

// Correlation of agent-only devices with external sources (issue #27
// follow-up, "both worlds": the Ordinode Agent beside Jamf / Intune /
// CrowdStrike, no Ordinode MDM).
//
// The agent reports its serial number, hostname and model itself, so all
// three can be spoofed by anyone holding an unbound agent token. The group
// "dev:<device ID>" of an agent-only device therefore joins the group
// "sn:<serial>" of the serial its agent reports only when ALL of these
// hold:
//
//  1. the target group has a Jamf / Intune / CrowdStrike record and NO
//     Ordinode MDM record (an MDM device is reached only through a
//     bound token, link review or adoption, never by a claim);
//  2. exactly one agent-only device reports that serial (two or more:
//     "ambiguous", none joins: a second agent must not take over, or
//     push out, the real one);
//  3. same platform (macos / windows);
//  4. corroboration from the external record(s): the hostname (short,
//     case-insensitive, punctuation and spaces ignored, so "Jane's
//     MacBook Pro" = "Janes-MacBook-Pro") agrees with at least one of
//     them. For an agent enrolled with a serial-matching token
//     (TrustSerial, the admin opted in) also the hardware model (model /
//     model identifier, a manufacturer prefix ignored), or neither
//     disagrees (the external records report no hostname and no model).
//     Without TrustSerial the model corroborates nothing: model
//     identifiers ("MacBookPro18,3") are shared by half the fleet (Echo
//     review).
//
// Otherwise both devices stay as they are and each gets a "serial_claim"
// conflict ("ambiguous" / "uncorroborated").
//
// The join has two strengths (FleetDevice.AgentJoin):
//   - trusted (TrustSerial): the group keeps the external key and takes
//     the agent-only Device.ID as its ID; mergeGroup uses the agent as a
//     fallback for every field (it fills gaps).
//   - claim (no TrustSerial, hostname match): the device is counted once,
//     but its ID stays the external one ("ext:sn:<serial>", no DeviceID:
//     the agent-only device's identity and page are not attached to the
//     real record) and mergeGroup uses NONE of the agent's data except
//     its presence and last reboot; a "serial_claim" conflict with reason
//     "unconfirmed" says so, and agent actions (popups) skip the device
//     (FleetDevice.AgentActionable). A serial-matching token gives the
//     full join; there is no per-device approval.

type agentJoins struct {
	joined    map[string][]string // target key -> joined "dev:" keys
	moved     map[string]string   // joined "dev:" key -> target key
	mode      map[string]string   // target key -> core.AgentJoinTrusted | core.AgentJoinClaim
	conflicts map[string][]core.SourceConflict
}

// agentClaim: what the agent(s) of one agent-only device report.
type agentClaim struct {
	key      string // "dev:<device ID>"
	serial   string // normalized; "" = no (consistent) serial
	raw      string
	platform string
	trusted  bool
	recs     []*core.SourceRecord
}

func joinAgentOnlyDevices(records []core.SourceRecord, groups map[string][]int) agentJoins {
	j := agentJoins{joined: map[string][]string{}, moved: map[string]string{}, mode: map[string]string{},
		conflicts: map[string][]core.SourceConflict{}}
	var claims []agentClaim
	bySerial := map[string]int{}
	for key, idx := range groups {
		if !strings.HasPrefix(key, "dev:") {
			continue
		}
		c := agentClaim{key: key, trusted: true}
		for n, i := range idx {
			r := &records[i]
			if r.Source != core.SourceAgent {
				c.serial = "" // not an agent-only device after all
				break
			}
			s := core.NormalizeSerial(r.SerialNumber)
			if n == 0 {
				c.serial, c.raw, c.platform = s, r.SerialNumber, r.Platform
			} else if s != c.serial || r.Platform != c.platform {
				c.serial = "" // the device's agents disagree
				break
			}
			c.trusted = c.trusted && r.TrustSerial
			c.recs = append(c.recs, r)
		}
		if c.serial == "" {
			continue
		}
		claims = append(claims, c)
		bySerial[c.serial]++
	}
	sort.Slice(claims, func(a, b int) bool { return claims[a].key < claims[b].key }) // deterministic
	for _, c := range claims {
		target := "sn:" + c.serial
		idx, ok := groups[target]
		if !ok {
			continue
		}
		var ext []*core.SourceRecord
		eligible := true
		for _, i := range idx {
			switch records[i].Source {
			case core.SourceMDM, core.SourceAgent:
				eligible = false
			default:
				ext = append(ext, &records[i])
			}
		}
		if !eligible || len(ext) == 0 {
			continue
		}
		reason := ""
		switch {
		case bySerial[c.serial] > 1:
			reason = "ambiguous"
		case !samePlatform(c.platform, ext) || !corroborated(c, ext):
			reason = "uncorroborated"
		}
		cf := core.SourceConflict{Field: "serial_claim", Used: ext[0].Source, Reason: reason,
			Values: map[core.SourceKind]string{ext[0].Source: ext[0].SerialNumber, core.SourceAgent: c.raw}}
		if reason == "" {
			j.joined[target] = append(j.joined[target], c.key)
			j.moved[c.key] = target
			j.mode[target] = core.AgentJoinTrusted
			if !c.trusted {
				j.mode[target] = core.AgentJoinClaim
				cf.Reason = "unconfirmed"
				j.conflicts[target] = append(j.conflicts[target], cf)
			}
			continue
		}
		j.conflicts[c.key] = append(j.conflicts[c.key], cf)
		if len(j.conflicts[target]) == 0 || reason == "uncorroborated" {
			j.conflicts[target] = append(j.conflicts[target], cf) // "ambiguous" once per target
		}
	}
	return j
}

// samePlatform: the external records that name a desktop platform name
// the agent's.
func samePlatform(platform string, ext []*core.SourceRecord) bool {
	for _, r := range ext {
		if (r.Platform == "macos" || r.Platform == "windows") && r.Platform != platform {
			return false
		}
	}
	return true
}

// corroborated applies rule 4 of joinAgentOnlyDevices.
func corroborated(c agentClaim, ext []*core.SourceRecord) bool {
	hostKnown, modelKnown := false, false
	for _, a := range c.recs {
		ah := hostToken(a.Hostname)
		am := []string{normModel(a.Model), normModel(a.ModelIdentifier)}
		for _, e := range ext {
			if eh := hostToken(e.Hostname); eh != "" && ah != "" {
				hostKnown = true
				if eh == ah {
					return true
				}
			}
			if !c.trusted {
				continue // the model alone corroborates nothing without TrustSerial
			}
			for _, em := range []string{normModel(e.Model), normModel(e.ModelIdentifier)} {
				for _, x := range am {
					if em == "" || x == "" {
						continue
					}
					modelKnown = true
					if sameModel(x, em) {
						return true
					}
				}
			}
		}
	}
	return c.trusted && !hostKnown && !modelKnown
}

var reNotAlnum = regexp.MustCompile(`[^\p{L}\p{N}]+`)

// hostToken: lower-case host name without domain / ".local", and without
// anything but letters and digits (macOS derives the local host name
// "Janes-MacBook-Pro" from the computer name "Jane's MacBook Pro").
// Letters and digits of any script: "ПК-Иван" and "ПК-Петр" must not both
// become "" (no hostname), which with TrustSerial reads as "nothing
// contradicts" (Echo review).
func hostToken(h string) string {
	return reNotAlnum.ReplaceAllString(reHostSuffix.ReplaceAllString(strings.ToLower(strings.TrimSpace(h)), ""), "")
}

func normModel(s string) string {
	return reWhitespaces.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), " ")
}

// sameModel: equal normalized models, or one is the other with a
// manufacturer prefix ("dell inc. latitude 7440" / "latitude 7440").
func sameModel(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) < len(b) {
		a, b = b, a
	}
	return len(b) >= 4 && strings.HasSuffix(a, " "+b)
}

// mergeGroup merges one group. join (an agent-only device joined to
// external records by serial, see joinAgentOnlyDevices):
// core.AgentJoinTrusted: every other source wins every field, including
// OS version, app inventory, KBs and the last check-in; the agent only
// fills gaps. core.AgentJoinClaim: the agent's records give the device
// their presence (Sources, Raw), the last reboot and the conflicts list
// only: no field, OS version, apps, KBs, encryption, security, compliance
// or pending updates (not even to fill a gap).
func mergeGroup(key string, all []*core.SourceRecord, join string) core.FleetDevice {
	agentFallback := join != ""
	group := all // the records the device's data comes from
	if join == core.AgentJoinClaim {
		group = nil
		for _, r := range all {
			if r.Source != core.SourceAgent {
				group = append(group, r)
			}
		}
	}
	platform := group[0].Platform
	for _, r := range group {
		if r.Platform == "macos" || r.Platform == "windows" {
			platform = r.Platform
			break
		}
	}
	priority, ok := sourcePriority[platform]
	if !ok {
		priority = defaultPriority
	}
	ordered := append([]*core.SourceRecord(nil), group...)
	if agentFallback {
		priority = agentLast(priority)
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		return sourceIndex(priority, ordered[i].Source) < sourceIndex(priority, ordered[j].Source)
	})
	byTime := append([]*core.SourceRecord(nil), group...)
	sort.SliceStable(byTime, func(i, j int) bool {
		if agentFallback && (byTime[i].Source == core.SourceAgent) != (byTime[j].Source == core.SourceAgent) {
			return byTime[j].Source == core.SourceAgent // agent's check-in only without another source's
		}
		return timeOrZero(byTime[i].LastCheckIn) > timeOrZero(byTime[j].LastCheckIn)
	})
	freshest := byTime[0]
	if agentFallback && freshest.LastCheckIn == nil {
		for _, r := range byTime {
			if r.LastCheckIn != nil {
				freshest = r
				break
			}
		}
	}
	first := func(pick func(r *core.SourceRecord) string) string {
		for _, r := range ordered {
			if v := pick(r); v != "" {
				return v
			}
		}
		return ""
	}
	firstBool := func(pick func(r *core.SourceRecord) *bool) *bool {
		for _, r := range ordered {
			if v := pick(r); v != nil {
				return boolp(*v)
			}
		}
		return nil
	}
	bySource := func(k core.SourceKind) *core.SourceRecord {
		for _, r := range group {
			if r.Source == k {
				return r
			}
		}
		return nil
	}
	mdm := bySource(core.SourceMDM)
	candidates := append([]*core.SourceRecord{freshest}, ordered...)
	agentOSFallback := mdm != nil || agentFallback
	if agentOSFallback {
		// On an MDM device the agent's OS never overrides another source:
		// it is only the fallback (conflicts are listed below).
		var other, agent []*core.SourceRecord
		for _, r := range candidates {
			if r.Source == core.SourceAgent {
				agent = append(agent, r)
			} else {
				other = append(other, r)
			}
		}
		candidates = append(other, agent...)
	}
	osSource := pickOSSource(ordered[0], candidates, agentOSFallback)
	osVersion := osSource.OS.Version
	if platform == "macos" {
		osVersion = reMacPointZero.ReplaceAllString(osVersion, "$1")
	}
	d := core.FleetDevice{
		Key:             key,
		Hostname:        first(func(r *core.SourceRecord) string { return r.Hostname }),
		SerialNumber:    first(func(r *core.SourceRecord) string { return r.SerialNumber }),
		Platform:        platform,
		Model:           first(func(r *core.SourceRecord) string { return r.Model }),
		ModelIdentifier: first(func(r *core.SourceRecord) string { return r.ModelIdentifier }),
		Manufacturer:    first(func(r *core.SourceRecord) string { return r.Manufacturer }),
		Architecture:    first(func(r *core.SourceRecord) string { return r.Architecture }),
		OS:              core.SourceOS{Name: osSource.OS.Name, Version: osVersion, Build: osSource.OS.Build},
		OSSource:        osSourceKind(osSource),
		User: core.SourceUser{Name: first(func(r *core.SourceRecord) string { return r.User.Name }),
			Email: first(func(r *core.SourceRecord) string { return r.User.Email })},
		LastCheckIn: copyTime(freshest.LastCheckIn),
		Ownership:   first(func(r *core.SourceRecord) string { return r.Ownership }),
		Encrypted:   firstBool(func(r *core.SourceRecord) *bool { return r.Encrypted }),
		Security: core.SourceSecurity{
			SIP:        firstBool(func(r *core.SourceRecord) *bool { return r.Security.SIP }),
			Gatekeeper: firstBool(func(r *core.SourceRecord) *bool { return r.Security.Gatekeeper }),
			Firewall:   firstBool(func(r *core.SourceRecord) *bool { return r.Security.Firewall }),
			Jailbroken: firstBool(func(r *core.SourceRecord) *bool { return r.Security.Jailbroken }),
			SecureBoot: firstBool(func(r *core.SourceRecord) *bool { return r.Security.SecureBoot }),
			Antivirus:  firstBool(func(r *core.SourceRecord) *bool { return r.Security.Antivirus }),
			TPM:        firstBool(func(r *core.SourceRecord) *bool { return r.Security.TPM }),
			AutoLogin:  firstBool(func(r *core.SourceRecord) *bool { return r.Security.AutoLogin }),
		},
		Sources: map[core.SourceKind]core.SourcePresence{},
	}
	if d.Hostname == "" {
		d.Hostname = "Unknown device"
	}
	if r := bySource(core.SourceIntune); r != nil {
		d.Compliance = r.Compliance
	}
	if join == core.AgentJoinClaim {
		for _, r := range all {
			if r.Source == core.SourceAgent {
				d.LastRebootAt = copyTime(r.LastRebootAt) // neutral fact
				break
			}
		}
	}
	if r := bySource(core.SourceAgent); r != nil {
		d.LastRebootAt = copyTime(r.LastRebootAt)
		d.PendingUpdates = append([]core.AgentPendingUpdate(nil), r.PendingUpdates...)
		d.UpdatesAt = copyTime(r.UpdatesAt)
		if r.AgentCompliance != nil {
			c := *r.AgentCompliance
			c.Failed = append([]string(nil), c.Failed...)
			d.AgentCompliance = &c
		}
	}
	if r := bySource(core.SourceJamf); r != nil && r.Managed != nil {
		d.JamfManaged = boolp(*r.Managed)
	}
	if r := bySource(core.SourceCrowdStrike); r != nil && r.Sensor != nil {
		s := *r.Sensor
		s.Tags = append([]string(nil), s.Tags...)
		d.CrowdStrike = &s
	}
	if r := bySource(core.SourceMDM); r != nil {
		var raw mdmRaw
		if json.Unmarshal(r.Raw, &raw) == nil {
			d.MDMStatus = raw.Status
		}
	}
	d.AgentJoin = join
	for _, r := range all {
		p := core.SourcePresence{ID: r.SourceID, LastCheckIn: copyTime(r.LastCheckIn), Compliance: r.Compliance, OSVersion: r.OS.Version}
		if r.Managed != nil {
			p.Managed = boolp(*r.Managed)
		}
		if r.Encrypted != nil {
			p.Encrypted = boolp(*r.Encrypted)
		}
		p.EncryptionState = r.EncryptionState
		if p.EncryptionState == "" && r.Encrypted != nil {
			p.EncryptionState = "not_encrypted"
			if *r.Encrypted {
				p.EncryptionState = "encrypted"
			}
		}
		if r.Sensor != nil {
			s := *r.Sensor
			p.Sensor = &s
		}
		d.Sources[r.Source] = p
		if join == core.AgentJoinClaim && r.Source == core.SourceAgent {
			p.Encrypted, p.EncryptionState = nil, "" // not the device's
			p.Unconfirmed = true
			d.Sources[r.Source] = p
		} else {
			d.ExtensionAttributes = append(d.ExtensionAttributes, r.ExtensionAttributes...)
		}
		if len(r.Raw) > 0 {
			if d.Raw == nil {
				d.Raw = map[core.SourceKind]json.RawMessage{}
			}
			d.Raw[r.Source] = append(json.RawMessage(nil), r.Raw...)
		}
	}
	apps, ok := appPriority[platform]
	if !ok {
		apps = append([]core.SourceKind{core.SourceAgent}, priority...)
	}
	switch {
	case agentFallback:
		apps = agentLast(apps)
	case mdm != nil:
		// MDM's app inventory wins over the agent's on an MDM device.
		apps = agentAfterMDM(apps)
	}
	gapOrder := group // vulnerabilities and KBs: first record that has them
	if agentFallback {
		gapOrder = ordered
	}
	for _, k := range apps {
		for _, r := range group {
			if r.Source == k && r.AppsCollected {
				d.AppsSource = k
				d.Apps = append([]core.SourceApp{}, r.Apps...)
				break
			}
		}
		if d.AppsSource != "" {
			break
		}
	}
	for _, r := range gapOrder {
		if r.VulnerabilitiesCollected {
			d.Vulnerabilities = append([]core.Vulnerability{}, r.Vulnerabilities...)
			break
		}
	}
	for _, r := range gapOrder {
		if r.KBsCollected {
			d.ReportedKBs = append([]string{}, r.ReportedKBs...)
			d.ReportedKBsAt = copyTime(r.ReportedKBsAt)
			break
		}
	}
	var agent *core.SourceRecord
	for _, r := range all {
		if r.Source == core.SourceAgent {
			agent = r
			break
		}
	}
	if agent != nil && len(all) > 1 {
		d.Conflicts = agentConflicts(&d, agent, osSource, ordered)
	}
	if c := osRollbackConflict(group, osSource); c != nil && !hasConflictFrom(d.Conflicts, "os_version", c) {
		d.Conflicts = append(d.Conflicts, *c)
	}
	return d
}

// osRecentWindow: an OS version reported this much before the newest
// report of the device still counts (see pickOSSource). 7 days (was 14):
// every source that reports a precise version checks in at least daily
// while the device is on (Intune ~8 h, Jamf and Ordinode MDM/agent
// hourly or more often), so a week covers a source's own outage, and the
// window is relative to the device's newest report, so a laptop that was
// off for a month is not affected. Longer only keeps a reimaged or
// rolled-back device on its old, higher version for longer (its CVEs
// hidden); osRollbackConflict makes that case visible meanwhile.
const osRecentWindow = 7 * 24 * time.Hour

// winWithoutUBR: a Windows version without its update build revision
// ("10.0.26200"): it says nothing about the installed updates.
func winWithoutUBR(v string) bool {
	return strings.HasPrefix(v, "10.0.") && strings.Count(v, ".") == 2
}

// osRollbackConflict: the most recent precise OS report of the device is
// lower than the version used (a higher report of up to osRecentWindow
// ago won). OS versions only go up, so this is a reimage, a restore or a
// stale source: shown as an "os_version" conflict. nil otherwise.
func osRollbackConflict(group []*core.SourceRecord, used *core.SourceRecord) *core.SourceConflict {
	if used == nil || used.OS.Version == "" || used.OSApproximate || used.LastCheckIn == nil {
		return nil
	}
	var freshest *core.SourceRecord
	for _, r := range group {
		if r.OS.Version == "" || r.OSApproximate || r.LastCheckIn == nil || winWithoutUBR(r.OS.Version) && !winWithoutUBR(used.OS.Version) {
			continue
		}
		if freshest == nil || r.LastCheckIn.After(*freshest.LastCheckIn) {
			freshest = r
		}
	}
	if freshest == nil || freshest == used || freshest.Source == used.Source || !freshest.LastCheckIn.After(*used.LastCheckIn) ||
		core.CompareVersions(freshest.OS.Version, used.OS.Version) >= 0 {
		return nil
	}
	return &core.SourceConflict{Field: "os_version", Used: used.Source, Note: "rollback",
		Values: map[core.SourceKind]string{used.Source: used.OS.Version, freshest.Source: freshest.OS.Version}}
}

// hasConflictFrom: list already has a field conflict naming every source
// of c (the agent's OS conflict covers the agent's rollback).
func hasConflictFrom(list []core.SourceConflict, field string, c *core.SourceConflict) bool {
	for _, x := range list {
		if x.Field != field {
			continue
		}
		all := true
		for k, v := range c.Values {
			if x.Values[k] != v {
				all = false
			}
		}
		if all {
			return true
		}
	}
	return false
}

// pickOSSource chooses the record whose OS version the device shows and
// is scanned with. Among the records with a precise version (not
// CrowdStrike's approximate one), the highest version reported within
// osRecentWindow of the newest check-in wins: OS versions only go up, and
// a source that refreshes its inventory rarely (an Intune or MDM
// snapshot of last month) must not hide the cumulative update another
// source already sees (issue #15: a stale 26200 UBR made Ordinode report
// months of fixed CVEs). A Windows version without UBR loses to one with
// a UBR. Ties keep the candidates' order (freshest, then source
// priority). On an MDM device the agent's version is used only
// when no other source has a precise one (agent hardening). Without any
// precise version the first approximate one is used.
func pickOSSource(fallback *core.SourceRecord, candidates []*core.SourceRecord, mdmDevice bool) *core.SourceRecord {
	var precise []*core.SourceRecord
	seen := map[*core.SourceRecord]bool{}
	for _, r := range candidates {
		if r.OS.Version != "" && !r.OSApproximate && !seen[r] {
			seen[r] = true
			precise = append(precise, r)
		}
	}
	if mdmDevice {
		var other []*core.SourceRecord
		for _, r := range precise {
			if r.Source != core.SourceAgent {
				other = append(other, r)
			}
		}
		if len(other) > 0 {
			precise = other
		}
	}
	// One record per source: a source's newest record supersedes its
	// older ones (a reimaged PC keeps its stale Intune / MDM record for a
	// while; its higher pre-wipe version must not hide the new install's
	// open CVEs).
	if len(precise) > 1 {
		newestOf := map[core.SourceKind]*core.SourceRecord{}
		for _, r := range precise {
			if o, ok := newestOf[r.Source]; !ok || timeOrZero(r.LastCheckIn) > timeOrZero(o.LastCheckIn) {
				newestOf[r.Source] = r
			}
		}
		kept := precise[:0:0]
		for _, r := range precise {
			if newestOf[r.Source] == r {
				kept = append(kept, r)
			}
		}
		precise = kept
	}
	if len(precise) == 0 {
		for _, r := range candidates {
			if r.OS.Version != "" {
				return r
			}
		}
		return fallback
	}
	var newest *time.Time
	for _, r := range precise {
		if r.LastCheckIn != nil && (newest == nil || r.LastCheckIn.After(*newest)) {
			newest = r.LastCheckIn
		}
	}
	recent := func(r *core.SourceRecord) bool {
		if newest == nil {
			return true // no check-in times: every record counts
		}
		return r.LastCheckIn != nil && newest.Sub(*r.LastCheckIn) <= osRecentWindow
	}
	// A Windows version without UBR ("10.0.26200") never beats one with a
	// UBR ("10.0.26100.7171"): it would compare higher by build alone yet
	// say nothing about the updates installed.
	withUBR := false
	for _, r := range precise {
		if recent(r) && strings.HasPrefix(r.OS.Version, "10.0.") && !winWithoutUBR(r.OS.Version) {
			withUBR = true
		}
	}
	var best *core.SourceRecord
	for _, r := range precise {
		if !recent(r) || withUBR && winWithoutUBR(r.OS.Version) {
			continue
		}
		if best == nil || core.CompareVersions(r.OS.Version, best.OS.Version) > 0 {
			best = r
		}
	}
	if best == nil {
		return precise[0] // unreachable: the newest record is recent
	}
	return best
}

// agentLast returns list with SourceAgent moved to the end.
func agentLast(list []core.SourceKind) []core.SourceKind {
	out := make([]core.SourceKind, 0, len(list)+1)
	for _, k := range list {
		if k != core.SourceAgent {
			out = append(out, k)
		}
	}
	return append(out, core.SourceAgent)
}

// agentAfterMDM returns list with SourceAgent moved right after SourceMDM.
func agentAfterMDM(list []core.SourceKind) []core.SourceKind {
	out := make([]core.SourceKind, 0, len(list)+1)
	for _, k := range list {
		if k == core.SourceAgent {
			continue
		}
		out = append(out, k)
		if k == core.SourceMDM {
			out = append(out, core.SourceAgent)
		}
	}
	if sourceIndex(out, core.SourceAgent) < 0 {
		out = append(out, core.SourceAgent)
	}
	return out
}

// agentConflicts lists the fields where the agent record disagrees with
// what d shows from another source.
func agentConflicts(d *core.FleetDevice, agent, osSource *core.SourceRecord, ordered []*core.SourceRecord) []core.SourceConflict {
	var out []core.SourceConflict
	add := func(field string, used core.SourceKind, usedVal, agentVal string) {
		out = append(out, core.SourceConflict{Field: field, Used: used,
			Values: map[core.SourceKind]string{used: usedVal, core.SourceAgent: agentVal}})
	}
	firstOther := func(pick func(r *core.SourceRecord) string) (*core.SourceRecord, string) {
		for _, r := range ordered {
			if r.Source == core.SourceAgent {
				continue
			}
			if v := pick(r); v != "" {
				return r, v
			}
		}
		return nil, ""
	}
	if osSource.Source != core.SourceAgent && osSource.OS.Version != "" && agent.OS.Version != "" &&
		core.CompareVersions(osSource.OS.Version, agent.OS.Version) != 0 {
		add("os_version", osSource.Source, osSource.OS.Version, agent.OS.Version)
	}
	if r, v := firstOther(func(r *core.SourceRecord) string { return r.Hostname }); r != nil && agent.Hostname != "" &&
		!sameAgentHost(agent.Hostname, v, ordered) {
		add("hostname", r.Source, v, agent.Hostname)
	}
	if r, v := firstOther(func(r *core.SourceRecord) string { return r.SerialNumber }); r != nil && agent.SerialNumber != "" &&
		core.NormalizeSerial(agent.SerialNumber) != "" && core.NormalizeSerial(v) != core.NormalizeSerial(agent.SerialNumber) {
		add("serial_number", r.Source, v, agent.SerialNumber)
	}
	if agent.Encrypted != nil {
		for _, r := range ordered {
			if r.Source != core.SourceAgent && r.Encrypted != nil {
				if *r.Encrypted != *agent.Encrypted {
					add("encrypted", r.Source, strconv.FormatBool(*r.Encrypted), strconv.FormatBool(*agent.Encrypted))
				}
				break
			}
		}
	}
	if agent.AppsCollected && d.AppsSource != "" && d.AppsSource != core.SourceAgent && !sameApps(d.Apps, agent.Apps) {
		add("apps", d.AppsSource, strconv.Itoa(len(d.Apps))+" apps", strconv.Itoa(len(agent.Apps))+" apps")
	}
	return out
}

// sameAgentHost reports whether the agent's host name agrees with the
// device's other sources (agentConflicts "hostname"). With an Ordinode MDM
// record (the agent is linked to that device) it compares with the name
// used, as before: lower case, without domain / ".local" (DeviceKey), so
// "Jane's MacBook Pro" and "Janes-MacBook-Pro" still differ there.
// Otherwise (an agent-only device joined to Jamf / Intune / CrowdStrike
// records, joinAgentOnlyDevices) it is the join's own test: the agent's
// hostToken equals that of any external record. A join that matched the
// name must not be shown next to "Names differ" (Echo review).
func sameAgentHost(agentHost, used string, ordered []*core.SourceRecord) bool {
	for _, r := range ordered {
		if r.Source == core.SourceMDM {
			return strings.EqualFold(DeviceKey(core.SourceRecord{Hostname: used}), DeviceKey(core.SourceRecord{Hostname: agentHost}))
		}
	}
	ah := hostToken(agentHost)
	for _, r := range ordered {
		if r.Source == core.SourceAgent {
			continue
		}
		if eh := hostToken(r.Hostname); eh != "" && eh == ah {
			return true
		}
	}
	return false
}

// sameApps reports whether two app lists have the same apps (AppKey) and
// versions.
func sameApps(a, b []core.SourceApp) bool {
	set := func(list []core.SourceApp) map[string]string {
		m := make(map[string]string, len(list))
		for _, x := range list {
			m[AppKey(x.Name)+"\x00"+x.Version] = ""
		}
		return m
	}
	ma, mb := set(a), set(b)
	if len(ma) != len(mb) {
		return false
	}
	for k := range ma {
		if _, ok := mb[k]; !ok {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Baselines

type osBaseline struct {
	macLatest, macMinimum string
	macLatestMajor        int
	macLatestByMajor      map[int]string
	macPublished          bool
	winLatest             string
	winLatestBuild        int
	winMinimumBuild       int
	winLatestUBRByBuild   map[int]int
	winPublished          bool
	macModels             *macModelIndex // SOFA supported models (nil = none)
}

const supportedMacMajors = 3

func osBaselines(devices []core.FleetDevice, s core.PostureSettings, published core.OSBaselines) osBaseline {
	var macVersions, winVersions []string
	for _, d := range devices {
		switch d.Platform {
		case "macos":
			macVersions = append(macVersions, d.OS.Version)
		case "windows":
			winVersions = append(winVersions, d.OS.Version)
		}
	}
	var publishedMac []string
	for _, v := range published.MacLatestByMajor {
		publishedMac = append(publishedMac, v)
	}
	b := osBaseline{macMinimum: s.MinMacOS, macLatestByMajor: map[int]string{}, winLatestUBRByBuild: map[int]int{},
		macPublished: len(publishedMac) > 0, winPublished: len(published.WinLatestUBRByBuild) > 0,
		macModels: newMacModelIndex(published.MacModelMajors)}
	b.macLatest = firstNonEmpty(s.LatestMacOS, newest(publishedMac), newest(macVersions))
	b.macLatestMajor = majorOf(b.macLatest)
	b.winLatest = newest(winVersions)
	b.winLatestBuild = s.LatestWindowsBuild
	if b.winLatestBuild == 0 {
		b.winLatestBuild = windowsBuild(b.winLatest)
		if publishedUBR := published.WinLatestUBRByBuild; b.winPublished {
			// The newest feature build Microsoft publishes security
			// updates for and the fleet runs: an Insider or preview
			// build on a few PCs must not make every other PC an
			// "older release" (issue #15).
			published := 0
			for _, v := range winVersions {
				if build := windowsBuild(v); build > published {
					if _, ok := publishedUBR[build]; ok {
						published = build
					}
				}
			}
			if published != 0 {
				b.winLatestBuild = published
			}
		}
	}
	b.winMinimumBuild = s.MinWindowsBuild
	if b.winMinimumBuild == 0 {
		b.winMinimumBuild = 22000
	}
	for _, v := range winVersions {
		build := windowsBuild(v)
		b.winLatestUBRByBuild[build] = max(b.winLatestUBRByBuild[build], windowsUBR(v))
	}
	// A build Microsoft publishes: its newest security UBR is the
	// baseline, not the highest UBR in the fleet (an optional preview
	// update on a few PCs is not a pending security update for the rest).
	for build, ubr := range published.WinLatestUBRByBuild {
		b.winLatestUBRByBuild[build] = ubr
	}
	for _, v := range macVersions {
		m := majorOf(v)
		if cur, ok := b.macLatestByMajor[m]; !ok || core.CompareVersions(v, cur) > 0 {
			b.macLatestByMajor[m] = v
		}
	}
	for m, v := range published.MacLatestByMajor {
		b.macLatestByMajor[m] = v
	}
	return b
}

func osStatus(d *core.FleetDevice, b osBaseline) (string, *core.PostureIssue) {
	version := d.OS.Version
	if version == "" {
		return "unknown", nil
	}
	switch d.Platform {
	case "macos":
		major := majorOf(version)
		if b.macMinimum != "" && core.CompareVersions(version, b.macMinimum) < 0 {
			return "below_minimum", &core.PostureIssue{ID: "os_below_minimum", Severity: core.SeverityHigh, Title: "macOS below required minimum",
				Detail: fmt.Sprintf("Running %s; your minimum is %s.", version, b.macMinimum)}
		}
		if behind := core.MacReleaseIndex(b.macLatestMajor) - core.MacReleaseIndex(major); b.macLatestMajor != 0 && behind >= supportedMacMajors {
			return "unsupported", &core.PostureIssue{ID: "os_unsupported", Severity: core.SeverityCritical, Title: "macOS no longer receiving security updates",
				Detail: fmt.Sprintf("macOS %d is %d releases behind macOS %d. Apple generally ships security fixes only for the current and two previous releases.", major, behind, b.macLatestMajor)}
		}
		if latest := b.macLatestByMajor[major]; latest != "" && core.CompareVersions(version, latest) < 0 {
			what := "already deployed on other devices"
			if b.macPublished {
				what = fmt.Sprintf("the latest Apple release for macOS %d", major)
			}
			return "update_available", &core.PostureIssue{ID: "os_update_available", Severity: core.SeverityMedium, Title: "macOS security update pending",
				Detail: fmt.Sprintf("Running %s; %s is %s.", version, latest, what)}
		}
		if major < b.macLatestMajor {
			return "older_release", &core.PostureIssue{ID: "os_older_release", Severity: core.SeverityLow, Title: "Older macOS release",
				Detail: fmt.Sprintf("Running macOS %d; macOS %d is available.", major, b.macLatestMajor)}
		}
		return "current", nil
	case "windows":
		build := windowsBuild(version)
		if build != 0 && build < 22000 {
			return "unsupported", &core.PostureIssue{ID: "os_unsupported", Severity: core.SeverityCritical, Title: "Windows 10 is out of support",
				Detail: fmt.Sprintf("Build %d. Windows 10 stopped receiving free security updates on October 14, 2025 unless enrolled in Extended Security Updates.", build)}
		}
		if build != 0 && build < b.winMinimumBuild {
			return "below_minimum", &core.PostureIssue{ID: "os_below_minimum", Severity: core.SeverityHigh, Title: "Windows below required build",
				Detail: fmt.Sprintf("Build %d; your minimum is %d.", build, b.winMinimumBuild)}
		}
		latestUBR := b.winLatestUBRByBuild[build]
		if windowsUBR(version) < latestUBR {
			what := "already deployed on other devices"
			if b.winPublished {
				what = "Microsoft's latest security build for this release"
			}
			return "update_available", &core.PostureIssue{ID: "os_update_available", Severity: core.SeverityMedium, Title: "Windows cumulative update pending",
				Detail: fmt.Sprintf("Running %s; 10.0.%d.%d is %s.", version, build, latestUBR, what)}
		}
		if build < b.winLatestBuild {
			return "older_release", &core.PostureIssue{ID: "os_older_release", Severity: core.SeverityLow, Title: "Older Windows feature release",
				Detail: fmt.Sprintf("Build %d; build %d is in use on other devices.", build, b.winLatestBuild)}
		}
		return "current", nil
	}
	return "unknown", nil
}

type appBaseline struct {
	key, name, platform, bundleID string
	versions                      map[string]int
	versionOrder                  []string
	target, targetSource          string
	catalogSeverity               string
	watchlisted                   bool
}

func appBaselines(devices []core.FleetDevice, catalog []core.CatalogEntry) (map[string]*appBaseline, []*appBaseline) {
	byIdentity := map[string]*core.CatalogEntry{}
	byName := map[string]*core.CatalogEntry{}
	for i := range catalog {
		e := &catalog[i]
		byIdentity[e.Identity] = e
		byName[strings.ToLower(string(e.Platform))+":"+AppKey(e.Name)] = e
	}
	groups := map[string]*appBaseline{}
	var order []*appBaseline
	for _, d := range devices {
		for _, a := range d.Apps {
			if a.Version == "" || (d.Platform == "macos" && IsMacSystemApp(a)) {
				continue
			}
			key := d.Platform + ":" + AppKey(a.Name)
			g, ok := groups[key]
			if !ok {
				g = &appBaseline{key: key, name: a.Name, platform: d.Platform, versions: map[string]int{}, bundleID: a.BundleID}
				groups[key] = g
				order = append(order, g)
			}
			if _, seen := g.versions[a.Version]; !seen {
				g.versionOrder = append(g.versionOrder, a.Version)
			}
			g.versions[a.Version]++
		}
	}
	for _, g := range order {
		identity := core.SoftwareIdentity(g.platform, g.name, g.bundleID, g.bundleID)
		entry := byIdentity[identity]
		if entry == nil {
			entry = byName[g.key]
		}
		g.target, g.targetSource = newest(g.versionOrder), "fleet_newest"
		if entry != nil {
			g.target, g.targetSource, g.catalogSeverity = entry.ApprovedVersion, "approved_baseline", entry.Severity
		}
		g.watchlisted = isWatchlisted(AppKey(g.name))
	}
	return groups, order
}

func appFindings(d *core.FleetDevice, baselines map[string]*appBaseline) []core.AppBehind {
	var behind []core.AppBehind
	for _, a := range d.Apps {
		if a.Version == "" {
			continue
		}
		b := baselines[d.Platform+":"+AppKey(a.Name)]
		if b == nil || a.Version == b.target || core.CompareVersions(a.Version, b.target) >= 0 {
			continue
		}
		sev := b.catalogSeverity
		if sev == "" {
			switch {
			case b.watchlisted && majorOf(a.Version) < majorOf(b.target):
				sev = core.SeverityHigh
			case b.watchlisted:
				sev = core.SeverityMedium
			default:
				sev = core.SeverityLow
			}
		}
		behind = append(behind, core.AppBehind{Name: a.Name, Version: a.Version, TargetVersion: b.target, TargetSource: b.targetSource, Severity: sev})
	}
	sort.SliceStable(behind, func(i, j int) bool {
		wi, wj := core.SeverityWeight(behind[i].Severity), core.SeverityWeight(behind[j].Severity)
		if wi != wj {
			return wi > wj
		}
		return localeLess(behind[i].Name, behind[j].Name)
	})
	return behind
}

// localeLess approximates JavaScript localeCompare for ASCII names. ASCII
// names are compared without allocating (it sorts every device's apps).
func localeLess(a, b string) bool {
	if c, ok := compareASCIIFold(a, b); ok {
		if c != 0 {
			return c < 0
		}
		return a < b
	}
	la, lb := strings.ToLower(a), strings.ToLower(b)
	if la != lb {
		return la < lb
	}
	return a < b
}

// compareASCIIFold compares strings.ToLower(a) and strings.ToLower(b) when
// both are ASCII (ok false otherwise).
func compareASCIIFold(a, b string) (int, bool) {
	lower := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		if i < len(a) && a[i] >= 0x80 || i < len(b) && b[i] >= 0x80 {
			return 0, false
		}
		switch {
		case i >= len(a):
			return -1, true
		case i >= len(b):
			return 1, true
		}
		if x, y := lower(a[i]), lower(b[i]); x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// mergeVulnerabilities combines vendor (CrowdStrike) CVEs with the
// findings of Ordinode's own scanner (docs/vuln-scanner.md): OS CVEs from
// the public feeds (Apple, Microsoft) and app CVEs from NVD for the
// curated products. One entry per CVE: a CVE both report keeps the vendor
// entry and gains the "ordinode" source, its feed, fixed-in version, KEV
// flag and missing CVSS score. Adds KEV and EPSS; nil when no source has
// data for the device.
func mergeVulnerabilities(d *core.FleetDevice, feeds core.FeedService, intel core.IntelService) []core.Vulnerability {
	return mergeVulnerabilitiesShared(d, feeds, intel, nil)
}

// vulnShare holds values a snapshot build shares between the merged
// vulnerability lists of its devices (issue: OOM on the live server). A
// tenant at the CrowdStrike caps has ~250,000 Spotlight findings, so every
// per-finding allocation counts: the single-source Sources lists and the
// EPSS score pointers of a CVE are allocated once per build, not once per
// finding. Both are read-only once built: a merge that adds a source
// appends to a len == cap slice, which copies it; nothing writes through
// the EPSS pointers.
type vulnShare struct {
	sources map[string][]string
	epss    map[string][2]*float64 // CVE -> score, percentile (nil = not scored)
}

func newVulnShare() *vulnShare {
	return &vulnShare{sources: map[string][]string{}, epss: map[string][2]*float64{}}
}

// single returns a read-only []string{src} (len == cap, so append copies).
func (sh *vulnShare) single(src string) []string {
	if sh == nil {
		return []string{src}
	}
	l, ok := sh.sources[src]
	if !ok {
		l = []string{src}
		sh.sources[src] = l[:1:1]
	}
	return l[:1:1]
}

func (sh *vulnShare) epssOf(intel core.IntelService, cve string) (*float64, *float64) {
	if sh != nil {
		if p, ok := sh.epss[cve]; ok {
			return p[0], p[1]
		}
	}
	var sc, pc *float64
	if e, ok := intel.EPSS(cve); ok {
		s, p := e.Score, e.Percentile
		sc, pc = &s, &p
	}
	if sh != nil {
		sh.epss[cve] = [2]*float64{sc, pc}
	}
	return sc, pc
}

func mergeVulnerabilitiesShared(d *core.FleetDevice, feeds core.FeedService, intel core.IntelService, sh *vulnShare) []core.Vulnerability {
	vendor := d.Vulnerabilities
	var fromFeeds []core.Vulnerability
	if feeds != nil {
		fromFeeds = feeds.OSVulnerabilities(d.Platform, d.OS.Name, d.OS.Version)
	}
	var fromApps []core.Vulnerability
	appsKnown := intel != nil && d.AppsSource != ""
	if appsKnown {
		for _, a := range d.Apps {
			fromApps = append(fromApps, intel.AppVulnerabilities(d.Platform, a)...)
		}
	}
	if vendor == nil && fromFeeds == nil && !appsKnown {
		return nil
	}
	// Exact capacity: the list is kept in the snapshot for its lifetime,
	// and append's doubling would leave up to half of it unused.
	out := make([]core.Vulnerability, 0, len(vendor)+len(fromFeeds)+len(fromApps))
	index := make(map[string]int, cap(out))
	for _, v := range vendor {
		v.Sources = sh.single(firstNonEmpty(v.Source, core.VulnSourceCrowdStrike))
		if i, ok := index[v.CVE]; ok {
			out[i] = v
			continue
		}
		index[v.CVE] = len(out)
		out = append(out, v)
	}
	for _, list := range [][]core.Vulnerability{fromFeeds, fromApps} {
		for _, v := range list {
			if i, ok := index[v.CVE]; ok {
				e := &out[i]
				if !containsStr(e.Sources, v.Source) {
					e.Sources = append(e.Sources, v.Source)
				}
				if e.Feed == "" {
					e.Feed = v.Feed
				}
				if e.FixedIn == "" || (v.Feed == string(core.FeedNVD) && v.FixedIn != "" && core.CompareVersions(v.FixedIn, e.FixedIn) > 0) {
					if v.FixedIn != "" {
						e.FixedIn = v.FixedIn
					}
				}
				if v.KEV {
					e.KEV = true
				}
				if e.App == "" {
					e.App, e.AppName = v.App, v.AppName
				}
				if e.Score == nil && v.Score != nil {
					e.Score = v.Score
				}
				if e.Description == "" {
					e.Description = v.Description
				}
				continue
			}
			v.Sources = sh.single(v.Source)
			index[v.CVE] = len(out)
			out = append(out, v)
		}
	}
	for i := range out {
		v := &out[i]
		if feeds != nil {
			if _, kev := feeds.KEV(v.CVE); kev {
				v.KEV = true
				if v.Exploit == "" {
					v.Exploit = "Actively used"
				}
			}
		}
		if intel != nil && v.EPSS == nil {
			if sc, pc := sh.epssOf(intel, v.CVE); sc != nil {
				v.EPSS, v.EPSSPercentile = sc, pc
			}
		}
	}
	if len(out) < cap(out)/2 {
		// Many duplicates (the same CVE from several sources): give the
		// unused half back.
		out = append(make([]core.Vulnerability, 0, len(out)), out...)
	}
	return out
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Evaluation

// Input is everything Compute needs besides the records.
type Input struct {
	Now        time.Time
	Settings   core.PostureSettings
	Published  core.OSBaselines // vendor feeds (zero = none)
	Connected  map[core.SourceKind]bool
	Catalog    []core.CatalogEntry
	Rules      []core.SoftwareRule
	Patches    []core.TrackedPatch
	Feeds      core.FeedService  // nil = no OS CVEs / KEV
	Intel      core.IntelService // nil = no app CVEs (NVD) / EPSS
	UserGroups core.UserGroups
	DeviceIDs  map[string]string // see Merge
	// AgentStaleAfter: agent not reporting threshold (0 -> 3 x 900s).
	AgentStaleAfter time.Duration
	// DeviceStatuses maps Ordinode Device.ID to its status
	// (FleetDevice.MDMStatus; optional, Merge reads mdm records otherwise).
	DeviceStatuses map[string]core.DeviceStatus

	share *vulnShare // set by Compute
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func ageDays(now time.Time, t *time.Time) (float64, bool) {
	if t == nil {
		return 0, false
	}
	return float64(now.Sub(*t)) / float64(day), true
}

func cveList(vulns []core.Vulnerability, keep func(v core.Vulnerability) bool, withProduct bool) string {
	var parts []string
	for _, v := range vulns {
		if !keep(v) {
			continue
		}
		if len(parts) == 5 {
			break
		}
		if withProduct && v.Product != "" {
			parts = append(parts, v.CVE+" ("+v.Product+")")
		} else {
			parts = append(parts, v.CVE)
		}
	}
	return strings.Join(parts, ", ")
}

var reSpaces = regexp.MustCompile(`\s+`)

func evaluateDevice(d *core.FleetDevice, in *Input, base osBaseline, apps map[string]*appBaseline, rules []compiledRule) {
	now := in.Now
	staleDays := in.Settings.StaleDays
	if staleDays <= 0 {
		staleDays = 14
	}
	d.Vulnerabilities = mergeVulnerabilitiesShared(d, in.Feeds, in.Intel, in.share)
	var issues []core.PostureIssue
	add := func(i core.PostureIssue) { issues = append(issues, i) }
	age, haveAge := ageDays(now, d.LastCheckIn)
	has := func(k core.SourceKind) bool { _, ok := d.Sources[k]; return ok }

	if d.Encrypted != nil && !*d.Encrypted {
		title := "BitLocker is off"
		if d.Platform == "macos" {
			title = "FileVault is off"
		}
		add(core.PostureIssue{ID: "not_encrypted", Severity: core.SeverityCritical, Title: title, Detail: "Disk is not encrypted. A lost or stolen device exposes all local data."})
	}
	status, osIssue := osStatus(d, base)
	if osIssue != nil {
		add(*osIssue)
	}
	switch d.Compliance {
	case "noncompliant", "conflict", "error":
		add(core.PostureIssue{ID: "noncompliant", Severity: core.SeverityHigh, Title: "Not compliant in Intune", Detail: "Intune compliance state: " + d.Compliance + "."})
	case "ingraceperiod":
		add(core.PostureIssue{ID: "compliance_grace", Severity: core.SeverityMedium, Title: "Intune compliance grace period", Detail: "Device is failing a compliance policy and will be marked non-compliant when the grace period ends."})
	}
	if haveAge && age > float64(staleDays*2) {
		add(core.PostureIssue{ID: "stale", Severity: core.SeverityHigh, Title: "Not checked in for a long time",
			Detail: fmt.Sprintf("Last check-in %d days ago. Posture data may be out of date and the device may be lost or retired.", int(math.Floor(age)))})
	} else if haveAge && age > float64(staleDays) {
		add(core.PostureIssue{ID: "stale", Severity: core.SeverityMedium, Title: "Overdue check-in",
			Detail: fmt.Sprintf("Last check-in %d days ago (threshold %d days).", int(math.Floor(age)), staleDays)})
	}
	if s := d.Security.SIP; s != nil && !*s {
		add(core.PostureIssue{ID: "sip_disabled", Severity: core.SeverityHigh, Title: "System Integrity Protection disabled", Detail: "SIP protects core macOS files from modification, including by malware with admin rights."})
	}
	if s := d.Security.Gatekeeper; s != nil && !*s {
		add(core.PostureIssue{ID: "gatekeeper_disabled", Severity: core.SeverityMedium, Title: "Gatekeeper disabled", Detail: "Unsigned or unnotarized apps can run without warning."})
	}
	if s := d.Security.Firewall; s != nil && !*s {
		add(core.PostureIssue{ID: "firewall_disabled", Severity: core.SeverityLow, Title: "macOS firewall off", Detail: "The application firewall is not blocking unsolicited inbound connections."})
	}
	if s := d.Security.Jailbroken; s != nil && *s {
		add(core.PostureIssue{ID: "jailbroken", Severity: core.SeverityCritical, Title: "Device reported as jailbroken", Detail: "Intune reports this device as jailbroken or rooted."})
	}
	if d.Platform == "macos" && in.Connected[core.SourceJamf] && !has(core.SourceJamf) {
		add(core.PostureIssue{ID: "missing_mdm", Severity: core.SeverityHigh, Title: "Mac not in Jamf", Detail: "This Mac is not enrolled in Jamf Pro, so configuration profiles and security policies are not applied."})
	}
	if d.Platform == "windows" && in.Connected[core.SourceIntune] && !has(core.SourceIntune) {
		add(core.PostureIssue{ID: "missing_mdm", Severity: core.SeverityHigh, Title: "PC not in Intune", Detail: "This PC is not enrolled in Intune, so compliance and update policies are not applied."})
	}
	falconAge, haveFalcon := 0.0, false
	if p, ok := d.Sources[core.SourceCrowdStrike]; ok {
		falconAge, haveFalcon = ageDays(now, p.LastCheckIn)
	}
	d.CrowdStrikeReporting = haveFalcon && falconAge <= 7
	if in.Connected[core.SourceCrowdStrike] && !has(core.SourceCrowdStrike) && haveAge && age <= 30 {
		add(core.PostureIssue{ID: "crowdstrike_missing", Severity: core.SeverityHigh, Title: "Not in CrowdStrike", Detail: "This device checked in elsewhere in the last 30 days but has no Falcon sensor record, so it has no EDR coverage."})
	}
	if has(core.SourceCrowdStrike) && haveFalcon && falconAge > 7 && haveAge && age <= 7 {
		add(core.PostureIssue{ID: "crowdstrike_not_reporting", Severity: core.SeverityHigh, Title: "CrowdStrike sensor not reporting",
			Detail: fmt.Sprintf("The device is active (last check-in %d days ago) but the Falcon sensor was last seen %d days ago.", int(math.Floor(age)), int(math.Floor(falconAge)))})
	}
	if d.CrowdStrike != nil && d.CrowdStrike.RFM {
		add(core.PostureIssue{ID: "crowdstrike_rfm", Severity: core.SeverityHigh, Title: "Falcon sensor in reduced functionality mode", Detail: "The sensor is running with limited protection, often after an unsupported OS or kernel update."})
	}
	if d.CrowdStrike != nil && d.CrowdStrike.Contained {
		add(core.PostureIssue{ID: "crowdstrike_contained", Severity: core.SeverityMedium, Title: "Host network-contained by CrowdStrike", Detail: "Falcon status: " + d.CrowdStrike.Status + "."})
	}
	if has(core.SourceJamf) && d.JamfManaged != nil && !*d.JamfManaged {
		add(core.PostureIssue{ID: "jamf_unmanaged", Severity: core.SeverityMedium, Title: "Unmanaged in Jamf", Detail: "The computer record exists in Jamf but remote management is not active."})
	}
	if d.Platform == "macos" && in.Connected[core.SourceIntune] && in.Connected[core.SourceJamf] && has(core.SourceJamf) && !has(core.SourceIntune) {
		add(core.PostureIssue{ID: "no_compliance_signal", Severity: core.SeverityLow, Title: "No Intune compliance signal", Detail: "Mac is managed by Jamf but not registered with Intune, so Conditional Access cannot evaluate it."})
	}
	// Ordinode: the agent stopped reporting although MDM still sees the device.
	if agent, ok := d.Sources[core.SourceAgent]; ok && d.AgentActionable() {
		if mdm, ok := d.Sources[core.SourceMDM]; ok {
			threshold := in.AgentStaleAfter
			if threshold <= 0 {
				threshold = 3 * 900 * time.Second
			}
			mdmAge, mdmSeen := ageDays(now, mdm.LastCheckIn)
			if mdmSeen && mdmAge <= 7 && (agent.LastCheckIn == nil || now.Sub(*agent.LastCheckIn) > threshold) {
				last := "never"
				if agent.LastCheckIn != nil {
					last = agent.LastCheckIn.UTC().Format("2006-01-02 15:04 UTC")
				}
				add(core.PostureIssue{ID: "agent_not_reporting", Severity: core.SeverityMedium, Title: "Ordinode Agent not reporting",
					Detail: "MDM saw this device in the last 7 days but the Ordinode Agent last reported " + last + "."})
			}
		}
	}

	behind := appFindings(d, apps)
	if len(behind) > 0 {
		sevs := make([]string, len(behind))
		parts := []string{}
		for i, a := range behind {
			sevs[i] = a.Severity
			if i < 4 {
				parts = append(parts, a.Name+" "+a.Version+" → "+a.TargetVersion)
			}
		}
		detail := strings.Join(parts, ", ")
		if len(behind) > 4 {
			detail += fmt.Sprintf(", +%d more", len(behind)-4)
		}
		add(core.PostureIssue{ID: "apps_outdated", Severity: maxSeverity(sevs), Title: plural(len(behind), "app") + " behind", Detail: detail})
	}

	d.Rules = nil
	for _, cr := range rules {
		res := evalRule(cr, d, now)
		if res.Status == "not_applicable" {
			continue
		}
		d.Rules = append(d.Rules, res)
	}
	for _, e := range d.Rules {
		matchName, matchVersion := "", ""
		if e.Match != nil {
			matchName, matchVersion = e.Match.Name, e.Match.Version
		}
		if e.Kind == core.RuleKindOS {
			if e.Status == "missing" {
				build := ""
				if d.OS.Build != "" {
					build = " (build " + d.OS.Build + ")"
				}
				add(core.PostureIssue{ID: "os_rule", Severity: e.Severity, Title: e.Name + ": OS doesn't meet the rule",
					Detail: reSpaces.ReplaceAllString("This device runs "+matchName+" "+matchVersion+build+", which doesn't meet the “"+e.Name+"” OS rule.", " ")})
			}
			continue
		}
		if e.Mode == core.RuleModeRequired && e.Status == "missing" {
			var detail string
			if e.DetectSource == "crowdstrike" && d.AppsSource == "" {
				detail = e.Name + " is required but no Falcon sensor has reported for this device in the last 7 days."
			} else {
				what := "Windows PC"
				if d.Platform == "macos" {
					what = "Mac"
				}
				detail = e.Name + " is required on every " + what + " in scope but was not found in the installed applications"
				if e.DetectSource == "crowdstrike" {
					detail += " and no Falcon sensor is reporting"
				}
				detail += "."
			}
			add(core.PostureIssue{ID: "software_missing", Severity: e.Severity, Title: e.Name + " missing", Detail: detail})
		}
		if e.Mode == core.RuleModeProhibited && e.Status == "installed" {
			add(core.PostureIssue{ID: "software_prohibited", Severity: e.Severity, Title: e.Name + " still installed",
				Detail: strings.TrimSpace(e.Name + " is scheduled for removal but is still installed (" + matchName + " " + matchVersion + ").")})
		}
	}

	d.Patches = nil
	for _, p := range in.Patches {
		st := EvaluateTrackedPatch(p, d)
		if st.Status != "not_applicable" {
			d.Patches = append(d.Patches, st)
		}
	}
	var missingSev, missingText []string
	for _, p := range d.Patches {
		if p.Status == "missing" {
			missingSev = append(missingSev, p.Severity)
			t := p.KB
			if p.RequiredBuild != "" {
				t += " (needs build " + p.RequiredBuild + ")"
			}
			missingText = append(missingText, t)
		}
	}
	if len(missingSev) > 0 {
		add(core.PostureIssue{ID: "patches_missing", Severity: maxSeverity(missingSev), Title: plural(len(missingSev), "tracked Windows update") + " missing",
			Detail: strings.Join(missingText, ", ")})
	}

	d.VulnSummary = nil
	if d.Vulnerabilities != nil {
		vulns := d.Vulnerabilities
		s := &core.VulnSummary{Total: len(vulns)}
		maxScore := 0.0
		exploitedFn := func(v core.Vulnerability) bool { return v.KEV || v.Exploit == "Actively used" }
		for _, v := range vulns {
			switch v.Severity {
			case core.SeverityCritical:
				s.Critical++
			case core.SeverityHigh:
				s.High++
			case core.SeverityMedium:
				s.Medium++
			case core.SeverityLow:
				s.Low++
			}
			if exploitedFn(v) {
				s.Exploited++
			}
			if v.Score != nil && *v.Score > maxScore {
				maxScore = *v.Score
			}
		}
		if maxScore > 0 {
			s.MaxScore = &maxScore
		}
		d.VulnSummary = s
		switch {
		case s.Exploited > 0:
			add(core.PostureIssue{ID: "cves", Severity: core.SeverityCritical, Title: fmt.Sprintf("%d actively exploited CVE%s", s.Exploited, plS(s.Exploited)),
				Detail: cveList(vulns, exploitedFn, true) + ". Listed by CISA KEV or marked actively used by CrowdStrike."})
		case s.Critical > 0:
			add(core.PostureIssue{ID: "cves", Severity: core.SeverityHigh, Title: fmt.Sprintf("%d critical CVE%s", s.Critical, plS(s.Critical)),
				Detail: cveList(vulns, func(v core.Vulnerability) bool { return v.Severity == core.SeverityCritical }, true)})
		case s.High > 0:
			add(core.PostureIssue{ID: "cves", Severity: core.SeverityMedium, Title: fmt.Sprintf("%d high CVE%s", s.High, plS(s.High)),
				Detail: cveList(vulns, func(v core.Vulnerability) bool { return v.Severity == core.SeverityHigh }, false)})
		}
		// KBs Spotlight recommends become missing patches too.
		tracked := map[string]bool{}
		for _, p := range d.Patches {
			tracked[p.KB] = true
		}
		var order []string
		spot := map[string]*core.PatchState{}
		for _, v := range vulns {
			for _, kb := range v.KBs {
				if tracked[kb] {
					continue
				}
				e := spot[kb]
				if e == nil {
					e = &core.PatchState{KB: kb, Severity: core.SeverityLow, Status: "missing", Method: "spotlight"}
					spot[kb] = e
					order = append(order, kb)
				}
				e.CVEs = append(e.CVEs, v.CVE)
				if core.SeverityWeight(v.Severity) > core.SeverityWeight(e.Severity) {
					e.Severity = v.Severity
				}
			}
		}
		for _, kb := range order {
			e := spot[kb]
			title := "Fixes " + strings.Join(e.CVEs[:min(3, len(e.CVEs))], ", ")
			if len(e.CVEs) > 3 {
				title += fmt.Sprintf(" +%d", len(e.CVEs)-3)
			}
			e.Title = title
			d.Patches = append(d.Patches, *e)
		}
	}

	for i := range issues {
		switch issues[i].ID {
		case "apps_outdated", "stale", "patches_missing", "cves":
			issues[i].Key = issues[i].ID
		default:
			issues[i].Key = issues[i].ID + ":" + issues[i].Title
		}
	}
	sort.SliceStable(issues, func(i, j int) bool {
		return core.SeverityWeight(issues[i].Severity) > core.SeverityWeight(issues[j].Severity)
	})
	risk := 0
	sevs := make([]string, len(issues))
	for i, is := range issues {
		risk += core.SeverityWeight(is.Severity)
		sevs[i] = is.Severity
	}
	if issues == nil {
		issues = []core.PostureIssue{}
	}
	d.Issues = issues
	d.OSStatus = status
	d.MacOSUpdate = macOSUpdate(d, base, base.macModels)
	if haveAge {
		v := math.Round(age*10) / 10
		d.CheckInAgeDays = &v
	} else {
		d.CheckInAgeDays = nil
	}
	d.AppsBehind = behind
	d.RiskScore = min(100, risk)
	d.RiskLevel = maxSeverity(sevs)
	if d.RiskLevel == "" {
		d.RiskLevel = "healthy"
	}
}

func plS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

var issueAggregateTitles = map[string]string{"apps_outdated": "Outdated applications", "stale": "Stale check-ins",
	"patches_missing": "Missing tracked Windows updates", "cves": "Open CVEs"}

// Compute merges, evaluates and aggregates (PatchOps computePosture).
func Compute(records []core.SourceRecord, in Input) (*core.PostureSnapshot, error) {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	if in.Connected == nil {
		in.Connected = map[core.SourceKind]bool{}
	}
	in.share = newVulnShare()
	rules := make([]compiledRule, 0, len(in.Rules))
	for _, r := range in.Rules {
		cr, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("posture: rule %q: %w", r.Name, err)
		}
		rules = append(rules, cr)
	}
	devices := Merge(records, in.DeviceIDs)
	for i := range devices {
		d := &devices[i]
		if st, ok := in.DeviceStatuses[d.DeviceID]; ok && d.DeviceID != "" {
			d.MDMStatus = st
		}
		d.CrowdStrikeConnected = in.Connected[core.SourceCrowdStrike]
		d.UserGroups = []string{}
		if email := strings.ToLower(d.User.Email); email != "" {
			if g := in.UserGroups[email]; g != nil {
				d.UserGroups = append([]string{}, g...)
			}
		}
	}
	base := osBaselines(devices, in.Settings, in.Published)
	apps, appOrder := appBaselines(devices, in.Catalog)
	for i := range devices {
		evaluateDevice(&devices[i], &in, base, apps, rules)
	}
	sort.SliceStable(devices, func(i, j int) bool {
		if devices[i].RiskScore != devices[j].RiskScore {
			return devices[i].RiskScore > devices[j].RiskScore
		}
		return localeLess(devices[i].Hostname, devices[j].Hostname)
	})

	snap := &core.PostureSnapshot{GeneratedAt: in.Now.UTC(), Devices: devices}
	count := func(pred func(d *core.FleetDevice) bool) int {
		n := 0
		for i := range devices {
			if pred(&devices[i]) {
				n++
			}
		}
		return n
	}
	has := func(d *core.FleetDevice, k core.SourceKind) bool { _, ok := d.Sources[k]; return ok }
	total := len(devices)
	sum := 0
	for _, d := range devices {
		sum += 100 - d.RiskScore
	}
	s := core.PostureSummary{Devices: total,
		MacOS:   count(func(d *core.FleetDevice) bool { return d.Platform == "macos" }),
		Windows: count(func(d *core.FleetDevice) bool { return d.Platform == "windows" }),
		ByRisk:  map[string]int{},
	}
	if total > 0 {
		score := int(math.Round(float64(sum) / float64(total)))
		s.Score = &score
	}
	healthy := count(func(d *core.FleetDevice) bool {
		for _, is := range d.Issues {
			if is.Severity == core.SeverityCritical || is.Severity == core.SeverityHigh {
				return false
			}
		}
		return true
	})
	s.HealthyPct = pct(healthy, total)
	s.EncryptedPct = pct(count(func(d *core.FleetDevice) bool { return d.Encrypted != nil && *d.Encrypted }), count(func(d *core.FleetDevice) bool { return d.Encrypted != nil }))
	s.CompliantPct = pct(count(func(d *core.FleetDevice) bool { return d.Compliance == "compliant" }), count(func(d *core.FleetDevice) bool { return d.Compliance != "" && d.Compliance != "unknown" }))
	s.OSCurrentPct = pct(count(func(d *core.FleetDevice) bool { return d.OSStatus == "current" }), count(func(d *core.FleetDevice) bool { return d.OSStatus != "unknown" }))
	s.CheckedIn7dPct = pct(count(func(d *core.FleetDevice) bool { return d.CheckInAgeDays != nil && *d.CheckInAgeDays <= 7 }), total)
	s.AppsCurrentPct = pct(count(func(d *core.FleetDevice) bool { return d.AppsSource != "" && len(d.AppsBehind) == 0 }), count(func(d *core.FleetDevice) bool { return d.AppsSource != "" }))
	for _, level := range []string{"critical", "high", "medium", "low", "healthy"} {
		s.ByRisk[level] = count(func(d *core.FleetDevice) bool { return d.RiskLevel == level })
	}
	snap.Summary = s

	snap.Coverage = core.PostureCoverage{
		InMDM:                count(func(d *core.FleetDevice) bool { return has(d, core.SourceMDM) }),
		WithAgent:            count(func(d *core.FleetDevice) bool { return d.AgentActionable() }), // not a claim join
		InJamf:               count(func(d *core.FleetDevice) bool { return has(d, core.SourceJamf) }),
		InIntune:             count(func(d *core.FleetDevice) bool { return has(d, core.SourceIntune) }),
		InCrowdStrike:        count(func(d *core.FleetDevice) bool { return has(d, core.SourceCrowdStrike) }),
		CrowdStrikeReporting: count(func(d *core.FleetDevice) bool { return d.CrowdStrikeReporting }),
		JamfAndIntune:        count(func(d *core.FleetDevice) bool { return has(d, core.SourceJamf) && has(d, core.SourceIntune) }),
		MacsMissingJamf:      count(func(d *core.FleetDevice) bool { return d.Platform == "macos" && !has(d, core.SourceJamf) }),
		PCsMissingIntune:     count(func(d *core.FleetDevice) bool { return d.Platform == "windows" && !has(d, core.SourceIntune) }),
		WithoutAgent:         count(func(d *core.FleetDevice) bool { return !d.AgentActionable() }),
		AppInventory:         count(func(d *core.FleetDevice) bool { return d.AppsSource != "" }),
	}
	snap.Baselines = core.PostureBaselines{MacOSLatest: base.macLatest, MacOSMinimum: base.macMinimum, WindowsLatest: base.winLatest,
		WindowsMinimumBuild: base.winMinimumBuild, Published: base.macPublished || base.winPublished}

	// Top risks.
	var riskOrder []string
	risks := map[string]*core.RiskType{}
	for _, d := range devices {
		for _, is := range d.Issues {
			r := risks[is.Key]
			if r == nil {
				title := is.Title
				if t, ok := issueAggregateTitles[is.ID]; ok {
					title = t
				}
				r = &core.RiskType{ID: is.Key, Title: title, Severity: is.Severity, Platforms: map[string]int{"macos": 0, "windows": 0}}
				risks[is.Key] = r
				riskOrder = append(riskOrder, is.Key)
			}
			r.Count++
			r.Platforms[d.Platform]++
			if core.SeverityWeight(is.Severity) > core.SeverityWeight(r.Severity) {
				r.Severity = is.Severity
			}
		}
	}
	snap.TopRisks = []core.RiskType{}
	for _, k := range riskOrder {
		snap.TopRisks = append(snap.TopRisks, *risks[k])
	}
	sort.SliceStable(snap.TopRisks, func(i, j int) bool {
		a, b := snap.TopRisks[i], snap.TopRisks[j]
		return core.SeverityWeight(a.Severity)*a.Count > core.SeverityWeight(b.Severity)*b.Count
	})

	// OS distribution.
	snap.OS = map[string][]core.OSVersionCount{}
	for _, platform := range []string{"macos", "windows"} {
		var order []string
		counts := map[string]*core.OSVersionCount{}
		for _, d := range devices {
			if d.Platform != platform {
				continue
			}
			label := d.OS.Version
			if label == "" {
				label = "Unknown"
			}
			c := counts[label]
			if c == nil {
				c = &core.OSVersionCount{Version: label, Name: d.OS.Name, Status: d.OSStatus}
				counts[label] = c
				order = append(order, label)
			}
			c.Count++
		}
		list := []core.OSVersionCount{}
		for _, l := range order {
			list = append(list, *counts[l])
		}
		sort.SliceStable(list, func(i, j int) bool { return core.CompareVersions(list[i].Version, list[j].Version) > 0 })
		snap.OS[platform] = list
	}

	// Outdated applications.
	type behindEntry struct {
		devices    map[int]bool
		severities []string
	}
	behindIndex := map[string]*behindEntry{}
	for i, d := range devices {
		for _, a := range d.AppsBehind {
			k := d.Platform + "|" + AppKey(a.Name)
			e := behindIndex[k]
			if e == nil {
				e = &behindEntry{devices: map[int]bool{}}
				behindIndex[k] = e
			}
			e.devices[i] = true
			e.severities = append(e.severities, a.Severity)
		}
	}
	snap.Apps = []core.AppSummary{}
	for _, b := range appOrder {
		installs := 0
		for _, n := range b.versions {
			installs += n
		}
		behindCount, sev := 0, ""
		if e := behindIndex[b.platform+"|"+AppKey(b.name)]; e != nil {
			behindCount, sev = len(e.devices), maxSeverity(e.severities)
		}
		if sev == "" {
			sev = "none"
		}
		vers := []core.VersionCount{}
		for _, v := range b.versionOrder {
			vers = append(vers, core.VersionCount{Version: v, Count: b.versions[v]})
		}
		sort.SliceStable(vers, func(i, j int) bool { return core.CompareVersions(vers[i].Version, vers[j].Version) > 0 })
		snap.Apps = append(snap.Apps, core.AppSummary{Name: b.name, Platform: b.platform, Installs: installs, Behind: behindCount,
			CurrentPct: pct(installs-behindCount, installs), TargetVersion: b.target, TargetSource: b.targetSource,
			Watchlisted: b.watchlisted, Severity: sev, Versions: vers})
	}
	sort.SliceStable(snap.Apps, func(i, j int) bool {
		a, b := snap.Apps[i], snap.Apps[j]
		wa, wb := core.SeverityWeight(a.Severity)*a.Behind, core.SeverityWeight(b.Severity)*b.Behind
		if wa != wb {
			return wa > wb
		}
		return a.Installs > b.Installs
	})

	// Rules and tracked patches.
	snap.Rules = []core.SoftwareRuleView{}
	for _, cr := range rules {
		tally := core.RuleTally{"macos": {"installed": 0, "missing": 0, "unknown": 0}, "windows": {"installed": 0, "missing": 0, "unknown": 0}}
		for _, d := range devices {
			for _, e := range d.Rules {
				if e.RuleID == cr.rule.ID && tally[d.Platform] != nil {
					tally[d.Platform][e.Status]++
					break
				}
			}
		}
		scope, detect := DescribeRule(cr.rule)
		snap.Rules = append(snap.Rules, core.SoftwareRuleView{SoftwareRule: cr.rule, Tally: tally, ScopeText: scope, DetectText: detect})
	}
	snap.Patches = []core.PatchTally{}
	for _, p := range in.Patches {
		tally := map[string]int{"installed": 0, "missing": 0, "unknown": 0, "reported": 0}
		for _, d := range devices {
			for _, e := range d.Patches {
				if e.KB == p.KB {
					tally[e.Status]++
					if e.Method == "reported" {
						tally["reported"]++
					}
					break
				}
			}
		}
		snap.Patches = append(snap.Patches, core.PatchTally{TrackedPatch: p, Tally: tally})
	}
	snap.KBReportingDevices = count(func(d *core.FleetDevice) bool { return d.ReportedKBs != nil })
	snap.Vulnerabilities = aggregateVulnerabilities(devices)
	snap.Recommendations = recommend(devices)
	return snap, nil
}

func aggregateVulnerabilities(devices []core.FleetDevice) core.VulnAggregate {
	type entry struct {
		core.CVESummary
		products, remediation, kbs, sources, feeds, fixedIn []string
	}
	addUnique := func(list *[]string, v string) {
		for _, x := range *list {
			if x == v {
				return
			}
		}
		*list = append(*list, v)
	}
	var order []string
	byCVE := map[string]*entry{}
	reporting := 0
	for _, d := range devices {
		if d.Vulnerabilities == nil {
			continue
		}
		reporting++
		for _, v := range d.Vulnerabilities {
			e := byCVE[v.CVE]
			if e == nil {
				e = &entry{CVESummary: core.CVESummary{CVE: v.CVE, Severity: v.Severity, Score: v.Score, ExPRT: v.ExPRT, Exploit: v.Exploit, KEV: v.KEV, FixedIn: v.FixedIn}}
				byCVE[v.CVE] = e
				order = append(order, v.CVE)
			}
			srcs := v.Sources
			if srcs == nil {
				srcs = []string{firstNonEmpty(v.Source, core.VulnSourceCrowdStrike)}
			}
			for _, s := range srcs {
				addUnique(&e.sources, s)
			}
			if v.Feed != "" {
				addUnique(&e.feeds, v.Feed)
			}
			if e.Exploit == "" && v.Exploit != "" {
				e.Exploit = v.Exploit
			}
			if v.FixedIn != "" {
				addUnique(&e.fixedIn, v.FixedIn)
			}
			e.Devices++
			if v.Product != "" {
				addUnique(&e.products, v.Product)
			}
			for _, r := range v.Remediation {
				addUnique(&e.remediation, r)
			}
			for _, kb := range v.KBs {
				addUnique(&e.kbs, kb)
			}
			if v.KEV {
				e.KEV = true
			}
			if v.EPSS != nil && (e.EPSS == nil || *v.EPSS > *e.EPSS) {
				x := *v.EPSS
				e.EPSS = &x
			}
			if v.Score != nil && (e.Score == nil || *v.Score > *e.Score) {
				sc := *v.Score
				e.Score = &sc
			}
			if core.SeverityWeight(v.Severity) > core.SeverityWeight(e.Severity) {
				e.Severity = v.Severity
			}
		}
	}
	list := make([]core.CVESummary, 0, len(order))
	for _, k := range order {
		e := byCVE[k]
		c := e.CVESummary
		c.Products = e.products[:min(6, len(e.products))]
		c.Remediation = e.remediation[:min(4, len(e.remediation))]
		c.FixedIn = joinFixedIn(e.fixedIn)
		c.KBs, c.Sources, c.Feeds = e.kbs, e.sources, e.feeds
		c.Risk = core.VulnRisk(c.Severity, c.Score, c.EPSS, c.KEV, c.Exploit)
		c.Priority = core.VulnPriority(c.Risk)
		list = append(list, c)
	}
	exploited := func(c core.CVESummary) int {
		if c.KEV || c.Exploit == "Actively used" {
			return 1
		}
		return 0
	}
	score := func(c core.CVESummary) float64 {
		if c.Score == nil {
			return 0
		}
		return *c.Score
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		if exploited(a) != exploited(b) {
			return exploited(a) > exploited(b)
		}
		if core.SeverityWeight(a.Severity) != core.SeverityWeight(b.Severity) {
			return core.SeverityWeight(a.Severity) > core.SeverityWeight(b.Severity)
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		return score(a) > score(b)
	})
	total := 0
	for _, c := range list {
		total += c.Devices
	}
	return core.VulnAggregate{DevicesReporting: reporting, Unique: len(list), Total: total, List: list}
}

// maxFixedInShown caps the fixed-in versions joined in a CVE summary.
const maxFixedInShown = 4

// joinFixedIn is the fixed-in text of a CVE across devices: the one
// version, or every distinct version in version order ("10.0.19045.7417,
// 10.0.26100.8457, 10.0.26200.8457"): one CVE has one fix per Windows
// branch or macOS major, and showing the first device's fix for every
// device was wrong (issue #15).
func joinFixedIn(list []string) string {
	if len(list) <= 1 {
		return strings.Join(list, "")
	}
	sorted := append([]string(nil), list...)
	sort.SliceStable(sorted, func(i, j int) bool { return core.CompareVersions(sorted[i], sorted[j]) < 0 })
	out := strings.Join(sorted[:min(maxFixedInShown, len(sorted))], ", ")
	if len(sorted) > maxFixedInShown {
		out += fmt.Sprintf(" (+%d more)", len(sorted)-maxFixedInShown)
	}
	return out
}

// Summarize returns the list form of a device.
func Summarize(d *core.FleetDevice) core.FleetDeviceSummary {
	s := core.FleetDeviceSummary{Key: d.Key, ID: d.ID, DeviceID: d.DeviceID, Hostname: d.Hostname, SerialNumber: d.SerialNumber, Platform: d.Platform,
		Model: d.Model, OS: d.OS, User: d.User, LastCheckIn: copyTime(d.LastCheckIn), Encrypted: d.Encrypted, Compliance: d.Compliance,
		MDMStatus: d.MDMStatus, Sources: d.Sources, OSStatus: d.OSStatus, RiskScore: d.RiskScore, RiskLevel: d.RiskLevel,
		AppCount: len(d.Apps), AppsBehindCount: len(d.AppsBehind), VulnSummary: d.VulnSummary, Issues: make([]core.PostureIssue, 0, len(d.Issues))}
	for _, is := range d.Issues {
		s.Issues = append(s.Issues, core.PostureIssue{ID: is.ID, Key: is.Key, Severity: is.Severity, Title: is.Title})
	}
	seen := map[string]bool{}
	for _, a := range d.AppsBehind {
		if !seen[a.Name] {
			seen[a.Name] = true
			s.AppsBehindNames = append(s.AppsBehindNames, a.Name)
		}
	}
	for _, p := range d.Patches {
		if p.Status == "missing" {
			s.PatchesMissing++
		}
	}
	return s
}
