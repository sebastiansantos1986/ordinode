package demodata

// Static catalog of the synthetic fleet: people name parts, departments,
// hardware, OS releases, third-party apps and the CVEs CrowdStrike-style
// findings reference.
//
// App names, vendors, version numbers, OS releases and CVE IDs are public
// facts about public software. Every CVE below is a real public ID, listed
// only for app versions it applies to (the fixed-in version is in its
// note); see docs/DEMO-DATA.md for the table and caveats. Scores, ExPRT
// ratings and exploit states are approximations for display.

var firstNames = []string{
	"Avery", "Jordan", "Priya", "Marcus", "Sofia", "Liam", "Hana", "Diego", "Chloe", "Noah",
	"Emma", "Ethan", "Isabella", "Lucas", "Mia", "Oliver", "Zara", "Caleb", "Nina", "Samuel",
	"Grace", "Henry", "Leah", "Mateo", "Ava", "Ryan", "Elena", "Daniel", "Maya", "Owen",
	"Julia", "Aaron", "Ivy", "Felix", "Layla", "Tyler", "Camila", "Victor", "Ruby", "Kai",
	"Sara", "Ben", "Amara", "Leo", "Hannah", "Omar", "Clara", "Nathan", "Yuki", "Paige",
	"Rafael", "Tessa", "Arjun", "Lily", "Jonas", "Eva", "Miles", "Nora", "Theo", "Alina",
}

var lastNames = []string{
	"Brooks", "Lee", "Natarajan", "Hill", "Alvarez", "Kim", "Ramos", "Martin", "Patel", "Schultz",
	"Wright", "Rossi", "Silva", "Johansson", "Grant", "Ahmed", "Turner", "Petrova", "Okafor", "Liu",
	"Adams", "Cohen", "Garcia", "Thompson", "Murphy", "Popescu", "Park", "Singh", "Fischer", "Novak",
	"Mensah", "Chen", "Wagner", "Haddad", "Torres", "Dubois", "Evans", "Nakamura", "Lindqvist", "Carter",
	"Nwosu", "Moretti", "Weiss", "Farouk", "Jensen", "Cole", "Tanaka", "Reynolds", "Costa", "Byrne",
	"Mehta", "Foster", "Berg", "Horvat", "Bennett", "Quinn", "Laurent", "Kowalski", "Douglas", "Ferreira",
}

// departments: name and share of staff (weights).
var departments = []struct {
	name   string
	weight float64
	macPct float64 // share of the department on Macs
}{
	{"Engineering", 28, 0.70}, {"Sales", 16, 0.25}, {"Marketing", 9, 0.60}, {"Customer Support", 12, 0.15},
	{"Finance", 7, 0.10}, {"People", 5, 0.30}, {"Legal", 3, 0.20}, {"IT", 5, 0.50},
	{"Operations", 8, 0.15}, {"Design", 7, 0.95},
}

type hwModel struct {
	name, identifier, manufacturer, arch, processor string
	host                                            string // hostname prefix
	weight                                          float64
	desktop                                         bool
}

var macModels = []hwModel{
	{"MacBook Pro (14-inch, M3, Nov 2023)", "Mac15,3", "Apple", "arm64", "Apple M3", "ACME-MB", 30, false},
	{"MacBook Air (13-inch, M2, 2022)", "Mac14,2", "Apple", "arm64", "Apple M2", "ACME-MB", 22, false},
	{"MacBook Air (15-inch, M3, 2024)", "Mac15,13", "Apple", "arm64", "Apple M3", "ACME-MB", 18, false},
	{"MacBook Pro (16-inch, 2024)", "Mac16,7", "Apple", "arm64", "Apple M4 Pro", "ACME-MB", 12, false},
	{"Mac mini (2024)", "Mac16,10", "Apple", "arm64", "Apple M4", "ACME-MM", 6, true},
	{"MacBook Pro (13-inch, 2020, Four Thunderbolt 3 ports)", "MacBookPro16,2", "Apple", "x86_64", "Quad-Core Intel Core i5", "ACME-MB", 6, false},
}

var winModels = []hwModel{
	{"Latitude 7450", "", "Dell Inc.", "x86_64", "", "ACME-LT", 30, false},
	{"ThinkPad T14 Gen 5", "", "LENOVO", "x86_64", "", "ACME-LT", 26, false},
	{"HP EliteBook 840 G11", "", "HP", "x86_64", "", "ACME-LT", 20, false},
	{"Surface Laptop 6", "", "Microsoft Corporation", "x86_64", "", "ACME-LT", 8, false},
	{"OptiPlex 7020", "", "Dell Inc.", "x86_64", "", "ACME-WS", 16, true},
}

// osRelease: oldest first. next is the index a device moves to when it
// updates (-1: no automatic update path), with probability upd per day.
type osRelease struct {
	version, build string
	weight         float64
	next           int
	upd            float64
}

var macReleases = []osRelease{
	{"13.7.8", "22H730", 2, -1, 0},
	{"14.8.2", "23J126", 4, -1, 0},
	{"15.7.2", "24G325", 12, 4, 0.004},
	{"26.0.1", "25A362", 14, 4, 0.06},
	{"26.1", "25B78", 30, -1, 0},
}

var winReleases = []osRelease{
	{"10.0.19045.6456", "", 6, -1, 0},
	{"10.0.22631.6199", "", 8, 3, 0.003},
	{"10.0.26100.6899", "", 16, 3, 0.07},
	{"10.0.26100.7171", "", 40, -1, 0},
	{"10.0.26200.7171", "", 8, -1, 0},
}

// Sensor versions are invented for the demo (format only).
var winSensors = []string{"7.28.19909.0", "7.29.20008.0", "7.30.20105.0"}
var macSensors = []string{"7.28.19904", "7.29.20003", "7.30.20103"}

type cveDef struct {
	id       string
	severity string   // critical | high | medium | low
	score    *float64 // CVSS base score (approximate), nil when not given
	kev      bool     // in CISA KEV
	exploit  int      // Falcon exploit status: 0 unproven, 30 available, 60 easily accessible, 90 actively used
	exprt    string   // ExPRT rating (synthetic)
	reveal   int      // first demo day the finding appears (0: from the start)
	desc     string
}

func f(v float64) *float64 { return &v }

var cves = map[string]cveDef{
	"CVE-2024-7971":  {"CVE-2024-7971", "high", f(8.8), true, 90, "critical", 0, "Type confusion in V8 in Google Chrome prior to 128.0.6613.84."},
	"CVE-2025-2783":  {"CVE-2025-2783", "high", f(8.3), true, 90, "critical", 0, "Incorrect handle in Mojo on Windows in Google Chrome prior to 134.0.6998.177 (sandbox escape)."},
	"CVE-2025-6554":  {"CVE-2025-6554", "high", f(8.1), true, 90, "critical", 0, "Type confusion in V8 in Google Chrome prior to 138.0.7204.96."},
	"CVE-2025-10585": {"CVE-2025-10585", "high", f(8.8), true, 90, "critical", 0, "Type confusion in V8 in Google Chrome prior to 140.0.7339.185."},
	"CVE-2025-13223": {"CVE-2025-13223", "high", f(8.8), true, 90, "critical", 4, "Type confusion in V8 in Google Chrome prior to 142.0.7444.175."},
	"CVE-2024-9680":  {"CVE-2024-9680", "critical", f(9.8), true, 90, "critical", 0, "Use-after-free in Animation timelines; fixed in Firefox 131.0.2, Firefox ESR 128.3.1 and 115.16.1."},
	"CVE-2025-2857":  {"CVE-2025-2857", "critical", nil, false, 30, "high", 9, "Incorrect handle could lead to a sandbox escape on Windows; fixed in Firefox 136.0.4, Firefox ESR 128.8.1 and 115.21.1."},
	"CVE-2024-11477": {"CVE-2024-11477", "high", f(7.8), false, 30, "medium", 0, "7-Zip Zstandard decompression integer underflow (remote code execution); fixed in 7-Zip 24.07."},
	"CVE-2025-0411":  {"CVE-2025-0411", "high", f(7.0), true, 90, "high", 0, "7-Zip Mark-of-the-Web bypass; fixed in 7-Zip 24.09."},
	"CVE-2024-31497": {"CVE-2024-31497", "medium", f(5.9), false, 30, "medium", 0, "PuTTY 0.68 to 0.80 biased ECDSA nonces for NIST P-521 keys allow private key recovery; fixed in 0.81."},
	"CVE-2023-48795": {"CVE-2023-48795", "medium", f(5.9), false, 30, "low", 0, "SSH prefix truncation attack (Terrapin); PuTTY fixed in 0.80."},
	"CVE-2023-40031": {"CVE-2023-40031", "high", f(7.8), false, 30, "medium", 0, "Notepad++ 8.5.6 and earlier heap buffer overflow in UTF-16 conversion; fixed in 8.5.7."},
	"CVE-2025-49144": {"CVE-2025-49144", "high", f(7.3), false, 30, "medium", 12, "Notepad++ 8.8.1 installer uncontrolled search path (local privilege escalation); fixed in 8.8.2."},
	"CVE-2023-47359": {"CVE-2023-47359", "critical", f(9.8), false, 0, "medium", 0, "VLC media player before 3.0.20 heap buffer overflow in the MMSH module."},
	"CVE-2024-46461": {"CVE-2024-46461", "high", nil, false, 0, "medium", 17, "VLC media player 3.0.20 and earlier heap overflow in MMS stream processing; fixed in 3.0.21."},
	"CVE-2024-24691": {"CVE-2024-24691", "critical", f(9.6), false, 0, "high", 0, "Improper input validation in Zoom Desktop Client for Windows before 5.16.5."},
	"CVE-2025-49457": {"CVE-2025-49457", "critical", f(9.6), false, 0, "high", 2, "Untrusted search path in some Zoom Clients for Windows before 6.3.10."},
	"CVE-2023-26369": {"CVE-2023-26369", "high", f(7.8), true, 90, "critical", 0, "Out-of-bounds write in Adobe Acrobat Reader; fixed in 23.006.20320."},
	"CVE-2024-41869": {"CVE-2024-41869", "high", f(7.8), false, 30, "high", 0, "Use-after-free in Adobe Acrobat Reader; fixed in 24.003.20112."},
	"CVE-2024-21147": {"CVE-2024-21147", "high", f(7.4), false, 0, "low", 0, "Oracle Java SE Hotspot vulnerability (July 2024 CPU); Java 8u411 and earlier affected."},
	"CVE-2025-21587": {"CVE-2025-21587", "high", f(7.4), false, 0, "low", 26, "Oracle Java SE JSSE vulnerability (April 2025 CPU); Java 8u441 and earlier affected."},
}

// appVersion is one release of an app. name overrides the display name
// (Windows apps that put the version in their name); cves are the CVE IDs
// that genuinely apply to this version on this platform.
type appVersion struct {
	v      string
	name   string
	weight float64
	cves   []string
}

type appDef struct {
	key       string
	name      string // display name (Intune / CrowdStrike); Jamf adds ".app"
	publisher string
	bundle    string // macOS bundle ID
	path      string // installation path (macOS bundle or Windows exe)
	category  string // Discover category
	install   float64
	update    float64 // per-day chance an outdated install updates
	golden    int     // version index of the image new devices get
	versions  []appVersion
	product   string // vendor product name in findings ("" = name)
}

func (a appDef) productName() string {
	if a.product != "" {
		return a.product
	}
	return a.name
}

var chromeCVEs = map[string][]string{
	"127.0.6533.120": {"CVE-2024-7971", "CVE-2025-6554", "CVE-2025-10585", "CVE-2025-13223"},
	"134.0.6998.165": {"CVE-2025-6554", "CVE-2025-10585", "CVE-2025-13223"},
	"138.0.7204.50":  {"CVE-2025-6554", "CVE-2025-10585", "CVE-2025-13223"},
	"140.0.7339.128": {"CVE-2025-10585", "CVE-2025-13223"},
	"142.0.7444.135": {"CVE-2025-13223"},
}

func chromeVersions(windows bool) []appVersion {
	w := []float64{2, 3, 4, 6, 30, 25}
	vs := []string{"127.0.6533.120", "134.0.6998.165", "138.0.7204.50", "140.0.7339.128", "142.0.7444.135", "142.0.7444.176"}
	out := make([]appVersion, len(vs))
	for i, v := range vs {
		c := append([]string(nil), chromeCVEs[v]...)
		if windows && (v == "127.0.6533.120" || v == "134.0.6998.165") {
			c = append(c, "CVE-2025-2783") // Mojo, Windows only
		}
		out[i] = appVersion{v: v, weight: w[i], cves: c}
	}
	return out
}

var winApps = []appDef{
	{key: "chrome", name: "Google Chrome", publisher: "Google LLC", path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, category: "Web Browsers",
		install: 0.97, update: 0.25, golden: 3, versions: chromeVersions(true)},
	{key: "edge", name: "Microsoft Edge", publisher: "Microsoft Corporation", path: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, category: "Web Browsers",
		install: 1, update: 0.3, golden: 0, versions: []appVersion{{v: "141.0.3537.99", weight: 4}, {v: "142.0.3595.53", weight: 10}, {v: "142.0.3595.80", weight: 30}}},
	{key: "firefox", product: "Firefox", name: "Mozilla Firefox (x64 en-US)", publisher: "Mozilla", path: `C:\Program Files\Mozilla Firefox\firefox.exe`, category: "Web Browsers",
		install: 0.35, update: 0.15, golden: 1, versions: []appVersion{
			{v: "131.0", weight: 3, cves: []string{"CVE-2024-9680", "CVE-2025-2857"}},
			{v: "136.0.2", weight: 4, cves: []string{"CVE-2025-2857"}},
			{v: "144.0.2", weight: 10}, {v: "145.0", weight: 20}}},
	{key: "firefox-esr", product: "Firefox ESR", name: "Mozilla Firefox ESR (x64 en-US)", publisher: "Mozilla", path: `C:\Program Files\Mozilla Firefox\firefox.exe`, category: "Web Browsers",
		install: 0.08, update: 0.04, golden: 1, versions: []appVersion{
			{v: "115.15.0", weight: 3, cves: []string{"CVE-2024-9680", "CVE-2025-2857"}},
			{v: "128.3.0", weight: 4, cves: []string{"CVE-2024-9680", "CVE-2025-2857"}},
			{v: "128.14.0", weight: 5}, {v: "140.4.0", weight: 6}}},
	{key: "zoom", product: "Zoom Workplace", name: "Zoom Workplace (64-bit)", publisher: "Zoom Communications, Inc.", path: `C:\Program Files\Zoom\bin\Zoom.exe`, category: "Communication",
		install: 0.9, update: 0.08, golden: 1, versions: []appVersion{
			{v: "5.16.0", name: "Zoom (64-bit)", weight: 3, cves: []string{"CVE-2024-24691", "CVE-2025-49457"}},
			{v: "6.1.11", weight: 6, cves: []string{"CVE-2025-49457"}},
			{v: "6.4.10", weight: 10}, {v: "6.6.6", weight: 25}}},
	{key: "slack", name: "Slack", publisher: "Slack Technologies Inc.", path: `C:\Program Files\Slack\slack.exe`, category: "Communication",
		install: 0.75, update: 0.2, golden: 0, versions: []appVersion{{v: "4.43.51", weight: 4}, {v: "4.46.101", weight: 10}, {v: "4.47.59", weight: 25}}},
	{key: "teams", name: "Microsoft Teams", publisher: "Microsoft Corporation", path: `C:\Program Files\WindowsApps\MSTeams\ms-teams.exe`, category: "Communication",
		install: 0.95, update: 0.3, golden: 0, versions: []appVersion{{v: "25212.2202.3801", weight: 4}, {v: "25275.2601.4002", weight: 10}, {v: "25290.205.4069", weight: 30}}},
	{key: "m365", name: "Microsoft 365 Apps for enterprise - en-us", publisher: "Microsoft Corporation", path: `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, category: "Productivity",
		install: 0.96, update: 0.2, golden: 0, versions: []appVersion{{v: "16.0.18925.20184", weight: 4}, {v: "16.0.19231.20216", weight: 10}, {v: "16.0.19328.20190", weight: 30}}},
	{key: "7zip", name: "7-Zip", publisher: "Igor Pavlov", path: `C:\Program Files\7-Zip\7zFM.exe`, category: "Utilities",
		install: 0.55, update: 0.01, golden: 1, versions: []appVersion{
			{v: "23.01", name: "7-Zip 23.01 (x64)", weight: 10, cves: []string{"CVE-2024-11477", "CVE-2025-0411"}},
			{v: "24.08", name: "7-Zip 24.08 (x64)", weight: 8, cves: []string{"CVE-2025-0411"}},
			{v: "24.09", name: "7-Zip 24.09 (x64)", weight: 10},
			{v: "25.01", name: "7-Zip 25.01 (x64)", weight: 6}}},
	{key: "putty", name: "PuTTY", publisher: "Simon Tatham", path: `C:\Program Files\PuTTY\putty.exe`, category: "Developer Tools",
		install: 0.12, update: 0.01, golden: 1, versions: []appVersion{
			{v: "0.78.0.0", name: "PuTTY release 0.78 (64-bit)", weight: 3, cves: []string{"CVE-2023-48795", "CVE-2024-31497"}},
			{v: "0.80.0.0", name: "PuTTY release 0.80 (64-bit)", weight: 4, cves: []string{"CVE-2024-31497"}},
			{v: "0.81.0.0", name: "PuTTY release 0.81 (64-bit)", weight: 4},
			{v: "0.83.0.0", name: "PuTTY release 0.83 (64-bit)", weight: 5}}},
	{key: "notepadpp", product: "Notepad++", name: "Notepad++ (64-bit x64)", publisher: "Notepad++ Team", path: `C:\Program Files\Notepad++\notepad++.exe`, category: "Developer Tools",
		install: 0.3, update: 0.02, golden: 1, versions: []appVersion{
			{v: "8.5.6", weight: 3, cves: []string{"CVE-2023-40031"}},
			{v: "8.6.9", weight: 6},
			{v: "8.8.1", weight: 5, cves: []string{"CVE-2025-49144"}},
			{v: "8.8.3", weight: 6}}},
	{key: "vlc", name: "VLC media player", publisher: "VideoLAN", path: `C:\Program Files\VideoLAN\VLC\vlc.exe`, category: "Media",
		install: 0.25, update: 0.02, golden: 1, versions: []appVersion{
			{v: "3.0.18", weight: 4, cves: []string{"CVE-2023-47359", "CVE-2024-46461"}},
			{v: "3.0.20", weight: 6, cves: []string{"CVE-2024-46461"}},
			{v: "3.0.21", weight: 10}}},
	{key: "acrobat-reader", name: "Adobe Acrobat Reader", publisher: "Adobe", path: `C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe`, category: "Productivity",
		install: 0.6, update: 0.05, golden: 1, versions: []appVersion{
			{v: "23.003.20284", weight: 3, cves: []string{"CVE-2023-26369", "CVE-2024-41869"}},
			{v: "24.002.21005", weight: 6, cves: []string{"CVE-2024-41869"}},
			{v: "25.001.20844", weight: 20}}},
	{key: "java8", product: "Oracle Java 8", name: "Java 8", publisher: "Oracle Corporation", path: `C:\Program Files\Java\jre-1.8\bin\java.exe`, category: "Runtimes",
		install: 0.15, update: 0.01, golden: 1, versions: []appVersion{
			{v: "8.0.4110.9", name: "Java 8 Update 411 (64-bit)", weight: 4, cves: []string{"CVE-2024-21147", "CVE-2025-21587"}},
			{v: "8.0.4410.7", name: "Java 8 Update 441 (64-bit)", weight: 5, cves: []string{"CVE-2025-21587"}},
			{v: "8.0.4710.9", name: "Java 8 Update 471 (64-bit)", weight: 4}}},
	{key: "vscode", name: "Microsoft Visual Studio Code", publisher: "Microsoft Corporation", path: `C:\Program Files\Microsoft VS Code\Code.exe`, category: "Developer Tools",
		install: 0.25, update: 0.25, golden: 0, versions: []appVersion{{v: "1.101.2", weight: 3}, {v: "1.105.1", weight: 8}, {v: "1.106.2", weight: 20}}},
}

// Security agents Acme deploys (versions are illustrative). The posture
// default software rules require Okta Verify and BeyondTrust EPM and flag
// Tenable Nessus Agent and CyberArk EPM, so a few devices have those.
var winAgents = []appDef{
	{key: "okta-verify", name: "Okta Verify", publisher: "Okta, Inc.", path: `C:\Program Files\Okta\Okta Verify\OktaVerify.exe`, category: "Security",
		install: 0.94, update: 0.2, golden: 1, versions: []appVersion{{v: "5.4.2.0", weight: 3}, {v: "5.5.0.0", weight: 20}}},
	{key: "beyondtrust", name: "BeyondTrust Privilege Management for Windows", publisher: "BeyondTrust Corporation", path: `C:\Program Files\Avecto\Privilege Guard Client\DefendpointService.exe`, category: "Security",
		install: 0.9, update: 0.1, golden: 1, versions: []appVersion{{v: "24.3.120.0", weight: 4}, {v: "24.7.77.0", weight: 20}}},
	{key: "nessus", name: "Nessus Agent (x64)", publisher: "Tenable, Inc.", path: `C:\Program Files\Tenable\Nessus Agent\nessuscli.exe`, category: "Security",
		install: 0.04, update: 0.01, golden: 0, versions: []appVersion{{v: "10.7.3.20018", weight: 1}}},
}

var macAgents = []appDef{
	{key: "okta-verify", name: "Okta Verify", publisher: "Okta, Inc.", bundle: "com.okta.mobile", path: "/Applications/Okta Verify.app", category: "Security",
		install: 0.95, update: 0.2, golden: 1, versions: []appVersion{{v: "9.30.0", weight: 3}, {v: "9.33.1", weight: 20}}},
	{key: "beyondtrust", name: "PrivilegeManagement", publisher: "BeyondTrust Corporation", bundle: "com.beyondtrust.privilegemanagement", path: "/Applications/PrivilegeManagement.app", category: "Security",
		install: 0.91, update: 0.1, golden: 1, versions: []appVersion{{v: "24.3.0", weight: 4}, {v: "24.7.1", weight: 20}}},
	{key: "cyberark", name: "CyberArk EPM", publisher: "CyberArk", bundle: "com.cyberark.CyberArkEPM", path: "/Applications/CyberArk EPM.app", category: "Security",
		install: 0.03, update: 0.01, golden: 0, versions: []appVersion{{v: "24.5.0", weight: 1}}},
}

func init() {
	winApps = append(winApps, winAgents...)
	macApps = append(macApps, macAgents...)
}

var macApps = []appDef{
	{key: "chrome", name: "Google Chrome", publisher: "Google LLC", bundle: "com.google.Chrome", path: "/Applications/Google Chrome.app", category: "Web Browsers",
		install: 0.95, update: 0.3, golden: 3, versions: chromeVersions(false)},
	{key: "firefox", name: "Firefox", publisher: "Mozilla", bundle: "org.mozilla.firefox", path: "/Applications/Firefox.app", category: "Web Browsers",
		install: 0.4, update: 0.15, golden: 0, versions: []appVersion{
			{v: "131.0", weight: 3, cves: []string{"CVE-2024-9680"}}, {v: "144.0.2", weight: 10}, {v: "145.0", weight: 20}}},
	{key: "zoom", name: "zoom.us", publisher: "Zoom Communications, Inc.", bundle: "us.zoom.xos", path: "/Applications/zoom.us.app", category: "Communication",
		install: 0.92, update: 0.1, golden: 0, versions: []appVersion{{v: "6.1.11", weight: 5}, {v: "6.4.10", weight: 10}, {v: "6.6.6", weight: 25}}},
	{key: "slack", name: "Slack", publisher: "Slack Technologies Inc.", bundle: "com.tinyspeck.slackmacgap", path: "/Applications/Slack.app", category: "Communication",
		install: 0.9, update: 0.25, golden: 0, versions: []appVersion{{v: "4.43.51", weight: 4}, {v: "4.46.101", weight: 10}, {v: "4.47.59", weight: 25}}},
	{key: "teams", name: "Microsoft Teams", publisher: "Microsoft Corporation", bundle: "com.microsoft.teams2", path: "/Applications/Microsoft Teams.app", category: "Communication",
		install: 0.8, update: 0.3, golden: 0, versions: []appVersion{{v: "25212.2202.3801", weight: 4}, {v: "25275.2601.4002", weight: 10}, {v: "25290.205.4069", weight: 30}}},
	{key: "word", name: "Microsoft Word", publisher: "Microsoft Corporation", bundle: "com.microsoft.Word", path: "/Applications/Microsoft Word.app", category: "Productivity",
		install: 0.85, update: 0.2, golden: 0, versions: []appVersion{{v: "16.99", weight: 4}, {v: "16.102", weight: 10}, {v: "16.103", weight: 25}}},
	{key: "vlc", product: "VLC media player", name: "VLC", publisher: "VideoLAN", bundle: "org.videolan.vlc", path: "/Applications/VLC.app", category: "Media",
		install: 0.3, update: 0.03, golden: 1, versions: []appVersion{
			{v: "3.0.18", weight: 4, cves: []string{"CVE-2023-47359", "CVE-2024-46461"}},
			{v: "3.0.20", weight: 6, cves: []string{"CVE-2024-46461"}},
			{v: "3.0.21", weight: 10}}},
	{key: "acrobat-reader", name: "Adobe Acrobat Reader", publisher: "Adobe", bundle: "com.adobe.Reader", path: "/Applications/Adobe Acrobat Reader.app", category: "Productivity",
		install: 0.45, update: 0.05, golden: 0, versions: []appVersion{
			{v: "23.003.20284", weight: 3, cves: []string{"CVE-2023-26369", "CVE-2024-41869"}},
			{v: "25.001.20844", weight: 15}}},
	{key: "vscode", name: "Visual Studio Code", publisher: "Microsoft Corporation", bundle: "com.microsoft.VSCode", path: "/Applications/Visual Studio Code.app", category: "Developer Tools",
		install: 0.45, update: 0.3, golden: 0, versions: []appVersion{{v: "1.101.2", weight: 3}, {v: "1.105.1", weight: 8}, {v: "1.106.2", weight: 20}}},
	{key: "1password", name: "1Password", publisher: "AgileBits Inc.", bundle: "com.1password.1password", path: "/Applications/1Password.app", category: "Security",
		install: 0.7, update: 0.2, golden: 0, versions: []appVersion{{v: "8.10.80", weight: 3}, {v: "8.11.14", weight: 8}, {v: "8.11.16", weight: 20}}},
}
