package vulnscan

import (
	"regexp"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Product is one curated third-party product. An installed app is the
// product when (first that applies):
//
//   - its macOS bundle ID is one of BundleIDs (exact, case-insensitive);
//   - its Windows uninstall key (the agent reports it as the bundle ID:
//     an MSI product code or a key name) is one of Keys, or starts with
//     one of Keys that is an MSI product-code prefix ("{...");
//   - its display name (lower-cased, ".app" removed) equals one of Names
//     or is one followed by " " or "(" ("7-Zip 24.08 (x64)"), and is not
//     one of Exclude the same way.
//
// A name match is rejected when Publishers is set, the app reports a
// publisher and none of Publishers is part of it (a "Git" or "Slack"
// from another vendor is not the product). Bundle IDs and keys are
// authoritative.
type Product struct {
	ID   string // stable key ("chrome")
	Name string // display name ("Google Chrome")
	// CPEs are NVD "vendor:product" names, escaped as NVD writes them.
	// Empty: the product is identified (grouping, Fix first, winget) but
	// not matched against NVD, see Note.
	CPEs       []string
	Names      []string
	Exclude    []string
	BundleIDs  []string
	Keys       []string
	Publishers []string
	// Winget is the winget package ID that updates it on Windows ("" =
	// no reliable package).
	Winget string
	// Version picks the version NVD uses from the app (nil -> the first
	// dotted number of app.Version).
	Version func(app core.SourceApp) string
	// Track names the release track of a compared version when NVD
	// splits the product's ranges by CPE sw_edition (Adobe "classic" /
	// "continuous"); nil or "" = every range applies.
	Track func(version string) string
	// Note says why the product is not matched against NVD, or what to
	// know about its matching.
	Note string
}

// adobeTrack: Acrobat / Reader continuous builds are YY.NNN.2xxxx,
// classic (2020, 2024) builds YY.NNN.3xxxx.
func adobeTrack(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 3 {
		return ""
	}
	n := 0
	for _, c := range parts[2] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	switch {
	case n >= 30000 && n < 40000:
		return "classic"
	case n >= 20000 && n < 30000:
		return "continuous"
	}
	return ""
}

// Key is the CPE-like product key: the first CPE ("google:chrome"), or
// "ordinode:<id>" for a product without NVD data.
func (p *Product) Key() string {
	if len(p.CPEs) > 0 {
		return strings.ReplaceAll(p.CPEs[0], `\`, "")
	}
	return "ordinode:" + p.ID
}

var rePythonName = regexp.MustCompile(`(?i)^python (\d+\.\d+\.\d+)`)

// pythonVersion: the Windows installer's DisplayVersion is not the Python
// version ("3.12.1150.0" for 3.12.1), the display name is
// ("Python 3.12.1 (64-bit)").
func pythonVersion(app core.SourceApp) string {
	if m := rePythonName.FindStringSubmatch(strings.TrimSpace(app.Name)); m != nil {
		return m[1]
	}
	return CleanVersion(app.Version)
}

var reJavaUpdate = regexp.MustCompile(`(?i)^java (\d+) update (\d+)`)

// javaVersion: "Java 8 Update 471" (DisplayVersion "8.0.4710.9") is
// 1.8.0 update 471, written "8u471" by Oracle.
func javaVersion(app core.SourceApp) string {
	if m := reJavaUpdate.FindStringSubmatch(strings.TrimSpace(app.Name)); m != nil {
		return m[1] + "u" + m[2]
	}
	return CleanVersion(app.Version)
}

// Products is the curated table, most specific first ("Adobe Acrobat
// Reader" before "Adobe Acrobat", "Firefox ESR" before "Firefox"). CPE
// names come from NVD; a CPE NVD does not know only means no data, never
// wrong data. All names, bundle IDs, keys and publishers are lower-case.
var Products = []Product{
	{ID: "chrome", Name: "Google Chrome", CPEs: []string{"google:chrome"}, Winget: "Google.Chrome",
		Names: []string{"google chrome"}, Exclude: []string{"google chrome beta", "google chrome dev", "google chrome canary", "google chrome for testing",
			"google chrome installer", "google chrome helper", "google chrome frame"},
		BundleIDs: []string{"com.google.chrome"}, Keys: []string{"google chrome"}, Publishers: []string{"google"}},
	{ID: "edge", Name: "Microsoft Edge", CPEs: []string{"microsoft:edge_chromium"}, Winget: "Microsoft.Edge",
		Names: []string{"microsoft edge"}, Exclude: []string{"microsoft edge webview2", "microsoft edge webview", "microsoft edge update"},
		BundleIDs: []string{"com.microsoft.edgemac"}, Keys: []string{"microsoft edge"}, Publishers: []string{"microsoft"}},
	{ID: "firefox-esr", Name: "Firefox ESR", CPEs: []string{"mozilla:firefox_esr"}, Winget: "Mozilla.Firefox.ESR",
		Names: []string{"mozilla firefox esr", "firefox esr"}, Publishers: []string{"mozilla"}},
	{ID: "firefox", Name: "Mozilla Firefox", CPEs: []string{"mozilla:firefox"}, Winget: "Mozilla.Firefox",
		Names: []string{"mozilla firefox", "firefox"}, Exclude: []string{"mozilla firefox esr", "firefox esr", "firefox developer edition", "firefox nightly"},
		BundleIDs: []string{"org.mozilla.firefox"}, Publishers: []string{"mozilla"},
		Note: "An install whose name or version says ESR (\"Mozilla Firefox 115.5.0 ESR (x64 en-US)\", \"140.5.0esr\") or whose version is an ESR point release (major >= 100 with a minor above 0: 140.5.0; Firefox releases are N.0.x) is Firefox ESR. ESR 140.0 is the same code as Firefox 140.0."},
	{ID: "thunderbird", Name: "Mozilla Thunderbird", CPEs: []string{"mozilla:thunderbird"}, Winget: "Mozilla.Thunderbird",
		Names: []string{"mozilla thunderbird", "thunderbird"}, BundleIDs: []string{"org.mozilla.thunderbird"}, Publishers: []string{"mozilla"}},
	{ID: "zoom", Name: "Zoom", CPEs: []string{"zoom:meetings", "zoom:workplace_desktop", "zoom:zoom"}, Winget: "Zoom.Zoom",
		Names: []string{"zoom.us", "zoom workplace", "zoom"}, Exclude: []string{"zoom outlook plugin", "zoom plugin", "zoom rooms"},
		BundleIDs: []string{"us.zoom.xos"}, Keys: []string{"zoomumx"}, Publishers: []string{"zoom"}},
	{ID: "slack", Name: "Slack", CPEs: []string{"slack:slack"}, Winget: "SlackTechnologies.Slack",
		Names: []string{"slack"}, BundleIDs: []string{"com.tinyspeck.slackmacgap"}, Publishers: []string{"slack"}},
	{ID: "teams", Name: "Microsoft Teams", CPEs: []string{"microsoft:teams"}, Winget: "Microsoft.Teams",
		Names:     []string{"microsoft teams", "microsoft teams classic", "microsoft teams (work or school)"},
		Exclude:   []string{"microsoft teams meeting add-in", "teams machine-wide installer", "microsoft teams vdi"},
		BundleIDs: []string{"com.microsoft.teams2", "com.microsoft.teams"}, Publishers: []string{"microsoft"},
		Note: "New Teams (version 2x.xxxx) and classic Teams (1.x) number versions differently; NVD ranges for one never match the other."},
	{ID: "onedrive", Name: "Microsoft OneDrive", CPEs: []string{"microsoft:onedrive"}, Winget: "Microsoft.OneDrive",
		Names: []string{"microsoft onedrive", "onedrive"}, BundleIDs: []string{"com.microsoft.onedrive"}, Publishers: []string{"microsoft"}},
	{ID: "webex", Name: "Webex", CPEs: []string{"cisco:webex_app", "cisco:webex_meetings"}, Winget: "Cisco.Webex",
		Names: []string{"webex", "cisco webex meetings", "webex meetings"}, Exclude: []string{"webex productivity tools", "cisco webex meetings desktop app plugin"},
		BundleIDs: []string{"cisco-systems.spark", "com.webex.meetingmanager"}, Publishers: []string{"cisco"}},
	{ID: "secure-client", Name: "Cisco Secure Client (AnyConnect)", CPEs: []string{"cisco:secure_client", "cisco:anyconnect_secure_mobility_client"},
		Names:     []string{"cisco secure client", "cisco anyconnect secure mobility client", "cisco anyconnect"},
		BundleIDs: []string{"com.cisco.secureclient.gui", "com.cisco.anyconnect.gui"}, Publishers: []string{"cisco"}},
	{ID: "acrobat-reader", Name: "Adobe Acrobat Reader", CPEs: []string{"adobe:acrobat_reader_dc", "adobe:acrobat_reader"}, Winget: "Adobe.Acrobat.Reader.64-bit",
		Names: []string{"adobe acrobat reader", "adobe acrobat reader dc"}, BundleIDs: []string{"com.adobe.reader"}, Publishers: []string{"adobe"}, Track: adobeTrack},
	{ID: "acrobat", Name: "Adobe Acrobat", CPEs: []string{"adobe:acrobat_dc", "adobe:acrobat"},
		Names: []string{"adobe acrobat", "adobe acrobat dc", "adobe acrobat pro"}, BundleIDs: []string{"com.adobe.acrobat.pro"}, Publishers: []string{"adobe"}, Track: adobeTrack,
		Note: "The unified 64-bit installer is \"Adobe Acrobat (64-bit)\" for Reader too; NVD lists the same CVEs for Acrobat and Reader, so the findings are the same."},
	{ID: "vscode", Name: "Visual Studio Code", CPEs: []string{"microsoft:visual_studio_code"}, Winget: "Microsoft.VisualStudioCode",
		Names: []string{"visual studio code", "microsoft visual studio code"}, Exclude: []string{"visual studio code - insiders", "visual studio code insiders", "microsoft visual studio code insiders"},
		BundleIDs: []string{"com.microsoft.vscode"}, Publishers: []string{"microsoft"},
		Note: "Insiders builds (own name and bundle ID, versions like 1.96.0-insider) are not matched: NVD ranges are for releases."},
	{ID: "vlc", Name: "VLC media player", CPEs: []string{"videolan:vlc_media_player"}, Winget: "VideoLAN.VLC",
		Names: []string{"vlc media player", "vlc"}, BundleIDs: []string{"org.videolan.vlc"}, Keys: []string{"vlc media player"}, Publishers: []string{"videolan"}},
	{ID: "7zip", Name: "7-Zip", CPEs: []string{"7-zip:7-zip"}, Winget: "7zip.7zip",
		Names: []string{"7-zip"}, Keys: []string{"7-zip", "{23170f69-40c1-27"}, Publishers: []string{"igor pavlov"}},
	{ID: "notepadpp", Name: "Notepad++", CPEs: []string{`notepad-plus-plus:notepad\+\+`}, Winget: "Notepad++.Notepad++",
		Names: []string{"notepad++"}, Keys: []string{"notepad++"}, Publishers: []string{"notepad++", "don ho"}},
	{ID: "python", Name: "Python", CPEs: []string{"python:python"}, Version: pythonVersion,
		Names: []string{"python"}, Exclude: []string{"python launcher"}, Publishers: []string{"python software foundation"},
		Note: "On Windows the version comes from the display name (\"Python 3.12.1 (64-bit)\"): the installer's DisplayVersion is 3.12.1150.0."},
	{ID: "nodejs", Name: "Node.js", CPEs: []string{"nodejs:node.js"}, Winget: "OpenJS.NodeJS",
		Names: []string{"node.js"}, BundleIDs: []string{"org.nodejs.node.pkg"}, Publishers: []string{"node.js foundation", "openjs"}},
	{ID: "git", Name: "Git", CPEs: []string{"git-scm:git"}, Winget: "Git.Git",
		Names: []string{"git"}, Keys: []string{"git_is1"}, Publishers: []string{"git development community", "johannes schindelin"}},
	{ID: "wireshark", Name: "Wireshark", CPEs: []string{"wireshark:wireshark"}, Winget: "WiresharkFoundation.Wireshark",
		Names: []string{"wireshark"}, BundleIDs: []string{"org.wireshark.wireshark"}, Publishers: []string{"wireshark"}},
	{ID: "winscp", Name: "WinSCP", CPEs: []string{"winscp:winscp"}, Winget: "WinSCP.WinSCP",
		Names: []string{"winscp"}, Keys: []string{"winscp3_is1"}, Publishers: []string{"martin prikryl"}},
	{ID: "filezilla", Name: "FileZilla", CPEs: []string{"filezilla-project:filezilla_client"}, Winget: "TimKosse.FileZilla.Client",
		Names: []string{"filezilla"}, Exclude: []string{"filezilla server"}, BundleIDs: []string{"org.filezilla-project.filezilla"}, Publishers: []string{"tim kosse"}},
	{ID: "putty", Name: "PuTTY", CPEs: []string{"putty:putty", "simon_tatham:putty"}, Winget: "PuTTY.PuTTY",
		Names: []string{"putty"}, Publishers: []string{"simon tatham"}},
	{ID: "keepass", Name: "KeePass", CPEs: []string{"keepass:keepass"}, Winget: "DominikReichl.KeePass",
		Names: []string{"keepass password safe", "keepass"}, Keys: []string{"keepasspasswordsafe2_is1"}, Publishers: []string{"dominik reichl"}},
	{ID: "teamviewer", Name: "TeamViewer", CPEs: []string{"teamviewer:teamviewer"}, Winget: "TeamViewer.TeamViewer",
		Names: []string{"teamviewer"}, BundleIDs: []string{"com.teamviewer.teamviewer"}, Keys: []string{"teamviewer"}, Publishers: []string{"teamviewer"}},
	{ID: "anydesk", Name: "AnyDesk", CPEs: []string{"anydesk:anydesk"}, Winget: "AnyDeskSoftwareGmbH.AnyDesk",
		Names: []string{"anydesk"}, BundleIDs: []string{"com.philandro.anydesk"}, Keys: []string{"anydesk"}, Publishers: []string{"anydesk", "philandro"}},
	{ID: "docker", Name: "Docker Desktop", CPEs: []string{"docker:desktop"}, Winget: "Docker.DockerDesktop",
		Names: []string{"docker desktop", "docker"}, BundleIDs: []string{"com.docker.docker"}, Publishers: []string{"docker"}},
	{ID: "virtualbox", Name: "VirtualBox", CPEs: []string{"oracle:vm_virtualbox"}, Winget: "Oracle.VirtualBox",
		Names: []string{"oracle vm virtualbox", "oracle virtualbox", "virtualbox"}, BundleIDs: []string{"org.virtualbox.app.virtualbox"}, Publishers: []string{"oracle"}},
	{ID: "iterm2", Name: "iTerm2", CPEs: []string{"iterm2:iterm2"}, Names: []string{"iterm", "iterm2"}, BundleIDs: []string{"com.googlecode.iterm2"}},
	// Identified but not matched against NVD.
	{ID: "java", Name: "Oracle Java", Version: javaVersion,
		Names: []string{"java", "java(tm) se development kit", "java se development kit"}, Exclude: []string{"java auto updater"},
		Keys: []string{"{26a24ae4-039d-4ca4-87b4-2f"}, Publishers: []string{"oracle"},
		Note: "NVD lists Java SE by update (cpe ...:jre:1.8.0:update_471), not by version range; matching it needs the update field (left for later)."},
	{ID: "office", Name: "Microsoft Office", Winget: "",
		Names: []string{"microsoft 365 apps for enterprise", "microsoft 365 apps for business", "microsoft office professional plus", "microsoft office standard",
			"microsoft office", "microsoft word", "microsoft excel", "microsoft powerpoint", "microsoft outlook"},
		BundleIDs: []string{"com.microsoft.word", "com.microsoft.excel", "com.microsoft.powerpoint", "com.microsoft.outlook"}, Publishers: []string{"microsoft"},
		Note: "NVD lists Office by edition (365 apps, 2019, 2021), not by build; Office fixes are per channel build in MSRC (left for later)."},
}

var productByID = func() map[string]*Product {
	m := map[string]*Product{}
	for i := range Products {
		m[Products[i].ID] = &Products[i]
	}
	return m
}()

// ByID returns the product with that ID (nil when unknown).
func ByID(id string) *Product { return productByID[id] }
