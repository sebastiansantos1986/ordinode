package intel

import (
	"regexp"
	"strings"
)

// product is one third-party app checked against NVD. Names are matched
// against the installed app name (lowercased, ".app" removed): equal to a
// name, or a name followed by " " or " (" ("7-Zip 24.08 (x64)",
// "Mozilla Firefox (x64 en-US)"). Exclude wins over Names. Order matters:
// the first product that matches is used ("Adobe Acrobat Reader" before
// "Adobe Acrobat").
type product struct {
	ID      string
	Name    string
	CPEs    []string // "vendor:product" as NVD writes it (escaped)
	Names   []string
	Exclude []string
	// Winget is the winget package ID used to update it on Windows
	// ("" = no reliable package).
	Winget string
}

// catalog is the curated list. CPE names come from NVD; an unknown CPE
// only means no data, never wrong data.
var catalog = []product{
	{ID: "chrome", Winget: "Google.Chrome", Name: "Google Chrome", CPEs: []string{"google:chrome"}, Names: []string{"google chrome"}},
	{ID: "edge", Name: "Microsoft Edge", CPEs: []string{"microsoft:edge_chromium"}, Names: []string{"microsoft edge"},
		Exclude: []string{"microsoft edge webview2", "microsoft edge webview", "microsoft edge update"}},
	{ID: "firefox-esr", Winget: "Mozilla.Firefox.ESR", Name: "Firefox ESR", CPEs: []string{"mozilla:firefox_esr"}, Names: []string{"mozilla firefox esr", "firefox esr"}},
	{ID: "firefox", Winget: "Mozilla.Firefox", Name: "Mozilla Firefox", CPEs: []string{"mozilla:firefox"}, Names: []string{"mozilla firefox", "firefox"},
		Exclude: []string{"mozilla firefox esr", "firefox esr", "firefox developer edition", "firefox nightly"}},
	{ID: "thunderbird", Winget: "Mozilla.Thunderbird", Name: "Mozilla Thunderbird", CPEs: []string{"mozilla:thunderbird"}, Names: []string{"mozilla thunderbird", "thunderbird"}},
	{ID: "zoom", Winget: "Zoom.Zoom", Name: "Zoom", CPEs: []string{"zoom:meetings", "zoom:workplace_desktop", "zoom:zoom"},
		Names: []string{"zoom.us", "zoom workplace", "zoom"}, Exclude: []string{"zoom outlook plugin", "zoom plugin", "zoom rooms"}},
	{ID: "slack", Winget: "SlackTechnologies.Slack", Name: "Slack", CPEs: []string{"slack:slack"}, Names: []string{"slack"}},
	{ID: "acrobat-reader", Winget: "Adobe.Acrobat.Reader.64-bit", Name: "Adobe Acrobat Reader", CPEs: []string{"adobe:acrobat_reader_dc", "adobe:acrobat_reader"},
		Names: []string{"adobe acrobat reader", "adobe acrobat reader dc"}},
	{ID: "acrobat", Name: "Adobe Acrobat", CPEs: []string{"adobe:acrobat_dc", "adobe:acrobat"}, Names: []string{"adobe acrobat", "adobe acrobat dc", "adobe acrobat pro"}},
	{ID: "vscode", Winget: "Microsoft.VisualStudioCode", Name: "Visual Studio Code", CPEs: []string{"microsoft:visual_studio_code"}, Names: []string{"visual studio code", "microsoft visual studio code"}},
	{ID: "vlc", Winget: "VideoLAN.VLC", Name: "VLC media player", CPEs: []string{"videolan:vlc_media_player"}, Names: []string{"vlc media player", "vlc"}},
	{ID: "7zip", Winget: "7zip.7zip", Name: "7-Zip", CPEs: []string{"7-zip:7-zip"}, Names: []string{"7-zip"}},
	{ID: "notepadpp", Winget: "Notepad++.Notepad++", Name: "Notepad++", CPEs: []string{`notepad-plus-plus:notepad\+\+`}, Names: []string{"notepad++"}},
	{ID: "git", Winget: "Git.Git", Name: "Git", CPEs: []string{"git-scm:git"}, Names: []string{"git"}},
	{ID: "nodejs", Name: "Node.js", CPEs: []string{"nodejs:node.js"}, Names: []string{"node.js"}},
	{ID: "wireshark", Winget: "WiresharkFoundation.Wireshark", Name: "Wireshark", CPEs: []string{"wireshark:wireshark"}, Names: []string{"wireshark"}},
	{ID: "winscp", Winget: "WinSCP.WinSCP", Name: "WinSCP", CPEs: []string{"winscp:winscp"}, Names: []string{"winscp"}},
	{ID: "filezilla", Winget: "TimKosse.FileZilla.Client", Name: "FileZilla", CPEs: []string{"filezilla-project:filezilla_client"}, Names: []string{"filezilla"},
		Exclude: []string{"filezilla server"}},
	{ID: "putty", Winget: "PuTTY.PuTTY", Name: "PuTTY", CPEs: []string{"putty:putty", "simon_tatham:putty"}, Names: []string{"putty"}},
	{ID: "keepass", Winget: "DominikReichl.KeePass", Name: "KeePass", CPEs: []string{"keepass:keepass"}, Names: []string{"keepass password safe", "keepass"}},
	{ID: "teamviewer", Winget: "TeamViewer.TeamViewer", Name: "TeamViewer", CPEs: []string{"teamviewer:teamviewer"}, Names: []string{"teamviewer"}},
	{ID: "anydesk", Winget: "AnyDeskSoftwareGmbH.AnyDesk", Name: "AnyDesk", CPEs: []string{"anydesk:anydesk"}, Names: []string{"anydesk"}},
	{ID: "docker", Winget: "Docker.DockerDesktop", Name: "Docker Desktop", CPEs: []string{"docker:desktop"}, Names: []string{"docker desktop", "docker"}},
	{ID: "virtualbox", Winget: "Oracle.VirtualBox", Name: "VirtualBox", CPEs: []string{"oracle:vm_virtualbox"}, Names: []string{"oracle vm virtualbox", "oracle virtualbox", "virtualbox"}},
	{ID: "iterm2", Name: "iTerm2", CPEs: []string{"iterm2:iterm2"}, Names: []string{"iterm", "iterm2"}},
}

var productByID = func() map[string]*product {
	m := map[string]*product{}
	for i := range catalog {
		m[catalog[i].ID] = &catalog[i]
	}
	return m
}()

// normName lowercases an app name and drops ".app".
func normName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	return strings.TrimSuffix(n, ".app")
}

func nameHas(name, prefix string) bool {
	return name == prefix || strings.HasPrefix(name, prefix+" ") || strings.HasPrefix(name, prefix+"(")
}

// matchProduct returns the catalog product for an installed app name.
func matchProduct(appName string) *product {
	n := normName(appName)
	if n == "" {
		return nil
	}
	for i := range catalog {
		p := &catalog[i]
		excluded := false
		for _, x := range p.Exclude {
			if nameHas(n, x) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		for _, want := range p.Names {
			if nameHas(n, want) {
				return p
			}
		}
	}
	return nil
}

var leadingVersion = regexp.MustCompile(`\d+(?:\.\d+)*`)

// cleanVersion keeps the first dotted number ("6.2.11 (45591)" -> "6.2.11").
func cleanVersion(v string) string {
	return leadingVersion.FindString(v)
}

// aliases are other vendors' names for catalog products (CrowdStrike
// Spotlight product names without the version).
var aliases = map[string]string{
	"chrome": "chrome", "chrome enterprise": "chrome", "google chrome enterprise": "chrome",
	"edge": "edge", "microsoft edge chromium": "edge",
	"acrobat reader": "acrobat-reader", "acrobat reader dc": "acrobat-reader", "acrobat reader dc continuous": "acrobat-reader",
	"adobe acrobat reader dc continuous": "acrobat-reader", "acrobat dc": "acrobat", "acrobat dc continuous": "acrobat",
	"acrobat": "acrobat", "zoom client": "zoom", "zoom meetings": "zoom", "vs code": "vscode", "vlc": "vlc",
	"notepad++": "notepadpp", "7zip": "7zip", "teams": "", "thunderbird": "thunderbird",
}

// ProductName returns the catalog name ("Google Chrome") for an app or
// vendor product name ("Chrome", "Google Chrome.app", "Acrobat Reader DC
// Continuous"), or "" when it is not a catalog product.
func ProductName(name string) string {
	n := normName(name)
	if id, ok := aliases[n]; ok {
		if p := productByID[id]; p != nil {
			return p.Name
		}
		return ""
	}
	if p := matchProduct(n); p != nil {
		return p.Name
	}
	return ""
}

// WingetID returns the winget package ID for an app name ("" when the app
// is not in the catalog or has no reliable winget package).
func WingetID(name string) (id, product string) {
	n := normName(name)
	pid, ok := aliases[n]
	if !ok {
		if p := matchProduct(n); p != nil {
			pid = p.ID
		}
	}
	if p := productByID[pid]; p != nil {
		return p.Winget, p.Name
	}
	return "", ""
}
