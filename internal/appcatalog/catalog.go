package appcatalog

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SchemaVersion is the catalog format this package reads.
const SchemaVersion = 1

// Platforms.
const (
	PlatformWindows = "windows"
	PlatformMacOS   = "macos"
)

// Installer types.
const (
	InstallerMSI = "msi" // Windows: msiexec /i <file> /qn /norestart + MSI properties
	InstallerEXE = "exe" // Windows: <file> <args>
	InstallerPKG = "pkg" // macOS: installer -pkg <file> -target /
	InstallerDMG = "dmg" // macOS: a disk image holding the .app (or one .pkg)
	InstallerZIP = "zip" // macOS: a zip holding the .app
)

// Close modes (Entry.Close): what the agent does when the app is running.
const (
	CloseNever  = "never"  // the installer copes with a running app (Chrome, Edge)
	ClosePrompt = "prompt" // ask the user to close it (deferral allowed by the job), then close it politely
)

// Discovery types.
const (
	DiscoverJSON     = "json"     // GET url, read version (and optionally download URL, SHA-256) by path
	DiscoverText     = "text"     // GET url, first capture group of Regex
	DiscoverRedirect = "redirect" // follow url's redirects (allow-listed hosts only), Regex on the final URL
	DiscoverGitHub   = "github"   // GitHub latest release of Repo: tag (Regex) + asset (AssetRegex)
)

// Limits and vocabularies.
var (
	IDRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	HostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	VersionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]{0,63}$`)
	TeamIDRE  = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	BundleRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{1,155}$`)
	// ArgRE: one EXE installer argument (/S, /VERYSILENT, --silent,
	// /SUPPRESSMSGBOXES, /NORESTART, /LOG=..., -ms). No spaces, quotes,
	// paths or shell metacharacters.
	ArgRE = regexp.MustCompile(`^[/-][A-Za-z][A-Za-z0-9_-]{0,40}(=[A-Za-z0-9_.,-]{1,60})?$`)
	// MSIPropRE: one public MSI property (ALLUSERS=1, NOAUTOUPDATE=TRUE).
	MSIPropRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,40}=[A-Za-z0-9_.-]{0,60}$`)
	// PatternRE: detection patterns use a subset that means the same in RE2
	// and .NET: literals, ^ $ . * + ? ( ) | [ ] - and \. \( \) \+ escapes.
	PatternRE = regexp.MustCompile(`^(?:[A-Za-z0-9 _.,:'&^$*+?()|\[\]-]|\\[.()+\[\]])+$`)
	// ProcessRE: a process name without extension (chrome, Code, "Google Chrome").
	ProcessRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,60}$`)
	// placeholders allowed in a download URL template.
	placeholderRE = regexp.MustCompile(`\{[^{}]*\}`)
	placeholders  = map[string]bool{"{version}": true, "{version_nodots}": true, "{major}": true, "{major_minor}": true}
)

// Catalog is the parsed catalog.
type Catalog struct {
	Schema       int      `json:"schema"`
	Updated      string   `json:"updated"` // YYYY-MM-DD
	AllowedHosts []string `json:"allowed_hosts"`
	Apps         []Entry  `json:"apps"`

	byID   map[string]*Entry
	hosts  map[string]bool
	sha256 string
}

// Entry is one app on one platform.
type Entry struct {
	ID        string `json:"id"`  // unique, e.g. "google-chrome-win"
	App       string `json:"app"` // family shared by the app's platform entries, e.g. "google-chrome"
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	Platform  string `json:"platform"` // windows | macos
	Homepage  string `json:"homepage,omitempty"`
	// Verified is the date (YYYY-MM-DD) someone last checked the discovery
	// endpoint, download and signer against the vendor live; "" = written
	// from vendor documentation only. Shown in the console.
	Verified string `json:"verified,omitempty"`
	Notes    string `json:"notes,omitempty"`

	Detection Detection `json:"detection"`
	Discovery Discovery `json:"discovery"`
	Download  Download  `json:"download"`
	Installer Installer `json:"installer"`
	Signer    Signer    `json:"signer"`
	// Arch lists the Windows architectures the installer is for (x64,
	// arm64); macOS installers are universal. Empty = any.
	Arch []string `json:"arch,omitempty"`
	// Processes are the app's process names (no .exe), used to tell
	// whether it runs and to close it.
	Processes []string `json:"processes,omitempty"`
	Close     string   `json:"close"` // never | prompt
	// PerUser: the vendor also ships a per-user install (in the user's
	// profile). The agent never patches a per-user copy with a machine
	// installer (it reports "per_user_install").
	PerUser bool `json:"per_user,omitempty"`
}

// Detection finds the app on a computer and matches inventory to it.
type Detection struct {
	// Windows: patterns for the uninstall key's DisplayName and Publisher.
	DisplayName string `json:"display_name,omitempty"`
	Publisher   string `json:"publisher,omitempty"`
	// macOS: the bundle identifier and the app's path.
	BundleID string `json:"bundle_id,omitempty"`
	AppPath  string `json:"app_path,omitempty"` // e.g. "/Applications/Google Chrome.app"
	// VersionKey (macOS) is the Info.plist key with the version
	// (default CFBundleShortVersionString).
	VersionKey string `json:"version_key,omitempty"`
}

// Discovery says where the latest version comes from.
type Discovery struct {
	Type string `json:"type"`
	URL  string `json:"url,omitempty"`
	// JSON: Path syntax is dot-separated: names, array indexes and
	// [key=value,key2=value2] filters (first array element whose fields
	// equal the values).
	VersionPath string `json:"version_path,omitempty"`
	URLPath     string `json:"url_path,omitempty"`    // download URL in the document (else Download.URL)
	SHA256Path  string `json:"sha256_path,omitempty"` // SHA-256 (hex or base64) of the download
	// Regex: text / redirect / github tag, first capture group = version.
	// For json it is applied to the value read at VersionPath.
	Regex string `json:"regex,omitempty"`
	// GitHub.
	Repo       string `json:"repo,omitempty"`        // owner/name
	AssetRegex string `json:"asset_regex,omitempty"` // asset file name (may use {version})
	// PlusToDot turns "21.0.5+11" into "21.0.5.11" (how the app's
	// installed version is written).
	PlusToDot bool `json:"plus_to_dot,omitempty"`
}

// Download is the installer download.
type Download struct {
	// URL template ({version}, {version_nodots}, {major}, {major_minor});
	// empty when Discovery provides the URL (url_path, github asset,
	// redirect final URL).
	URL string `json:"url,omitempty"`
	// UseFinalURL (redirect discovery): download the URL the redirects
	// ended at.
	UseFinalURL bool `json:"use_final_url,omitempty"`
	MaxMB       int  `json:"max_mb,omitempty"` // default 1024
	// URLPattern (required) is an anchored regex every download URL of the
	// entry must match, with {version} standing for the regex-escaped
	// target version: "^https://github\.com/owner/repo/releases/download/
	// v{version}/App-{version}\.exe$". The agents carry the same pattern
	// (agents/patch_test.go checks it) and refuse any other URL, so a server
	// cannot send a device another file from an allowed host, and when the
	// version is part of the URL, not an older one either. The syntax is
	// the subset that means the same in RE2, .NET and POSIX ERE (zsh).
	URLPattern string `json:"url_pattern"`
	// Hosts (required) are the hosts the download may go through,
	// redirects included (each one also in allowed_hosts). The first is
	// the URL pattern's host.
	Hosts []string `json:"hosts"`
	// RequireSHA256: discovery must find the vendor's SHA-256 and the agent
	// refuses a job without one. Required for downloads from GitHub (a host
	// anyone can publish on).
	RequireSHA256 bool `json:"require_sha256,omitempty"`
}

// URLPatternRE is the URL pattern subset: literals, escaped . + ? ( ),
// classes, groups, ? * + {n} quantifiers and the {version} placeholder.
var URLPatternRE = regexp.MustCompile(`^\^https://[a-z0-9.\\-]+/(?:[A-Za-z0-9/_%=&,~:-]|\\[.+?()]|[.*+?()|\[\]^]|\{version\}|\{[0-9]{1,3}\})*\$$`)

// githubHosts are hosts anyone can publish files on.
var githubHosts = map[string]bool{"github.com": true, "objects.githubusercontent.com": true, "release-assets.githubusercontent.com": true}

// URLRegexp returns the entry's download URL pattern for a version.
func (e *Entry) URLRegexp(version string) (*regexp.Regexp, error) {
	return regexp.Compile(strings.ReplaceAll(e.Download.URLPattern, "{version}", regexp.QuoteMeta(version)))
}

// URLAllowed reports whether rawURL is a download URL of the entry for
// version (the pattern matches and the host is one of the entry's hosts).
func (e *Entry) URLAllowed(rawURL, version string) bool {
	if !VersionRE.MatchString(version) {
		return false
	}
	re, err := e.URLRegexp(version)
	if err != nil || !re.MatchString(rawURL) {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return false
	}
	for _, h := range e.Download.Hosts {
		if strings.EqualFold(u.Hostname(), h) {
			return true
		}
	}
	return false
}

// Installer says how to run the installer silently.
type Installer struct {
	Type          string   `json:"type"`
	Args          []string `json:"args,omitempty"`           // exe only (ArgRE)
	MSIProperties []string `json:"msi_properties,omitempty"` // msi only (MSIPropRE)
	// SuccessCodes besides 0 (3010 and 1641 = success, restart needed,
	// are always accepted for msi).
	SuccessCodes []int `json:"success_codes,omitempty"`
}

// Signer is who must have signed the installer.
type Signer struct {
	// Windows: accepted Authenticode signer names (the certificate's
	// simple name, i.e. its CN, compared case-insensitively). The
	// signature must also be Valid (WinVerifyTrust, trusted chain).
	Subjects []string `json:"subjects,omitempty"`
	// macOS: Developer ID Team ID (pkgutil --check-signature for a pkg,
	// codesign for an app) plus Gatekeeper (spctl) acceptance.
	TeamID string `json:"team_id,omitempty"`
}

//go:embed catalog.json
var embedded []byte

// EmbeddedSHA256 pins catalog.json. Change it in the same reviewed commit
// as the catalog (TestEmbeddedPin prints the new value).
const EmbeddedSHA256 = "e00cfb2a384e3743402626191a51c2bc63c9f96ad0c07295b9b4d93e0557c13b"

var (
	defaultOnce sync.Once
	defaultCat  *Catalog
	defaultErr  error
)

// Default returns the embedded catalog (ErrInvalid when the pin does not
// match or the catalog does not validate: a build problem, caught by tests).
func Default() (*Catalog, error) {
	defaultOnce.Do(func() {
		sum := sha256.Sum256(embedded)
		if got := hex.EncodeToString(sum[:]); got != EmbeddedSHA256 {
			defaultErr = fmt.Errorf("appcatalog: embedded catalog.json has SHA-256 %s, pinned %s: %w", got, EmbeddedSHA256, core.ErrInvalid)
			return
		}
		defaultCat, defaultErr = Load(embedded)
	})
	return defaultCat, defaultErr
}

// EmbeddedJSON returns a copy of the embedded catalog file.
func EmbeddedJSON() []byte { return bytes.Clone(embedded) }

func invalidf(format string, args ...any) error {
	return fmt.Errorf("appcatalog: "+format+": %w", append(args, core.ErrInvalid)...)
}

// Load parses and validates a catalog. Unknown fields are rejected (a
// typo must not silently drop a safety field).
func Load(data []byte) (*Catalog, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Catalog
	if err := dec.Decode(&c); err != nil {
		return nil, invalidf("parse: %v", err)
	}
	if dec.More() {
		return nil, invalidf("unexpected data after the catalog")
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	c.sha256 = hex.EncodeToString(sum[:])
	return &c, nil
}

// SHA256 is the hex SHA-256 of the catalog file.
func (c *Catalog) SHA256() string { return c.sha256 }

func (c *Catalog) validate() error {
	if c.Schema != SchemaVersion {
		return invalidf("schema %d (want %d)", c.Schema, SchemaVersion)
	}
	c.hosts = map[string]bool{}
	for _, h := range c.AllowedHosts {
		if !HostRE.MatchString(h) {
			return invalidf("allowed host %q", h)
		}
		c.hosts[h] = true
	}
	if len(c.Apps) == 0 {
		return invalidf("no apps")
	}
	c.byID = map[string]*Entry{}
	families := map[string]map[string]bool{}
	for i := range c.Apps {
		e := &c.Apps[i]
		if err := c.validateEntry(e); err != nil {
			return err
		}
		if c.byID[e.ID] != nil {
			return invalidf("duplicate id %q", e.ID)
		}
		c.byID[e.ID] = e
		if families[e.App] == nil {
			families[e.App] = map[string]bool{}
		}
		if families[e.App][e.Platform] {
			return invalidf("app %q has two %s entries", e.App, e.Platform)
		}
		families[e.App][e.Platform] = true
	}
	for app := range families {
		if c.byID[app] != nil {
			return invalidf("app family %q is also an entry id", app)
		}
	}
	return nil
}

// HostAllowed reports whether host may be contacted for discovery and
// downloads.
func (c *Catalog) HostAllowed(host string) bool { return c.hosts[strings.ToLower(host)] }

// checkURL validates an https URL (template placeholders allowed when
// template is true) on an allowed host.
func (c *Catalog) checkURL(raw string, template bool) error {
	if template {
		for _, p := range placeholderRE.FindAllString(raw, -1) {
			if !placeholders[p] {
				return fmt.Errorf("placeholder %s not allowed", p)
			}
		}
		raw = placeholderRE.ReplaceAllString(raw, "1")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.User != nil || u.Host == "" || u.Port() != "" {
		return fmt.Errorf("%q: must be https://host/... (no user, no port)", raw)
	}
	if !c.HostAllowed(u.Hostname()) {
		return fmt.Errorf("host %q is not in allowed_hosts", u.Hostname())
	}
	return nil
}

func (c *Catalog) validateEntry(e *Entry) error {
	bad := func(format string, args ...any) error {
		return invalidf("app %q: "+format, append([]any{e.ID}, args...)...)
	}
	if !IDRE.MatchString(e.ID) || !IDRE.MatchString(e.App) {
		return bad("id and app must match %s", IDRE)
	}
	if strings.TrimSpace(e.Name) == "" || len(e.Name) > 120 || strings.TrimSpace(e.Publisher) == "" || len(e.Publisher) > 120 {
		return bad("name and publisher are required (<= 120)")
	}
	if e.Homepage != "" {
		if u, err := url.Parse(e.Homepage); err != nil || u.Scheme != "https" {
			return bad("homepage must be https")
		}
	}
	switch e.Close {
	case CloseNever, ClosePrompt:
	default:
		return bad("close %q (never | prompt)", e.Close)
	}
	for _, p := range e.Processes {
		if !ProcessRE.MatchString(p) {
			return bad("process %q", p)
		}
	}
	if e.Close == ClosePrompt && len(e.Processes) == 0 {
		return bad("close prompt needs processes")
	}
	d := e.Detection
	switch e.Platform {
	case PlatformWindows:
		if d.DisplayName == "" {
			return bad("windows detection needs display_name")
		}
		for _, p := range []string{d.DisplayName, d.Publisher} {
			if p == "" {
				continue
			}
			if !PatternRE.MatchString(p) {
				return bad("detection pattern %q uses characters outside the portable subset", p)
			}
			if _, err := regexp.Compile("(?i)" + p); err != nil {
				return bad("detection pattern %q: %v", p, err)
			}
		}
		if d.BundleID != "" || d.AppPath != "" {
			return bad("bundle_id / app_path are macOS fields")
		}
		switch e.Installer.Type {
		case InstallerMSI, InstallerEXE:
		default:
			return bad("installer %q is not a Windows installer", e.Installer.Type)
		}
		if len(e.Signer.Subjects) == 0 || e.Signer.TeamID != "" {
			return bad("windows entries need signer.subjects (and no team_id)")
		}
		for _, s := range e.Signer.Subjects {
			if strings.TrimSpace(s) == "" || len(s) > 120 || strings.ContainsAny(s, "=\"\n") {
				return bad("signer subject %q (the certificate's simple name, e.g. \"Google LLC\")", s)
			}
		}
		for _, a := range e.Arch {
			if a != "x64" && a != "arm64" && a != "x86" {
				return bad("arch %q", a)
			}
		}
	case PlatformMacOS:
		if !BundleRE.MatchString(d.BundleID) {
			return bad("macos detection needs bundle_id")
		}
		if !strings.HasPrefix(d.AppPath, "/Applications/") || !strings.HasSuffix(d.AppPath, ".app") ||
			strings.Contains(d.AppPath, "..") || strings.ContainsAny(d.AppPath, "\"'`$\\\n") {
			return bad("app_path must be /Applications/<name>.app")
		}
		if d.DisplayName != "" || d.Publisher != "" {
			return bad("display_name / publisher are Windows fields")
		}
		if d.VersionKey != "" && d.VersionKey != "CFBundleShortVersionString" && d.VersionKey != "CFBundleVersion" {
			return bad("version_key %q", d.VersionKey)
		}
		switch e.Installer.Type {
		case InstallerPKG, InstallerDMG, InstallerZIP:
		default:
			return bad("installer %q is not a macOS installer", e.Installer.Type)
		}
		if !TeamIDRE.MatchString(e.Signer.TeamID) || len(e.Signer.Subjects) > 0 {
			return bad("macos entries need signer.team_id (10 characters) and no subjects")
		}
		if len(e.Arch) > 0 {
			return bad("arch is for Windows")
		}
		if len(e.Installer.Args) > 0 || len(e.Installer.MSIProperties) > 0 {
			return bad("macOS installers take no arguments")
		}
	default:
		return bad("platform %q", e.Platform)
	}
	in := e.Installer
	for _, a := range in.Args {
		if !ArgRE.MatchString(a) {
			return bad("installer argument %q", a)
		}
	}
	for _, p := range in.MSIProperties {
		if !MSIPropRE.MatchString(p) {
			return bad("msi property %q", p)
		}
	}
	if in.Type == InstallerMSI && len(in.Args) > 0 {
		return bad("msi takes msi_properties, not args")
	}
	if in.Type == InstallerEXE && len(in.Args) == 0 {
		return bad("exe installers need silent args")
	}
	for _, code := range in.SuccessCodes {
		if code == 0 || code < -2147483648 || code > 4294967295 {
			return bad("success code %d", code)
		}
	}
	if e.Download.MaxMB < 0 || e.Download.MaxMB > 4096 {
		return bad("max_mb")
	}
	if err := c.validateDiscovery(e, bad); err != nil {
		return err
	}
	return c.validateDownload(e, bad)
}

// validateDownload checks the URL pattern, the entry's hosts and the
// SHA-256 rule (GitHub-hosted downloads need the vendor's hash).
func (c *Catalog) validateDownload(e *Entry, bad func(string, ...any) error) error {
	dl := e.Download
	if !URLPatternRE.MatchString(dl.URLPattern) {
		return bad("download url_pattern %q: an anchored https pattern (^https://host/...$) in the portable subset is required", dl.URLPattern)
	}
	if _, err := e.URLRegexp("1.2.3"); err != nil {
		return bad("download url_pattern: %v", err)
	}
	patternHost := strings.ReplaceAll(strings.SplitN(strings.TrimPrefix(dl.URLPattern, "^https://"), "/", 2)[0], `\.`, ".")
	if !HostRE.MatchString(patternHost) || !c.HostAllowed(patternHost) {
		return bad("download url_pattern host %q is not in allowed_hosts", patternHost)
	}
	if len(dl.Hosts) == 0 || dl.Hosts[0] != patternHost {
		return bad("download hosts must start with the url_pattern host %q", patternHost)
	}
	github := false
	for _, h := range dl.Hosts {
		if !c.HostAllowed(h) {
			return bad("download host %q is not in allowed_hosts", h)
		}
		github = github || githubHosts[h]
	}
	if e.Discovery.Type == DiscoverGitHub {
		github = true
	}
	if github && !dl.RequireSHA256 {
		return bad("downloads from GitHub need require_sha256 (anyone can publish there)")
	}
	if dl.RequireSHA256 && e.Discovery.Type != DiscoverGitHub && e.Discovery.SHA256Path == "" {
		return bad("require_sha256 needs a hash from discovery (sha256_path or a github asset digest)")
	}
	if dl.URL != "" {
		// The template, filled in, must be a URL the pattern accepts.
		const v = "1.2.3"
		u, err := e.DownloadURL(v)
		if err != nil || !e.URLAllowed(u, v) {
			return bad("download url %q does not match url_pattern", dl.URL)
		}
	}
	return nil
}

func (c *Catalog) validateDiscovery(e *Entry, bad func(string, ...any) error) error {
	d := e.Discovery
	if d.Regex != "" {
		re, err := regexp.Compile(d.Regex)
		if err != nil || re.NumSubexp() < 1 {
			return bad("discovery regex %q needs one capture group", d.Regex)
		}
	}
	urlFromDiscovery := false
	switch d.Type {
	case DiscoverJSON:
		if d.VersionPath == "" {
			return bad("json discovery needs version_path")
		}
		for _, p := range []string{d.VersionPath, d.URLPath, d.SHA256Path} {
			if p == "" {
				continue
			}
			if _, err := parsePath(p); err != nil {
				return bad("path %q: %v", p, err)
			}
		}
		urlFromDiscovery = d.URLPath != ""
	case DiscoverText:
		if d.Regex == "" {
			return bad("text discovery needs regex")
		}
	case DiscoverRedirect:
		if d.Regex == "" {
			return bad("redirect discovery needs regex")
		}
		urlFromDiscovery = e.Download.UseFinalURL
	case DiscoverGitHub:
		if !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`).MatchString(d.Repo) || d.AssetRegex == "" {
			return bad("github discovery needs repo and asset_regex")
		}
		if _, err := regexp.Compile(strings.ReplaceAll(d.AssetRegex, "{version}", "1")); err != nil {
			return bad("asset_regex: %v", err)
		}
		if !c.HostAllowed("api.github.com") || !c.HostAllowed("github.com") {
			return bad("github discovery needs api.github.com and github.com in allowed_hosts")
		}
		urlFromDiscovery = true
	default:
		return bad("discovery type %q", d.Type)
	}
	if d.Type != DiscoverGitHub {
		if err := c.checkURL(d.URL, false); err != nil {
			return bad("discovery url: %v", err)
		}
	} else if d.URL != "" {
		return bad("github discovery takes repo, not url")
	}
	if e.Download.UseFinalURL && d.Type != DiscoverRedirect {
		return bad("use_final_url needs redirect discovery")
	}
	switch {
	case e.Download.URL != "" && urlFromDiscovery:
		return bad("download url is given twice (template and discovery)")
	case e.Download.URL == "" && !urlFromDiscovery:
		return bad("no download url")
	case e.Download.URL != "":
		if err := c.checkURL(e.Download.URL, true); err != nil {
			return bad("download url: %v", err)
		}
	}
	return nil
}

// Entries returns the entries sorted by name, then platform.
func (c *Catalog) Entries() []Entry {
	out := append([]Entry(nil), c.Apps...)
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Name, out[j].Name) {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].Platform < out[j].Platform
	})
	return out
}

// Get returns the entry with the given ID.
func (c *Catalog) Get(id string) (*Entry, bool) {
	e, ok := c.byID[id]
	if !ok {
		return nil, false
	}
	cp := *e
	return &cp, true
}

// Resolve returns the entry for an ID or an app family on a platform.
func (c *Catalog) Resolve(idOrApp, platform string) (*Entry, bool) {
	if e, ok := c.Get(idOrApp); ok {
		if platform == "" || e.Platform == platform {
			return e, true
		}
		idOrApp = e.App
	}
	for i := range c.Apps {
		if c.Apps[i].App == idOrApp && c.Apps[i].Platform == platform {
			cp := c.Apps[i]
			return &cp, true
		}
	}
	return nil, false
}

// Known reports whether idOrApp is an entry ID or an app family.
func (c *Catalog) Known(idOrApp string) bool {
	if _, ok := c.byID[idOrApp]; ok {
		return true
	}
	for i := range c.Apps {
		if c.Apps[i].App == idOrApp {
			return true
		}
	}
	return false
}

// DownloadURL fills the download template with a version.
func (e *Entry) DownloadURL(version string) (string, error) {
	if !VersionRE.MatchString(version) {
		return "", invalidf("version %q", version)
	}
	major, minor, _ := strings.Cut(version, ".")
	minor, _, _ = strings.Cut(minor, ".")
	mm := major
	if minor != "" {
		mm = major + "." + minor
	}
	r := strings.NewReplacer("{version}", url.PathEscape(version), "{version_nodots}", url.PathEscape(strings.ReplaceAll(version, ".", "")),
		"{major}", url.PathEscape(major), "{major_minor}", url.PathEscape(mm))
	return r.Replace(e.Download.URL), nil
}

// MaxBytes is the largest download the agent accepts for the entry.
func (e *Entry) MaxBytes() int64 {
	mb := e.Download.MaxMB
	if mb == 0 {
		mb = 1024
	}
	return int64(mb) << 20
}
