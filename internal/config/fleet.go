package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// CrowdStrikeClouds are the accepted crowdstrike_cloud values (the
// connector maps them to API hosts; internal/server checks both lists agree).
var CrowdStrikeClouds = []string{"us-1", "us-2", "eu-1", "us-gov-1", "us-gov-2"}

const redacted = "[redacted]"

// secretFile pairs a secret with its *_file variant.
type secretFile struct {
	key    string
	secret *string
	file   *string
}

func (c *Config) secretFiles() []secretFile {
	return []secretFile{
		{"intune_client_secret", &c.IntuneClientSecret, &c.IntuneClientSecretFile},
		{"jamf_client_secret", &c.JamfClientSecret, &c.JamfClientSecretFile},
		{"jamf_password", &c.JamfPassword, &c.JamfPasswordFile},
		{"crowdstrike_client_secret", &c.CrowdStrikeClientSecret, &c.CrowdStrikeClientSecretFile},
		{"nvd_api_key", &c.NVDAPIKey, &c.NVDAPIKeyFile},
	}
}

// readSecretFiles loads every *_file secret once (trailing newline
// removed). Setting a secret and its file is an error, so it is always
// clear which one is used.
func (c *Config) readSecretFiles() error {
	for _, s := range c.secretFiles() {
		path := strings.TrimSpace(*s.file)
		if path == "" {
			continue
		}
		if *s.secret != "" {
			return fmt.Errorf("config: %s: set either %s or %s_file, not both", s.key, s.key, s.key)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			// The path is not secret; the content never appears in errors.
			return fmt.Errorf("config: %s_file: %w", s.key, err)
		}
		v := strings.TrimRight(string(b), "\r\n")
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("config: %s_file: %s is empty", s.key, path)
		}
		*s.secret = v
	}
	return nil
}

// IntuneConfigured reports whether tenant, client ID and secret are set.
func (c *Config) IntuneConfigured() bool {
	return c.IntuneTenantID != "" && c.IntuneClientID != "" && c.IntuneClientSecret != ""
}

// JamfConfigured reports whether the URL and a credential pair are set.
func (c *Config) JamfConfigured() bool {
	return c.JamfURL != "" && ((c.JamfClientID != "" && c.JamfClientSecret != "") ||
		(c.JamfUsername != "" && c.JamfPassword != ""))
}

// CrowdStrikeConfigured reports whether the API client is set.
func (c *Config) CrowdStrikeConfigured() bool {
	return c.CrowdStrikeClientID != "" && c.CrowdStrikeClientSecret != ""
}

// FileSourcesConfigured reports whether the sources are read from local
// files (MDM_DEMO_DATA_DIR or any MDM_*_FILE) instead of the vendor APIs.
func (c *Config) FileSourcesConfigured() bool {
	return c.DemoDataDir != "" || c.JamfFile != "" || c.IntuneFile != "" || c.CrowdStrikeFile != ""
}

// JamfFilePath is the Jamf source file ("" when Jamf is not file-backed).
func (c *Config) JamfFilePath() string { return c.sourceFile(c.JamfFile, "jamf.json") }

// IntuneFilePath is the Intune source file ("" when not file-backed).
func (c *Config) IntuneFilePath() string { return c.sourceFile(c.IntuneFile, "intune.json") }

// CrowdStrikeFilePath is the CrowdStrike source file ("" when not
// file-backed).
func (c *Config) CrowdStrikeFilePath() string {
	return c.sourceFile(c.CrowdStrikeFile, "crowdstrike.json")
}

func (c *Config) sourceFile(explicit, name string) string {
	if explicit != "" {
		return filepath.Clean(explicit)
	}
	if c.DemoDataDir != "" {
		return filepath.Join(c.DemoDataDir, name)
	}
	return ""
}

// liveConnectorSettings names the live connector settings that are set.
func (c *Config) liveConnectorSettings() []string {
	var out []string
	for _, s := range []struct {
		key string
		set bool
	}{
		{"intune_tenant_id", c.IntuneTenantID != ""},
		{"intune_client_id", c.IntuneClientID != ""},
		{"intune_client_secret", c.IntuneClientSecret != "" || c.IntuneClientSecretFile != ""},
		{"intune_kb_script_id", c.IntuneKBScriptID != ""},
		{"jamf_url", c.JamfURL != ""},
		{"jamf_client_id", c.JamfClientID != ""},
		{"jamf_client_secret", c.JamfClientSecret != "" || c.JamfClientSecretFile != ""},
		{"jamf_username", c.JamfUsername != ""},
		{"jamf_password", c.JamfPassword != "" || c.JamfPasswordFile != ""},
		{"crowdstrike_client_id", c.CrowdStrikeClientID != ""},
		{"crowdstrike_client_secret", c.CrowdStrikeClientSecret != "" || c.CrowdStrikeClientSecretFile != ""},
		{"crowdstrike_cloud", c.CrowdStrikeCloud != ""},
		{"crowdstrike_base_url", c.CrowdStrikeBaseURL != ""},
		{"jamf_deploy", c.JamfDeploy},
		{"intune_write", c.IntuneWrite},
		{"app_patching_tools", c.AppPatchingTools},
	} {
		if s.set {
			out = append(out, s.key)
		}
	}
	return out
}

// validateFileSources: file sources are exclusive with every live
// connector setting (and with Jamf / Intune writes, including app
// patching through them), so a server in demo mode can never reach a real
// tenant.
func (c *Config) validateFileSources(bad func(key, format string, args ...any)) {
	if !c.FileSourcesConfigured() {
		return
	}
	if live := c.liveConnectorSettings(); len(live) > 0 {
		bad("demo_data_dir", "file sources (MDM_DEMO_DATA_DIR / MDM_JAMF_FILE / MDM_INTUNE_FILE / MDM_CROWDSTRIKE_FILE) cannot be combined with live connector settings; unset: %s", strings.Join(live, ", "))
	}
	if c.DemoDataDir != "" {
		if !filepath.IsAbs(c.DemoDataDir) {
			bad("demo_data_dir", "%q must be an absolute path", c.DemoDataDir)
		} else if st, err := os.Stat(c.DemoDataDir); err != nil {
			bad("demo_data_dir", "%v", err)
		} else if !st.IsDir() {
			bad("demo_data_dir", "%s is not a directory", c.DemoDataDir)
		}
	}
	for _, f := range [][2]string{{"jamf_file", c.JamfFile}, {"intune_file", c.IntuneFile}, {"crowdstrike_file", c.CrowdStrikeFile}} {
		key, p := f[0], f[1]
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) {
			bad(key, "%q must be an absolute path", p)
		} else if st, err := os.Stat(p); err == nil && st.IsDir() {
			bad(key, "%s is a directory", p)
		}
	}
}

// PostureLocation returns the calendar of the daily posture history
// (posture_timezone; "" or "local" -> time.Local).
func (c *Config) PostureLocation() (*time.Location, error) {
	switch c.PostureTimezone {
	case "", "local", "Local":
		return time.Local, nil
	}
	return time.LoadLocation(c.PostureTimezone)
}

var (
	versionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)
	guidRe    = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)
)

// validateFleet checks the agent / posture / feeds / connector keys.
func (c *Config) validateFleet(bad func(key, format string, args ...any)) {
	between := func(key string, v, lo, hi int) {
		if v < lo || v > hi {
			bad(key, "%d: want %d..%d", v, lo, hi)
		}
	}
	between("posture_stale_days", c.PostureStaleDays, 1, 365)
	between("posture_sync_minutes", c.PostureSyncMinutes, 5, 1440)
	between("posture_min_windows_build", c.PostureMinWindowsBuild, 0, 100000)
	between("posture_latest_windows_build", c.PostureLatestWindowsBuild, 0, 100000)
	for key, v := range map[string]string{"posture_min_macos": c.PostureMinMacOS, "posture_latest_macos": c.PostureLatestMacOS} {
		if v != "" && !versionRe.MatchString(v) {
			bad(key, "%q: want a version such as 15.0 or 15.4.1", v)
		}
	}
	if _, err := c.PostureLocation(); err != nil {
		bad("posture_timezone", "%q: %v", c.PostureTimezone, err)
	}
	between("cve_msrc_months", c.CVEMSRCMonths, 1, 36)
	between("cve_refresh_hours", c.CVERefreshHours, 1, 720)

	// Intune: all or nothing.
	if n := countSet(c.IntuneTenantID, c.IntuneClientID, c.IntuneClientSecret); n > 0 && n < 3 {
		bad("intune", "set intune_tenant_id, intune_client_id and intune_client_secret together")
	}
	between("intune_app_concurrency", c.IntuneAppConcurrency, 1, 10)
	if c.IntuneKBScriptID != "" && !guidRe.MatchString(c.IntuneKBScriptID) {
		bad("intune_kb_script_id", "%q is not a GUID", c.IntuneKBScriptID)
	}

	// Jamf: URL plus one complete credential pair.
	jamfCreds := countSet(c.JamfClientID, c.JamfClientSecret, c.JamfUsername, c.JamfPassword)
	if c.JamfURL != "" || jamfCreds > 0 {
		if c.JamfURL == "" {
			bad("jamf_url", "required when Jamf credentials are set")
		} else if err := checkConnectorURL(c.JamfURL); err != nil {
			bad("jamf_url", "%v", err)
		}
		if (c.JamfClientID == "") != (c.JamfClientSecret == "") {
			bad("jamf_client_id/jamf_client_secret", "set both or neither")
		}
		if (c.JamfUsername == "") != (c.JamfPassword == "") {
			bad("jamf_username/jamf_password", "set both or neither")
		}
		if c.JamfClientID == "" && c.JamfUsername == "" {
			bad("jamf", "set jamf_client_id + jamf_client_secret (API client) or jamf_username + jamf_password")
		}
	}
	between("jamf_page_size", c.JamfPageSize, 50, 1000)

	// CrowdStrike.
	if (c.CrowdStrikeClientID == "") != (c.CrowdStrikeClientSecret == "") {
		bad("crowdstrike_client_id/crowdstrike_client_secret", "set both or neither")
	}
	if c.CrowdStrikeCloud != "" {
		ok := false
		for _, v := range CrowdStrikeClouds {
			ok = ok || v == c.CrowdStrikeCloud
		}
		if !ok {
			bad("crowdstrike_cloud", "%q: want one of %s (or empty for autodetection)", c.CrowdStrikeCloud, strings.Join(CrowdStrikeClouds, ", "))
		}
	}
	if c.CrowdStrikeBaseURL != "" {
		if err := checkConnectorURL(c.CrowdStrikeBaseURL); err != nil {
			bad("crowdstrike_base_url", "%v", err)
		}
	}
	between("crowdstrike_full_sync_hours", c.CrowdStrikeFullSyncHours, 1, 168)

	c.validateFileSources(bad)
}

func countSet(vs ...string) int {
	n := 0
	for _, v := range vs {
		if v != "" {
			n++
		}
	}
	return n
}

// checkConnectorURL requires an absolute https URL without credentials,
// query or fragment (http only for loopback hosts, e.g. local tests).
func checkConnectorURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q must not contain user info, query or fragment", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("%q must use https", raw)
}

// String renders the configuration with every secret redacted (fmt %v and
// %s, so a stray log or error message cannot leak credentials).
func (c Config) String() string {
	type plain Config // no methods: no recursion
	r := plain(c.Redacted())
	return fmt.Sprintf("config.Config%+v", r)
}

// GoString implements fmt.GoStringer (%#v) with secrets redacted.
func (c Config) GoString() string { return c.String() }

// Redacted returns a copy whose secrets are replaced by "[redacted]" (empty
// secrets stay empty, so "configured or not" remains visible).
func (c Config) Redacted() Config {
	for _, p := range []*string{
		&c.AdminToken, &c.ClientCertProxySecret, &c.PostgresDSN,
		&c.IntuneClientSecret, &c.JamfClientSecret, &c.JamfPassword, &c.CrowdStrikeClientSecret, &c.NVDAPIKey,
	} {
		if *p != "" {
			*p = redacted
		}
	}
	return c
}
