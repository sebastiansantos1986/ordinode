package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestFleetDefaults(t *testing.T) {
	c, err := Load(env(map[string]string{"MDM_SERVER_URL": "https://mdm.example.com"}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.AgentAPI || c.PostureStaleDays != 14 || c.PostureSyncMinutes != 30 || c.PostureMinWindowsBuild != 22000 ||
		!c.CVEFeeds || c.CVEMSRCMonths != 36 || c.CVERefreshHours != 24 ||
		!c.IntuneIncludeApps || c.IntuneAppConcurrency != 4 || c.JamfPageSize != 200 ||
		!c.CrowdStrikeApps || !c.CrowdStrikeVulnerabilities || c.CrowdStrikeFullSyncHours != 24 || c.CrowdStrikeIncludeServers {
		t.Fatalf("defaults: %+v", c)
	}
	if c.IntuneConfigured() || c.JamfConfigured() || c.CrowdStrikeConfigured() {
		t.Fatal("connectors configured by default")
	}
	if loc, err := c.PostureLocation(); err != nil || loc != time.Local {
		t.Fatalf("location %v %v", loc, err)
	}
}

// Every new key, set by environment.
func TestFleetEnvKeys(t *testing.T) {
	csFile := writeFile(t, "cs.secret", "cs-secret-from-file\n")
	vars := map[string]string{
		"MDM_SERVER_URL":                     "https://mdm.example.com",
		"MDM_AGENT_API":                      "false",
		"MDM_POSTURE_STALE_DAYS":             "21",
		"MDM_POSTURE_SYNC_MINUTES":           "60",
		"MDM_POSTURE_MIN_MACOS":              "14.0",
		"MDM_POSTURE_LATEST_MACOS":           "26.1",
		"MDM_POSTURE_MIN_WINDOWS_BUILD":      "22621",
		"MDM_POSTURE_LATEST_WINDOWS_BUILD":   "26100",
		"MDM_POSTURE_TIMEZONE":               "Europe/Berlin",
		"MDM_CVE_FEEDS":                      "false",
		"MDM_CVE_MSRC_MONTHS":                "6",
		"MDM_CVE_REFRESH_HOURS":              "12",
		"MDM_INTUNE_TENANT_ID":               "contoso.onmicrosoft.com",
		"MDM_INTUNE_CLIENT_ID":               "intune-client",
		"MDM_INTUNE_CLIENT_SECRET":           "intune-secret-value",
		"MDM_INTUNE_INCLUDE_APPS":            "false",
		"MDM_INTUNE_APP_CONCURRENCY":         "8",
		"MDM_INTUNE_KB_SCRIPT_ID":            "0f8fad5b-d9cb-469f-a165-70867728950e",
		"MDM_JAMF_URL":                       "https://acme.jamfcloud.com/",
		"MDM_JAMF_USERNAME":                  "jamf-reader",
		"MDM_JAMF_PASSWORD":                  "jamf-password-value",
		"MDM_JAMF_PAGE_SIZE":                 "500",
		"MDM_CROWDSTRIKE_CLIENT_ID":          "cs-client",
		"MDM_CROWDSTRIKE_CLIENT_SECRET_FILE": csFile,
		"MDM_CROWDSTRIKE_CLOUD":              "EU-1",
		"MDM_CROWDSTRIKE_INCLUDE_SERVERS":    "true",
		"MDM_CROWDSTRIKE_APPS":               "false",
		"MDM_CROWDSTRIKE_VULNERABILITIES":    "false",
		"MDM_CROWDSTRIKE_FULL_SYNC_HOURS":    "48",
	}
	c, err := Load(env(vars))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"AgentAPI": c.AgentAPI == false, "StaleDays": c.PostureStaleDays == 21, "Sync": c.PostureSyncMinutes == 60,
		"MinMac": c.PostureMinMacOS == "14.0", "LatestMac": c.PostureLatestMacOS == "26.1",
		"MinWin": c.PostureMinWindowsBuild == 22621, "LatestWin": c.PostureLatestWindowsBuild == 26100,
		"TZ": c.PostureTimezone == "Europe/Berlin", "Feeds": !c.CVEFeeds, "MSRC": c.CVEMSRCMonths == 6, "Refresh": c.CVERefreshHours == 12,
		"Intune": c.IntuneConfigured() && !c.IntuneIncludeApps && c.IntuneAppConcurrency == 8 && c.IntuneKBScriptID != "",
		"Jamf":   c.JamfConfigured() && c.JamfURL == "https://acme.jamfcloud.com" && c.JamfPageSize == 500,
		"CS": c.CrowdStrikeConfigured() && c.CrowdStrikeClientSecret == "cs-secret-from-file" && c.CrowdStrikeCloud == "eu-1" &&
			c.CrowdStrikeIncludeServers && !c.CrowdStrikeApps && !c.CrowdStrikeVulnerabilities && c.CrowdStrikeFullSyncHours == 48,
	}
	for k, ok := range want {
		if ok != true {
			t.Errorf("%s not applied: %+v", k, c)
		}
	}
	if loc, err := c.PostureLocation(); err != nil || loc.String() != "Europe/Berlin" {
		t.Fatalf("location %v %v", loc, err)
	}
	// Every env var is listed by EnvNames.
	names := strings.Join(EnvNames(), " ")
	for k := range vars {
		if !strings.Contains(names, k) {
			t.Errorf("EnvNames lacks %s", k)
		}
	}
}

func TestFleetJSONKeysAndSecretFiles(t *testing.T) {
	jamfSecret := writeFile(t, "jamf", "jamf-client-secret\r\n")
	intuneSecret := writeFile(t, "intune", "intune-from-file")
	file := writeFile(t, "c.json", fmt.Sprintf(`{
		"server_url": "https://mdm.example.com",
		"agent_api": false,
		"posture_stale_days": 7, "posture_sync_minutes": 15, "posture_min_macos": "15", "posture_latest_macos": "26.1.1",
		"posture_min_windows_build": 19045, "posture_latest_windows_build": 26200, "posture_timezone": "UTC",
		"cve_feeds": false, "cve_msrc_months": 3, "cve_refresh_hours": 6,
		"intune_tenant_id": "t", "intune_client_id": "c", "intune_client_secret_file": %q,
		"intune_include_apps": false, "intune_app_concurrency": 2, "intune_kb_script_id": "{0F8FAD5B-D9CB-469F-A165-70867728950E}",
		"jamf_url": "https://jamf.example.com", "jamf_client_id": "api", "jamf_client_secret_file": %q, "jamf_page_size": 100,
		"crowdstrike_client_id": "id", "crowdstrike_client_secret": "secret", "crowdstrike_base_url": "https://api.crowdstrike.com",
		"crowdstrike_include_servers": true, "crowdstrike_apps": false, "crowdstrike_vulnerabilities": false, "crowdstrike_full_sync_hours": 12
	}`, intuneSecret, jamfSecret))
	c, err := LoadFile(file, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.AgentAPI || c.PostureStaleDays != 7 || c.PostureSyncMinutes != 15 || c.PostureMinMacOS != "15" ||
		c.PostureLatestMacOS != "26.1.1" || c.PostureMinWindowsBuild != 19045 || c.PostureLatestWindowsBuild != 26200 ||
		c.PostureTimezone != "UTC" || c.CVEFeeds || c.CVEMSRCMonths != 3 || c.CVERefreshHours != 6 ||
		c.IntuneClientSecret != "intune-from-file" || c.IntuneIncludeApps || c.IntuneAppConcurrency != 2 ||
		c.JamfClientSecret != "jamf-client-secret" || c.JamfPageSize != 100 || !c.JamfConfigured() ||
		c.CrowdStrikeBaseURL != "https://api.crowdstrike.com" || !c.CrowdStrikeIncludeServers || c.CrowdStrikeApps ||
		c.CrowdStrikeVulnerabilities || c.CrowdStrikeFullSyncHours != 12 {
		t.Fatalf("file keys: %+v", c)
	}
	// Environment beats the file.
	c, err = LoadFile(file, env(map[string]string{"MDM_POSTURE_STALE_DAYS": "30", "MDM_JAMF_PAGE_SIZE": "1000"}))
	if err != nil || c.PostureStaleDays != 30 || c.JamfPageSize != 1000 {
		t.Fatalf("precedence: %v %+v", err, c)
	}
}

func TestFleetValidation(t *testing.T) {
	base := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com"}
	cases := []struct {
		name string
		set  map[string]string
		key  string
	}{
		{"stale days", map[string]string{"MDM_POSTURE_STALE_DAYS": "0"}, "posture_stale_days"},
		{"sync minimum", map[string]string{"MDM_POSTURE_SYNC_MINUTES": "4"}, "posture_sync_minutes"},
		{"mac version", map[string]string{"MDM_POSTURE_MIN_MACOS": "fifteen"}, "posture_min_macos"},
		{"timezone", map[string]string{"MDM_POSTURE_TIMEZONE": "Mars/Olympus"}, "posture_timezone"},
		{"msrc months", map[string]string{"MDM_CVE_MSRC_MONTHS": "37"}, "cve_msrc_months"},
		{"refresh hours", map[string]string{"MDM_CVE_REFRESH_HOURS": "0"}, "cve_refresh_hours"},
		{"partial intune", map[string]string{"MDM_INTUNE_TENANT_ID": "t", "MDM_INTUNE_CLIENT_ID": "c"}, "intune"},
		{"intune concurrency", map[string]string{"MDM_INTUNE_APP_CONCURRENCY": "11"}, "intune_app_concurrency"},
		{"kb script id", map[string]string{"MDM_INTUNE_KB_SCRIPT_ID": "not-a-guid"}, "intune_kb_script_id"},
		{"jamf without url", map[string]string{"MDM_JAMF_CLIENT_ID": "a", "MDM_JAMF_CLIENT_SECRET": "b"}, "jamf_url"},
		{"jamf http", map[string]string{"MDM_JAMF_URL": "http://jamf.example.com", "MDM_JAMF_USERNAME": "u", "MDM_JAMF_PASSWORD": "p"}, "jamf_url"},
		{"jamf half pair", map[string]string{"MDM_JAMF_URL": "https://j.example.com", "MDM_JAMF_CLIENT_ID": "a"}, "jamf_client_id"},
		{"jamf no creds", map[string]string{"MDM_JAMF_URL": "https://j.example.com"}, "jamf"},
		{"jamf page", map[string]string{"MDM_JAMF_PAGE_SIZE": "10"}, "jamf_page_size"},
		{"cs half", map[string]string{"MDM_CROWDSTRIKE_CLIENT_ID": "a"}, "crowdstrike_client_id"},
		{"cs cloud", map[string]string{"MDM_CROWDSTRIKE_CLOUD": "mars-1"}, "crowdstrike_cloud"},
		{"cs base url", map[string]string{"MDM_CROWDSTRIKE_BASE_URL": "ftp://x"}, "crowdstrike_base_url"},
		{"cs full sync", map[string]string{"MDM_CROWDSTRIKE_FULL_SYNC_HOURS": "169"}, "crowdstrike_full_sync_hours"},
		{"bad bool", map[string]string{"MDM_AGENT_API": "maybe"}, "MDM_AGENT_API"},
		{"secret and file", map[string]string{"MDM_JAMF_PASSWORD": "x", "MDM_JAMF_PASSWORD_FILE": "/nonexistent"}, "jamf_password"},
		{"missing secret file", map[string]string{"MDM_INTUNE_CLIENT_SECRET_FILE": "/nonexistent/secret"}, "intune_client_secret_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vars := map[string]string{}
			for k, v := range base {
				vars[k] = v
			}
			for k, v := range tc.set {
				vars[k] = v
			}
			_, err := Load(env(vars))
			if err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("err = %v, want mention of %s", err, tc.key)
			}
		})
	}
	// http to loopback is accepted (local test servers).
	vars := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com", "MDM_JAMF_URL": "http://127.0.0.1:8081",
		"MDM_JAMF_USERNAME": "u", "MDM_JAMF_PASSWORD": "p"}
	if _, err := Load(env(vars)); err != nil {
		t.Fatal(err)
	}
}

// Secrets never appear in String, GoString, %v / %+v / %#v or the slog
// representation.
func TestFleetSecretsRedacted(t *testing.T) {
	secrets := []string{"admin-token-0123456789", "proxy-secret-0123456789", "pg-password-xyz",
		"intune-secret-xyz", "jamf-secret-xyz", "jamf-password-xyz", "cs-secret-xyz"}
	c, err := Load(env(map[string]string{
		"MDM_SERVER_URL": "https://mdm.example.com", "MDM_ADMIN_TOKEN": secrets[0],
		"MDM_STORE": "postgres", "MDM_POSTGRES_DSN": "postgres://u:" + secrets[2] + "@db/mdm",
		"MDM_INTUNE_TENANT_ID": "t", "MDM_INTUNE_CLIENT_ID": "c", "MDM_INTUNE_CLIENT_SECRET": secrets[3],
		"MDM_JAMF_URL": "https://j.example.com", "MDM_JAMF_CLIENT_ID": "a", "MDM_JAMF_CLIENT_SECRET": secrets[4],
		"MDM_JAMF_USERNAME": "u", "MDM_JAMF_PASSWORD": secrets[5],
		"MDM_CROWDSTRIKE_CLIENT_ID": "id", "MDM_CROWDSTRIKE_CLIENT_SECRET": secrets[6],
	}))
	if err != nil {
		t.Fatal(err)
	}
	c.ClientCertProxySecret = secrets[1]
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cfg", "config", c)
	outputs := map[string]string{
		"String": c.String(), "GoString": c.GoString(), "%v": fmt.Sprintf("%v", c), "%+v": fmt.Sprintf("%+v", *c),
		"%#v": fmt.Sprintf("%#v", c), "%s": fmt.Sprintf("%s", c), "slog": logBuf.String(),
	}
	for name, out := range outputs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s leaks %q: %s", name, s, out)
			}
		}
	}
	if !strings.Contains(outputs["String"], "IntuneClientSecret:[redacted]") || !strings.Contains(outputs["String"], "JamfURL:https://j.example.com") {
		t.Fatalf("String: %s", outputs["String"])
	}
	if !strings.Contains(logBuf.String(), `"crowdstrike":true`) {
		t.Fatalf("slog lacks connector state: %s", logBuf.String())
	}
	// Redacted leaves the original untouched.
	if c.JamfPassword != secrets[5] {
		t.Fatal("Redacted modified the config")
	}
}
