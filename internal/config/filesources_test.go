package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileSourcePaths(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com", "MDM_DEMO_DATA_DIR": dir + "/",
		"MDM_CROWDSTRIKE_FILE": "/elsewhere/cs.json", "MDM_CROWDSTRIKE_INCLUDE_SERVERS": "true"}
	c, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if !c.FileSourcesConfigured() || c.JamfConfigured() || c.IntuneConfigured() || c.CrowdStrikeConfigured() {
		t.Fatal("file mode flags")
	}
	if c.JamfFilePath() != filepath.Join(dir, "jamf.json") || c.IntuneFilePath() != filepath.Join(dir, "intune.json") || c.CrowdStrikeFilePath() != "/elsewhere/cs.json" {
		t.Fatal(c.JamfFilePath(), c.IntuneFilePath(), c.CrowdStrikeFilePath())
	}
	if s := c.String(); !strings.Contains(s, "DemoDataDir:"+dir) {
		t.Fatal(s)
	}

	none, err := Load(func(k string) string { return map[string]string{"MDM_SERVER_URL": "https://mdm.example.com"}[k] })
	if err != nil {
		t.Fatal(err)
	}
	if none.FileSourcesConfigured() || none.JamfFilePath() != "" || none.IntuneFilePath() != "" || none.CrowdStrikeFilePath() != "" {
		t.Fatal("file sources without settings")
	}

	// File paths must be absolute and not directories.
	for k, v := range map[string]string{"MDM_JAMF_FILE": "jamf.json", "MDM_INTUNE_FILE": dir} {
		env := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com", k: v}
		if _, err := Load(func(k string) string { return env[k] }); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}

// Every Jamf / Intune / CrowdStrike setting that can point the server at a
// real tenant or let it write there (and MDM_APP_PATCHING_TOOLS) must be
// refused in file mode. Iterating EnvNames makes a new MDM_JAMF_* /
// MDM_INTUNE_* / MDM_CROWDSTRIKE_* variable fail here until it is either
// added to liveConnectorSettings or listed as a harmless tuning knob.
func TestFileSourcesRefuseEveryLiveSetting(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("s3cret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Tuning knobs of the live connectors: they reach nothing by themselves.
	harmless := map[string]bool{
		"MDM_JAMF_PAGE_SIZE": true, "MDM_INTUNE_INCLUDE_APPS": true, "MDM_INTUNE_APP_CONCURRENCY": true,
		"MDM_CROWDSTRIKE_INCLUDE_SERVERS": true, "MDM_CROWDSTRIKE_APPS": true,
		"MDM_CROWDSTRIKE_VULNERABILITIES": true, "MDM_CROWDSTRIKE_FULL_SYNC_HOURS": true,
		// The file sources themselves.
		"MDM_JAMF_FILE": true, "MDM_INTUNE_FILE": true, "MDM_CROWDSTRIKE_FILE": true,
	}
	values := map[string]string{
		"MDM_JAMF_URL":             "https://acme.jamfcloud.com",
		"MDM_INTUNE_KB_SCRIPT_ID":  "0f8fad5b-d9cb-469f-a165-70867728950e",
		"MDM_CROWDSTRIKE_CLOUD":    "eu-1",
		"MDM_CROWDSTRIKE_BASE_URL": "https://api.eu-1.crowdstrike.com",
		"MDM_JAMF_DEPLOY":          "true",
		"MDM_INTUNE_WRITE":         "true",
		"MDM_APP_PATCHING_TOOLS":   "true",
	}
	checked := 0
	for _, name := range EnvNames() {
		live := strings.HasPrefix(name, "MDM_JAMF_") || strings.HasPrefix(name, "MDM_INTUNE_") ||
			strings.HasPrefix(name, "MDM_CROWDSTRIKE_") || name == "MDM_APP_PATCHING_TOOLS"
		if !live || harmless[name] {
			continue
		}
		v, ok := values[name]
		switch {
		case ok:
		case strings.HasSuffix(name, "_FILE"):
			v = secret
		default:
			v = "x"
		}
		env := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com", "MDM_DEMO_DATA_DIR": dir, name: v}
		_, err := Load(func(k string) string { return env[k] })
		if err == nil || !strings.Contains(err.Error(), "cannot be combined with live connector settings") {
			t.Errorf("%s=%s with MDM_DEMO_DATA_DIR: err = %v", name, v, err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: secret in error: %v", name, err)
		}
		checked++
	}
	if checked < 20 {
		t.Fatalf("only %d settings checked", checked)
	}
}
