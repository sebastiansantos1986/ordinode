package config

import (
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
