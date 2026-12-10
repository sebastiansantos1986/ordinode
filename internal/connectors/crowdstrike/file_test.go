package crowdstrike

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const fileHosts = `[
 {"device_id": "aid1", "hostname": "ACME-LT-0001", "serial_number": "ACM1", "platform_name": "Windows", "os_version": "Windows 11",
  "kernel_version": "10.0.26100.7171", "product_type_desc": "Workstation", "agent_version": "7.30.20105.0", "last_seen": "2026-12-01T08:00:00Z"},
 {"device_id": "aid2", "hostname": "ACME-MB-0002", "serial_number": "ACM2", "platform_name": "Mac", "os_version": "Tahoe (26)",
  "major_version": "25", "minor_version": "1", "product_type_desc": "Workstation", "system_product_name": "Mac15,3"},
 {"device_id": "srv", "hostname": "ACME-SRV-01", "platform_name": "Windows", "product_type_desc": "Server"},
 {"device_id": "lnx", "hostname": "build", "platform_name": "Linux"}]`

func TestFileConnector(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crowdstrike.json")
	doc := `{"hosts": ` + fileHosts + `,
	 "applications": [
	  {"id": "a1", "name": "Google Chrome", "version": "140.0.7339.128", "vendor": "Google LLC", "software_type": "application", "host": {"aid": "aid1"}, "installation_paths": ["C:\\Chrome\\chrome.exe"]},
	  {"id": "a2", "name": "Google Chrome", "version": "142.0.7444.176", "vendor": "Google LLC", "software_type": "application", "host": {"aid": "aid1"}},
	  {"id": "a3", "name": "Docs Offline", "software_type": "browser_extension", "browser_extension": true, "host": {"aid": "aid1"}},
	  {"id": "a4", "name": "zoom.us.app", "version": "6.6.6", "software_type": "application", "host": {"aid": "aid2"}}],
	 "vulnerabilities": [
	  {"id": "v1", "aid": "aid1", "status": "open", "cve": {"id": "cve-2025-13223", "severity": "HIGH", "base_score": 8.8, "exploit_status": 90, "is_cisa_kev": true},
	   "apps": [{"product_name_version": "Google Chrome 140.0.7339.128"}], "remediation": {"entities": [{"title": "Update Google Chrome"}]}},
	  {"id": "v1", "aid": "aid1", "status": "open", "cve": {"id": "CVE-2025-13223"}},
	  {"id": "v2", "aid": "aid1", "status": "closed", "cve": {"id": "CVE-2024-7971"}}]}`
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := NewFile(FileConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind() != core.SourceCrowdStrike || !strings.HasSuffix(c.Label(), "(file)") {
		t.Fatal(c.Label())
	}
	recs, err := c.Collect(context.Background(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("records = %d (servers and Linux skipped)", len(recs))
	}
	var raw []json.RawMessage
	json.Unmarshal([]byte(fileHosts), &raw)
	want, _ := NormalizeHost(raw[0])
	w := recs[0]
	if w.SourceID != "aid1" || w.Hostname != want.Hostname || w.OS != want.OS || w.Sensor.Version != "7.30.20105.0" {
		t.Fatalf("host = %+v", w)
	}
	if !w.AppsCollected || len(w.Apps) != 1 || w.Apps[0].Version != "142.0.7444.176" {
		t.Fatalf("apps = %+v (the later record of the same app wins, extensions skipped)", w.Apps)
	}
	if !w.VulnerabilitiesCollected || len(w.Vulnerabilities) != 1 {
		t.Fatalf("vulns = %+v", w.Vulnerabilities)
	}
	v := w.Vulnerabilities[0]
	if v.CVE != "CVE-2025-13223" || !v.KEV || v.Exploit != "Actively used" || v.Score == nil || *v.Score != 8.8 || v.Product != "Google Chrome 140.0.7339.128" {
		t.Fatalf("vuln = %+v", v)
	}
	m := recs[1]
	if m.Platform != "macos" || m.OS.Version != "26.1" || !m.OSApproximate || m.ModelIdentifier != "Mac15,3" || m.Apps[0].Name != "zoom.us" {
		t.Fatalf("mac = %+v", m)
	}
	if !m.VulnerabilitiesCollected || m.Vulnerabilities == nil || len(m.Vulnerabilities) != 0 {
		t.Fatalf("mac vulns = %#v", m.Vulnerabilities)
	}

	// Servers are kept when included.
	c2, _ := NewFile(FileConfig{Path: path, IncludeServers: true})
	if recs, _ := c2.Collect(context.Background(), false, nil); len(recs) != 3 {
		t.Fatalf("with servers: %d", len(recs))
	}

	// Without applications / vulnerabilities those capabilities are disabled.
	os.WriteFile(path, []byte(`{"hosts": `+fileHosts+`}`), 0o644)
	recs, err = c.Collect(context.Background(), false, nil)
	if err != nil || recs[0].AppsCollected || recs[0].VulnerabilitiesCollected {
		t.Fatal(recs, err)
	}
	caps := c.Capabilities()
	if caps[0].State != core.SourceStateOK || caps[1].State != core.SourceStateDisabled || caps[2].State != core.SourceStateDisabled {
		t.Fatalf("caps = %+v", caps)
	}
	os.WriteFile(path, []byte(`{"hosts": [], "vulnerabilities": {}}`), 0o644)
	if _, err := c.Collect(context.Background(), false, nil); err == nil || !strings.Contains(err.Error(), "vulnerabilities") {
		t.Fatal(err)
	}
	if c.Capabilities()[0].State != core.SourceStateError {
		t.Fatal("hosts state after a failure")
	}
}
