package agentinstall

import (
	"encoding/xml"
	"errors"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const (
	testSHA    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSecret = "ticket:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_xyz"
	testServer = "https://mdm.example.com"
)

func macPkg() core.AgentPackage {
	return core.AgentPackage{Platform: core.PlatformMacOS, Version: "2.0.0", URL: "https://dl.example.com/agent.pkg",
		SHA256: testSHA, SizeBytes: 123456, BundleIdentifier: "com.ordinode.agent", TeamID: "ABCDE12345"}
}

func winPkg() core.AgentPackage {
	return core.AgentPackage{Platform: core.PlatformWindows, Version: "2.0.0.0", URL: "https://dl.example.com/agent.msi",
		SHA256: testSHA, SizeBytes: 4096, ProductCode: "{af9257ba-6bbd-4624-aa9b-0182d50292c3}", Publisher: "CN=Example"}
}

func TestValidatePackageRejectsHTTP(t *testing.T) {
	err := ValidatePackage(core.AgentPackage{Platform: core.PlatformWindows, URL: "http://x/agent.msi"})
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestValidatePackage(t *testing.T) {
	if err := ValidatePackage(macPkg()); err != nil {
		t.Fatalf("mac: %v", err)
	}
	if err := ValidatePackage(winPkg()); err != nil {
		t.Fatalf("win: %v", err)
	}
	bad := map[string]func() core.AgentPackage{
		"no platform":    func() core.AgentPackage { p := macPkg(); p.Platform = ""; return p },
		"http url":       func() core.AgentPackage { p := macPkg(); p.URL = "http://dl.example.com/a.pkg"; return p },
		"relative url":   func() core.AgentPackage { p := macPkg(); p.URL = "/a.pkg"; return p },
		"url with creds": func() core.AgentPackage { p := macPkg(); p.URL = "https://u:p@dl.example.com/a.pkg"; return p },
		"url with quote": func() core.AgentPackage { p := winPkg(); p.URL = `https://dl.example.com/a".msi`; return p },
		"url with space": func() core.AgentPackage { p := winPkg(); p.URL = "https://dl.example.com/a b.msi"; return p },
		"short sha":      func() core.AgentPackage { p := macPkg(); p.SHA256 = "abc"; return p },
		"upper sha":      func() core.AgentPackage { p := macPkg(); p.SHA256 = strings.ToUpper(testSHA); return p },
		"non-hex sha":    func() core.AgentPackage { p := macPkg(); p.SHA256 = strings.Repeat("g", 64); return p },
		"zero size":      func() core.AgentPackage { p := macPkg(); p.SizeBytes = 0; return p },
		"no version":     func() core.AgentPackage { p := macPkg(); p.Version = ""; return p },
		"mac no bundle":  func() core.AgentPackage { p := macPkg(); p.BundleIdentifier = ""; return p },
		"mac bad team":   func() core.AgentPackage { p := macPkg(); p.TeamID = "abc"; return p },
		"win no product": func() core.AgentPackage { p := winPkg(); p.ProductCode = ""; return p },
		"win product braces": func() core.AgentPackage {
			p := winPkg()
			p.ProductCode = "af9257ba-6bbd-4624-aa9b-0182d50292c3"
			return p
		},
		"win product bad": func() core.AgentPackage {
			p := winPkg()
			p.ProductCode = "{af9257ba-6bbd-4624-aa9b-0182d50292cZ}"
			return p
		},
		"win publisher ctrl": func() core.AgentPackage { p := winPkg(); p.Publisher = "a\nb"; return p },
	}
	for name, f := range bad {
		if err := ValidatePackage(f()); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func decode(t *testing.T, b []byte) (string, map[string]any) {
	t.Helper()
	var top map[string]any
	if err := plist.Unmarshal(b, &top); err != nil {
		t.Fatalf("plist: %v", err)
	}
	uuid, _ := top["CommandUUID"].(string)
	cmd, _ := top["Command"].(map[string]any)
	return uuid, cmd
}

func TestApplePayloadInstallAgent(t *testing.T) {
	req := core.AgentInstallRequest{Package: macPkg(), ServerURL: testServer, EnrollmentSecret: testSecret}
	b, err := ApplePayload("CMD-1", core.CommandInstallAgent, req)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), testSecret) || strings.Contains(string(b), "ticket:") {
		t.Fatal("InstallAgent payload must not carry the enrollment secret")
	}
	uuid, cmd := decode(t, b)
	if uuid != "CMD-1" || cmd["RequestType"] != "InstallEnterpriseApplication" {
		t.Fatalf("uuid=%q cmd=%v", uuid, cmd)
	}
	man, _ := cmd["Manifest"].(map[string]any)
	items, _ := man["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items = %v", man)
	}
	item := items[0].(map[string]any)
	asset := item["assets"].([]any)[0].(map[string]any)
	if asset["kind"] != "software-package" || asset["url"] != "https://dl.example.com/agent.pkg" ||
		asset["sha256-size"] != int64(123456) || asset["sha256s"].([]any)[0] != testSHA {
		t.Errorf("asset = %v", asset)
	}
	meta := item["metadata"].(map[string]any)
	if meta["kind"] != "software" || meta["bundle-identifier"] != "com.ordinode.agent" || meta["bundle-version"] != "2.0.0" || meta["title"] != "Ordinode Agent" {
		t.Errorf("metadata = %v", meta)
	}
	// Wrong platform / invalid package.
	if _, err := ApplePayload("CMD-1", core.CommandInstallAgent, core.AgentInstallRequest{Package: winPkg()}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("windows package on mac: %v", err)
	}
	if _, err := ApplePayload("", core.CommandInstallAgent, req); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("empty uuid: %v", err)
	}
	if _, err := ApplePayload("C", core.CommandDeviceInformation, req); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("other type: %v", err)
	}
}

func TestApplePayloadInstallAgentConfig(t *testing.T) {
	req := core.AgentInstallRequest{Package: macPkg(), ServerURL: testServer, EnrollmentSecret: testSecret}
	b, err := ApplePayload("CMD-2", core.CommandInstallAgentConfig, req)
	if err != nil {
		t.Fatal(err)
	}
	uuid, cmd := decode(t, b)
	if uuid != "CMD-2" || cmd["RequestType"] != "InstallProfile" {
		t.Fatalf("uuid=%q cmd=%v", uuid, cmd)
	}
	profile, ok := cmd["Payload"].([]byte)
	if !ok {
		t.Fatalf("Payload is %T", cmd["Payload"])
	}
	var top map[string]any
	if err := plist.Unmarshal(profile, &top); err != nil {
		t.Fatal(err)
	}
	if top["PayloadIdentifier"] != AgentPreferenceDomain+".config" || top["PayloadType"] != "Configuration" ||
		top["PayloadOrganization"] != DefaultOrganization || top["PayloadScope"] != "System" {
		t.Errorf("profile = %v", top)
	}
	pl := top["PayloadContent"].([]any)[0].(map[string]any)
	if pl["PayloadType"] != "com.apple.ManagedClient.preferences" {
		t.Errorf("payload = %v", pl)
	}
	dom := pl["PayloadContent"].(map[string]any)[AgentPreferenceDomain].(map[string]any)
	set := dom["Forced"].([]any)[0].(map[string]any)["mcx_preference_settings"].(map[string]any)
	if set["ServerURL"] != testServer || set["EnrollmentToken"] != testSecret {
		t.Errorf("settings = %v", set)
	}
	// Deterministic.
	b2, _ := ApplePayload("CMD-2", core.CommandInstallAgentConfig, req)
	if string(b) != string(b2) {
		t.Error("payload not deterministic")
	}
	for name, r := range map[string]core.AgentInstallRequest{
		"no server":    {ServerURL: "", EnrollmentSecret: testSecret},
		"http server":  {ServerURL: "http://mdm.example.com", EnrollmentSecret: testSecret},
		"bad secret":   {ServerURL: testServer, EnrollmentSecret: `abcdefghijklmnop" X=<&>`},
		"short secret": {ServerURL: testServer, EnrollmentSecret: "abc"},
	} {
		if _, err := ApplePayload("C", core.CommandInstallAgentConfig, r); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without a secret: the scrubbed profile (same identifier, replaces the
	// installed one) keeps the server URL and drops EnrollmentToken.
	sb, err := ApplePayload("CMD-3", core.CommandInstallAgentConfig, core.AgentInstallRequest{ServerURL: testServer})
	if err != nil {
		t.Fatal(err)
	}
	_, scmd := decode(t, sb)
	var stop map[string]any
	if err := plist.Unmarshal(scmd["Payload"].([]byte), &stop); err != nil {
		t.Fatal(err)
	}
	sset := stop["PayloadContent"].([]any)[0].(map[string]any)["PayloadContent"].(map[string]any)[AgentPreferenceDomain].(map[string]any)["Forced"].([]any)[0].(map[string]any)["mcx_preference_settings"].(map[string]any)
	if _, has := sset["EnrollmentToken"]; has || sset["ServerURL"] != testServer || stop["PayloadIdentifier"] != top["PayloadIdentifier"] {
		t.Fatalf("scrubbed profile = %v / %v", stop, sset)
	}
	if strings.Contains(string(scmd["Payload"].([]byte)), "ticket:") {
		t.Fatal("scrubbed profile carries a ticket")
	}
}

func TestAgentConfigProfileOrganization(t *testing.T) {
	b, err := AgentConfigProfile(testServer, testSecret, "Acme <&> Inc")
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := plist.Unmarshal(b, &top); err != nil {
		t.Fatal(err)
	}
	if top["PayloadOrganization"] != "Acme <&> Inc" {
		t.Errorf("org = %v", top["PayloadOrganization"])
	}
}

type msiJob struct {
	ID      string `xml:"id,attr"`
	Product struct {
		Version     string `xml:"Version,attr"`
		ContentURL  string `xml:"Download>ContentURLList>ContentURL"`
		FileHash    string `xml:"Validation>FileHash"`
		Enforcement struct {
			CommandLine   string `xml:"CommandLine"`
			TimeOut       int    `xml:"TimeOut"`
			RetryCount    int    `xml:"RetryCount"`
			RetryInterval int    `xml:"RetryInterval"`
		} `xml:"Enforcement"`
	} `xml:"Product"`
}

func TestWindowsOps(t *testing.T) {
	req := core.AgentInstallRequest{Package: winPkg(), ServerURL: testServer, EnrollmentSecret: testSecret}
	ops, err := WindowsOps(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 2 {
		t.Fatalf("ops = %+v", ops)
	}
	loc := "./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/%7BAF9257BA-6BBD-4624-AA9B-0182D50292C3%7D/DownloadInstall"
	if ops[0].Verb != core.VerbAdd || ops[0].LocURI != loc || ops[0].Format != "node" || ops[0].Data != "" {
		t.Errorf("op0 = %+v", ops[0])
	}
	if ops[1].Verb != core.VerbExec || ops[1].LocURI != loc || ops[1].Format != "xml" || ops[1].Type != "text/plain" {
		t.Errorf("op1 = %+v", ops[1])
	}
	var job msiJob
	if err := xml.Unmarshal([]byte(ops[1].Data), &job); err != nil {
		t.Fatalf("MsiInstallJob: %v\n%s", err, ops[1].Data)
	}
	if job.ID != "{AF9257BA-6BBD-4624-AA9B-0182D50292C3}" || job.Product.Version != "2.0.0.0" ||
		job.Product.ContentURL != "https://dl.example.com/agent.msi" || job.Product.FileHash != strings.ToUpper(testSHA) {
		t.Errorf("job = %+v", job)
	}
	e := job.Product.Enforcement
	if e.CommandLine != `/quiet SERVERURL="https://mdm.example.com" ENROLLMENTTOKEN="`+testSecret+`"` ||
		e.TimeOut != 10 || e.RetryCount != 3 || e.RetryInterval != 5 {
		t.Errorf("enforcement = %+v", e)
	}
}

func TestWindowsOpsEscaping(t *testing.T) {
	// A URL with XML specials parses back to exactly itself (escaped, not injected).
	p := winPkg()
	p.URL = "https://dl.example.com/agent.msi?a=1&b=<x>"
	server := "https://mdm.example.com/base?x=1&y=<z>"
	ops, err := WindowsOps(core.AgentInstallRequest{Package: p, ServerURL: server, EnrollmentSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ops[1].Data, "<x>") || strings.Contains(ops[1].Data, "&b") {
		t.Fatalf("unescaped data: %s", ops[1].Data)
	}
	var job msiJob
	if err := xml.Unmarshal([]byte(ops[1].Data), &job); err != nil {
		t.Fatal(err)
	}
	if job.Product.ContentURL != p.URL || !strings.Contains(job.Product.Enforcement.CommandLine, `SERVERURL="`+server+`"`) {
		t.Errorf("round trip: %+v", job)
	}
	// Anything that could break out of a quoted MSI property is refused.
	for name, r := range map[string]core.AgentInstallRequest{
		"quote in token":    {Package: winPkg(), ServerURL: testServer, EnrollmentSecret: `abcdefghijklmnopq" EXTRA="1`},
		"specials in token": {Package: winPkg(), ServerURL: testServer, EnrollmentSecret: "abcdefghijklmnop<&>"},
		"space in token":    {Package: winPkg(), ServerURL: testServer, EnrollmentSecret: "abcdefghijklmnop qrs"},
		"quote in server":   {Package: winPkg(), ServerURL: `https://mdm.example.com/"x`, EnrollmentSecret: testSecret},
		"http server":       {Package: winPkg(), ServerURL: "http://mdm.example.com", EnrollmentSecret: testSecret},
		"mac package":       {Package: macPkg(), ServerURL: testServer, EnrollmentSecret: testSecret},
		"no secret":         {Package: winPkg(), ServerURL: testServer},
	} {
		if _, err := WindowsOps(r); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestXMLEscape(t *testing.T) {
	if got := xmlEscape(`<a&"b'>` + "\x01"); got != "&lt;a&amp;&quot;b&apos;&gt;" {
		t.Errorf("got %q", got)
	}
}
