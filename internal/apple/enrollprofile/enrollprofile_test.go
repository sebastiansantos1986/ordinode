package enrollprofile

import (
	"bytes"
	"crypto/x509"
	"errors"
	"regexp"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

const topic = "com.apple.mgmt.External.0c1f7b4e-5e2a-4d8a-9a43-8a1c2b3d4e5f"

func baseOptions() Options {
	base := "https://mdm.example.com"
	return Options{
		Identifier:          "com.example.mdm.enroll",
		Organization:        "Example Corp",
		Description:         "Enroll in Example MDM",
		ServerURL:           core.JoinURL(base, core.PathAppleConnect),
		CheckInURL:          core.JoinURL(base, core.PathAppleCheckin),
		Topic:               topic,
		SignMessage:         true,
		CheckOutWhenRemoved: true,
		SCEP: SCEPOptions{
			URL:       core.JoinURL(base, core.PathSCEP),
			Challenge: "s3cret-challenge",
		},
	}
}

func decode(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	err := plist.Unmarshal(data, &m)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("Unmarshal: %v\n%s", err, data)
	}
	return m
}

func generate(t *testing.T, o Options) []byte {
	t.Helper()
	out, err := Generate(o)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return out
}

func payloads(t *testing.T, m map[string]any) map[string][]map[string]any {
	t.Helper()
	arr, ok := m["PayloadContent"].([]any)
	if !ok {
		t.Fatalf("PayloadContent %T", m["PayloadContent"])
	}
	byType := map[string][]map[string]any{}
	for i, p := range arr {
		pm, ok := p.(map[string]any)
		if !ok {
			t.Fatalf("payload %d is %T", i, p)
		}
		typ, _ := pm["PayloadType"].(string)
		byType[typ] = append(byType[typ], pm)
	}
	return byType
}

func asInt(t *testing.T, v any) int64 {
	t.Helper()
	switch n := v.(type) {
	case int64:
		return n
	case uint64:
		return int64(n)
	}
	t.Fatalf("not an integer: %#v", v)
	return 0
}

var uuidRE = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)

func TestGenerateStructure(t *testing.T) {
	ca := testutil.NewCA(t)
	o := baseOptions()
	o.RootCertificates = []*x509.Certificate{ca.Cert}
	o.ServerCapabilities = []string{"com.apple.mdm.per-user-connections"}
	m := decode(t, generate(t, o))

	top := map[string]any{
		"PayloadType":         "Configuration",
		"PayloadIdentifier":   "com.example.mdm.enroll",
		"PayloadDisplayName":  DefaultDisplayName,
		"PayloadOrganization": "Example Corp",
		"PayloadDescription":  "Enroll in Example MDM",
		"PayloadScope":        "System",
	}
	for k, v := range top {
		if m[k] != v {
			t.Errorf("top %s = %#v, want %#v", k, m[k], v)
		}
	}
	if asInt(t, m["PayloadVersion"]) != 1 {
		t.Error("PayloadVersion")
	}
	if s, _ := m["PayloadUUID"].(string); !uuidRE.MatchString(s) {
		t.Errorf("PayloadUUID %q", s)
	}

	byType := payloads(t, m)
	if len(byType[PayloadTypeSCEP]) != 1 || len(byType[PayloadTypeMDM]) != 1 || len(byType[PayloadTypeRoot]) != 1 {
		t.Fatalf("payload types %v", byType)
	}
	scep, mdm, root := byType[PayloadTypeSCEP][0], byType[PayloadTypeMDM][0], byType[PayloadTypeRoot][0]

	for _, p := range []map[string]any{scep, mdm, root} {
		if s, _ := p["PayloadUUID"].(string); !uuidRE.MatchString(s) {
			t.Errorf("%v PayloadUUID %q", p["PayloadType"], s)
		}
		if asInt(t, p["PayloadVersion"]) != 1 {
			t.Errorf("%v PayloadVersion", p["PayloadType"])
		}
	}
	if scep["PayloadIdentifier"] != "com.example.mdm.enroll.scep" ||
		mdm["PayloadIdentifier"] != "com.example.mdm.enroll.mdm" ||
		root["PayloadIdentifier"] != "com.example.mdm.enroll.root.0" {
		t.Errorf("identifiers %v %v %v", scep["PayloadIdentifier"], mdm["PayloadIdentifier"], root["PayloadIdentifier"])
	}

	// SCEP content.
	sc, ok := scep["PayloadContent"].(map[string]any)
	if !ok {
		t.Fatalf("scep PayloadContent %T", scep["PayloadContent"])
	}
	wantSCEP := map[string]any{
		"URL":       "https://mdm.example.com/scep",
		"Name":      DefaultSCEPName,
		"Challenge": "s3cret-challenge",
		"Key Type":  "RSA",
	}
	for k, v := range wantSCEP {
		if sc[k] != v {
			t.Errorf("scep %s = %#v, want %#v", k, sc[k], v)
		}
	}
	for k, v := range map[string]int64{"Keysize": 2048, "Key Usage": 5, "Retries": 3, "RetryDelay": 10} {
		if got := asInt(t, sc[k]); got != v {
			t.Errorf("scep %s = %d, want %d", k, got, v)
		}
	}
	subj, ok := sc["Subject"].([]any)
	if !ok || len(subj) != 1 {
		t.Fatalf("Subject %#v", sc["Subject"])
	}
	rdn, ok := subj[0].([]any)
	if !ok || len(rdn) != 1 {
		t.Fatalf("Subject RDN %#v", subj[0])
	}
	atv, ok := rdn[0].([]any)
	if !ok || len(atv) != 2 || atv[0] != "CN" || atv[1] != DefaultCommonName {
		t.Fatalf("Subject ATV %#v", rdn[0])
	}

	// MDM payload.
	if mdm["IdentityCertificateUUID"] != scep["PayloadUUID"] {
		t.Errorf("IdentityCertificateUUID %v != SCEP PayloadUUID %v", mdm["IdentityCertificateUUID"], scep["PayloadUUID"])
	}
	wantMDM := map[string]any{
		"Topic":               topic,
		"ServerURL":           "https://mdm.example.com/mdm/apple/connect",
		"CheckInURL":          "https://mdm.example.com/mdm/apple/checkin",
		"SignMessage":         true,
		"CheckOutWhenRemoved": true,
	}
	for k, v := range wantMDM {
		if mdm[k] != v {
			t.Errorf("mdm %s = %#v, want %#v", k, mdm[k], v)
		}
	}
	if asInt(t, mdm["AccessRights"]) != 8191 {
		t.Errorf("AccessRights %v", mdm["AccessRights"])
	}
	caps, _ := mdm["ServerCapabilities"].([]any)
	if len(caps) != 1 || caps[0] != "com.apple.mdm.per-user-connections" {
		t.Errorf("ServerCapabilities %#v", mdm["ServerCapabilities"])
	}

	// Root payload carries the DER certificate.
	der, ok := root["PayloadContent"].([]byte)
	if !ok || !bytes.Equal(der, ca.Cert.Raw) {
		t.Errorf("root PayloadContent mismatch (%T)", root["PayloadContent"])
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Errorf("root DER: %v", err)
	}
}

func TestGenerateOptionsAndDefaults(t *testing.T) {
	tests := []struct {
		name  string
		mod   func(*Options)
		check func(t *testing.T, scep, mdm map[string]any, byType map[string][]map[string]any)
	}{
		{"no roots, no caps, flags false", func(o *Options) {
			o.SignMessage, o.CheckOutWhenRemoved = false, false
		}, func(t *testing.T, scep, mdm map[string]any, byType map[string][]map[string]any) {
			if len(byType[PayloadTypeRoot]) != 0 {
				t.Error("unexpected root payload")
			}
			if _, ok := mdm["ServerCapabilities"]; ok {
				t.Error("ServerCapabilities should be omitted")
			}
			if mdm["SignMessage"] != false || mdm["CheckOutWhenRemoved"] != false {
				t.Errorf("flags %v %v", mdm["SignMessage"], mdm["CheckOutWhenRemoved"])
			}
		}},
		{"custom scep", func(o *Options) {
			o.SCEP.Name, o.SCEP.CommonName, o.SCEP.KeySize = "Corp CA", "device-123", 4096
			o.AccessRights = 1 | 4 | 16
		}, func(t *testing.T, scep, mdm map[string]any, _ map[string][]map[string]any) {
			sc := scep["PayloadContent"].(map[string]any)
			if sc["Name"] != "Corp CA" || asInt(t, sc["Keysize"]) != 4096 {
				t.Errorf("scep %#v", sc)
			}
			atv := sc["Subject"].([]any)[0].([]any)[0].([]any)
			if atv[1] != "device-123" {
				t.Errorf("CN %v", atv[1])
			}
			if asInt(t, mdm["AccessRights"]) != 21 {
				t.Errorf("AccessRights %v", mdm["AccessRights"])
			}
		}},
		{"two roots", func(o *Options) {
			o.RootCertificates = []*x509.Certificate{testutil.NewCA(t).Cert, testutil.NewCA(t).Cert}
		}, func(t *testing.T, _, _ map[string]any, byType map[string][]map[string]any) {
			roots := byType[PayloadTypeRoot]
			if len(roots) != 2 {
				t.Fatalf("roots %d", len(roots))
			}
			if roots[0]["PayloadIdentifier"] != "com.example.mdm.enroll.root.0" || roots[1]["PayloadIdentifier"] != "com.example.mdm.enroll.root.1" {
				t.Errorf("root ids")
			}
			if roots[0]["PayloadUUID"] == roots[1]["PayloadUUID"] {
				t.Error("root UUIDs collide")
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := baseOptions()
			tt.mod(&o)
			byType := payloads(t, decode(t, generate(t, o)))
			tt.check(t, byType[PayloadTypeSCEP][0], byType[PayloadTypeMDM][0], byType)
		})
	}
}

func TestGenerateStableUUIDs(t *testing.T) {
	a := payloads(t, decode(t, generate(t, baseOptions())))
	b := payloads(t, decode(t, generate(t, baseOptions())))
	for _, typ := range []string{PayloadTypeSCEP, PayloadTypeMDM} {
		if a[typ][0]["PayloadUUID"] != b[typ][0]["PayloadUUID"] {
			t.Errorf("%s UUID not stable", typ)
		}
	}
	o := baseOptions()
	o.Identifier = "com.other.enroll"
	c := payloads(t, decode(t, generate(t, o)))
	if a[PayloadTypeSCEP][0]["PayloadUUID"] == c[PayloadTypeSCEP][0]["PayloadUUID"] {
		t.Error("different identifiers share SCEP UUID")
	}
}

func TestStableUUID(t *testing.T) {
	u := stableUUID("x")
	if !uuidRE.MatchString(u) || u != stableUUID("x") || u == stableUUID("y") {
		t.Errorf("stableUUID %q", u)
	}
	if u[14] != '5' {
		t.Errorf("version nibble %c", u[14])
	}
}

func TestGenerateInvalid(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*Options)
	}{
		{"no identifier", func(o *Options) { o.Identifier = " " }},
		{"no server url", func(o *Options) { o.ServerURL = "" }},
		{"relative server url", func(o *Options) { o.ServerURL = "/mdm/apple/connect" }},
		{"no checkin url", func(o *Options) { o.CheckInURL = "" }},
		{"bad checkin scheme", func(o *Options) { o.CheckInURL = "ftp://x/y" }},
		{"no topic", func(o *Options) { o.Topic = "" }},
		{"no scep url", func(o *Options) { o.SCEP.URL = "" }},
		{"no challenge", func(o *Options) { o.SCEP.Challenge = "" }},
		{"bad keysize", func(o *Options) { o.SCEP.KeySize = 1000 }},
		{"negative access rights", func(o *Options) { o.AccessRights = -1 }},
		{"too many access rights", func(o *Options) { o.AccessRights = 8192 }},
		{"nil root", func(o *Options) { o.RootCertificates = []*x509.Certificate{nil} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := baseOptions()
			tt.mod(&o)
			if _, err := Generate(o); !errors.Is(err, core.ErrInvalid) {
				t.Errorf("err %v, want ErrInvalid", err)
			}
		})
	}
}

func TestSign(t *testing.T) {
	ca := testutil.NewCA(t)
	signer, key := ca.IssueClientRSA(t, "Profile Signer")
	profile := generate(t, baseOptions())

	der, err := Sign(profile, signer, key, []*x509.Certificate{ca.Cert, signer})
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sd, err := cms.Verify(der)
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !bytes.Equal(sd.Content, profile) {
		t.Error("signed content differs from profile")
	}
	if s := sd.Signer(); s == nil || !s.Equal(signer) {
		t.Errorf("signer %v", s)
	}
	var hasCA bool
	count := 0
	for _, c := range sd.Certificates {
		if c.Equal(ca.Cert) {
			hasCA = true
		}
		if c.Equal(signer) {
			count++
		}
	}
	if !hasCA {
		t.Error("chain certificate missing")
	}
	if count != 1 {
		t.Errorf("signer cert included %d times", count)
	}
	// The signed blob still yields the profile.
	decode(t, sd.Content)
}

func TestSignInvalid(t *testing.T) {
	ca := testutil.NewCA(t)
	signer, key := ca.IssueClientRSA(t, "s")
	tests := []struct {
		name string
		f    func() error
	}{
		{"empty profile", func() error { _, err := Sign(nil, signer, key, nil); return err }},
		{"nil cert", func() error { _, err := Sign([]byte("x"), nil, key, nil); return err }},
		{"nil key", func() error { _, err := Sign([]byte("x"), signer, nil, nil); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.f(); !errors.Is(err, core.ErrInvalid) {
				t.Errorf("err %v", err)
			}
		})
	}
}
