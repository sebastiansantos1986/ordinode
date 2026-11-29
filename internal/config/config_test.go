package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	c, err := Load(env(map[string]string{"MDM_SERVER_URL": "https://mdm.example.com/"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" || c.Store != "memory" || c.OrgName != "MDM" || !c.SignProfiles ||
		c.WindowsProviderID != "mdm" || c.LogLevel != "info" || c.LogFormat != "text" {
		t.Errorf("unexpected defaults: %+v", c)
	}
	if c.ServerURL != "https://mdm.example.com" {
		t.Errorf("trailing slash not trimmed: %q", c.ServerURL)
	}
	if c.CADir != filepath.Join("data", "ca") && c.CADir != filepath.Join("./data", "ca") {
		t.Errorf("CADir = %q", c.CADir)
	}
	if c.ClientCertMode != ClientCertTLS {
		t.Errorf("mode = %q", c.ClientCertMode)
	}
	if c.ServerHost() != "mdm.example.com" {
		t.Errorf("host = %q", c.ServerHost())
	}
	if c.Level() != slog.LevelInfo {
		t.Error("level")
	}
}

func TestPrecedence(t *testing.T) {
	file := writeFile(t, "c.json", `{
		"listen_addr": ":9000",
		"server_url": "https://file.example.com",
		"org_name": "File Org",
		"sign_profiles": false,
		"log_level": "debug",
		"windows_poll_minutes": 30
	}`)
	c, err := Load(env(map[string]string{
		"MDM_CONFIG_FILE": file,
		"MDM_SERVER_URL":  "https://env.example.com",
		"MDM_LOG_LEVEL":   "warn",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":9000" || c.OrgName != "File Org" || c.SignProfiles || c.WindowsPollMinutes != 30 {
		t.Errorf("file values not applied: %+v", c)
	}
	if c.ServerURL != "https://env.example.com" || c.LogLevel != "warn" {
		t.Errorf("env did not override file: %+v", c)
	}
	if c.ConfigFile != file {
		t.Errorf("ConfigFile = %q", c.ConfigFile)
	}
	if c.Store != "memory" {
		t.Errorf("default lost: %q", c.Store)
	}

	// Env bool overrides file bool.
	c, err = Load(env(map[string]string{"MDM_CONFIG_FILE": file, "MDM_SIGN_PROFILES": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SignProfiles {
		t.Error("MDM_SIGN_PROFILES=true not applied")
	}
}

func TestLoadFileExplicitPathWins(t *testing.T) {
	a := writeFile(t, "a.json", `{"server_url":"https://a.example.com"}`)
	b := writeFile(t, "b.json", `{"server_url":"https://b.example.com"}`)
	c, err := LoadFile(b, env(map[string]string{"MDM_CONFIG_FILE": a}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerURL != "https://b.example.com" {
		t.Errorf("got %q", c.ServerURL)
	}
}

func TestHeaderModeDefault(t *testing.T) {
	c, err := Load(env(map[string]string{
		"MDM_SERVER_URL":               "https://mdm.example.com",
		"MDM_CLIENT_CERT_HEADER":       "X-SSL-Client-Cert",
		"MDM_CLIENT_CERT_PROXY_SECRET": "0123456789abcdef",
		"MDM_TRUSTED_PROXIES":          "10.0.0.0/8,127.0.0.1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientCertMode != ClientCertHeader {
		t.Errorf("mode = %q", c.ClientCertMode)
	}
	if c.AppleAllowMTLSIdentity {
		t.Error("apple_allow_mtls_identity must default to false")
	}
	if c.ClientCertProxySecretHeader != "X-MDM-Proxy-Secret" || c.ClientCertProxySecret != "0123456789abcdef" {
		t.Errorf("proxy secret config %+v", c)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("cfg", "c", c)
	if strings.Contains(buf.String(), "0123456789abcdef") {
		t.Error("proxy secret logged")
	}
}

func TestValidationErrors(t *testing.T) {
	existing := writeFile(t, "x.pem", "x")
	base := map[string]string{"MDM_SERVER_URL": "https://mdm.example.com"}
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing server url", map[string]string{}, "server_url: required"},
		{"relative server url", map[string]string{"MDM_SERVER_URL": "mdm.example.com"}, "absolute http(s) URL"},
		{"server url query", map[string]string{"MDM_SERVER_URL": "https://h/?a=b"}, "query"},
		{"bad listen", map[string]string{"MDM_LISTEN_ADDR": "8080"}, "listen_addr"},
		{"bad port", map[string]string{"MDM_LISTEN_ADDR": ":99999"}, "invalid port"},
		{"bad store", map[string]string{"MDM_STORE": "sqlite"}, "store: \"sqlite\""},
		{"postgres without dsn", map[string]string{"MDM_STORE": "postgres"}, "postgres_dsn: required"},
		{"tls half", map[string]string{"MDM_TLS_CERT": existing}, "tls_cert/tls_key: set both"},
		{"tls missing file", map[string]string{"MDM_TLS_CERT": "/nonexistent/c.pem", "MDM_TLS_KEY": existing}, "tls_cert:"},
		{"tls auto with cert", map[string]string{"MDM_TLS_AUTO": "true", "MDM_TLS_CERT": existing, "MDM_TLS_KEY": existing}, "tls_auto"},
		{"bad bool", map[string]string{"MDM_TLS_AUTO": "maybe"}, "MDM_TLS_AUTO"},
		{"bad int", map[string]string{"MDM_WINDOWS_POLL_MINUTES": "x"}, "MDM_WINDOWS_POLL_MINUTES"},
		{"header mode no header", map[string]string{"MDM_CLIENT_CERT_MODE": "header"}, "client_cert_header: required"},
		{"header mode no secret", map[string]string{"MDM_CLIENT_CERT_HEADER": "X-SSL-Client-Cert"}, "client_cert_proxy_secret: required"},
		{"header mode short secret", map[string]string{"MDM_CLIENT_CERT_HEADER": "X-SSL-Client-Cert", "MDM_CLIENT_CERT_PROXY_SECRET": "short"}, "client_cert_proxy_secret: required"},
		{"header mode with own TLS", map[string]string{"MDM_CLIENT_CERT_HEADER": "X-SSL-Client-Cert", "MDM_CLIENT_CERT_PROXY_SECRET": "0123456789abcdef", "MDM_TLS_AUTO": "true"}, "cannot be combined with tls_cert/tls_auto"},
		{"secret header same as cert header", map[string]string{"MDM_CLIENT_CERT_HEADER": "X-A", "MDM_CLIENT_CERT_PROXY_SECRET": "0123456789abcdef", "MDM_CLIENT_CERT_PROXY_SECRET_HEADER": "x-a"}, "must differ"},
		{"bad trusted proxies", map[string]string{"MDM_TRUSTED_PROXIES": "10.0.0.0/40"}, "trusted_proxies"},
		{"bad mode", map[string]string{"MDM_CLIENT_CERT_MODE": "both"}, "client_cert_mode"},
		{"bad header", map[string]string{"MDM_CLIENT_CERT_HEADER": "X Bad"}, "not a valid HTTP header"},
		{"short admin token", map[string]string{"MDM_ADMIN_TOKEN": "short"}, "admin_token"},
		{"apns half", map[string]string{"MDM_APNS_CERT": existing}, "apns_cert/apns_key"},
		{"signing half", map[string]string{"MDM_PROFILE_SIGNING_KEY": existing}, "profile_signing_cert/profile_signing_key"},
		{"bad level", map[string]string{"MDM_LOG_LEVEL": "loud"}, "log_level"},
		{"bad format", map[string]string{"MDM_LOG_FORMAT": "xml"}, "log_format"},
		{"bad poll", map[string]string{"MDM_WINDOWS_POLL_MINUTES": "-1"}, "windows_poll_minutes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]string{}
			if _, ok := tc.env["MDM_SERVER_URL"]; !ok && tc.name != "missing server url" {
				for k, v := range base {
					m[k] = v
				}
			}
			for k, v := range tc.env {
				m[k] = v
			}
			_, err := Load(env(m))
			if err == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestFileErrors(t *testing.T) {
	if _, err := Load(env(map[string]string{"MDM_CONFIG_FILE": "/nonexistent/x.json"})); err == nil {
		t.Error("missing file accepted")
	}
	unknown := writeFile(t, "u.json", `{"server_url":"https://h","nope":1}`)
	if _, err := Load(env(map[string]string{"MDM_CONFIG_FILE": unknown})); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("unknown key: %v", err)
	}
	broken := writeFile(t, "b.json", `{`)
	if _, err := Load(env(map[string]string{"MDM_CONFIG_FILE": broken})); err == nil {
		t.Error("broken json accepted")
	}
}

func TestValidFull(t *testing.T) {
	f := writeFile(t, "x.pem", "x")
	c, err := Load(env(map[string]string{
		"MDM_SERVER_URL":           "https://mdm.example.com:8443/base",
		"MDM_STORE":                "Postgres",
		"MDM_POSTGRES_DSN":         "postgres://u:p@db/mdm",
		"MDM_TLS_CERT":             f,
		"MDM_TLS_KEY":              f,
		"MDM_APNS_CERT":            f,
		"MDM_APNS_KEY":             f,
		"MDM_APNS_SANDBOX":         "1",
		"MDM_PROFILE_SIGNING_CERT": f,
		"MDM_PROFILE_SIGNING_KEY":  f,
		"MDM_ADMIN_TOKEN":          "0123456789abcdef",
		"MDM_CA_DIR":               "/etc/mdm/ca",
		"MDM_LOG_FORMAT":           "JSON",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Store != "postgres" || !c.APNsSandbox || !c.TLSEnabled() || c.CADir != "/etc/mdm/ca" || c.LogFormat != "json" {
		t.Errorf("%+v", c)
	}
	if c.ServerHost() != "mdm.example.com" {
		t.Errorf("host %q", c.ServerHost())
	}
	// LogValue must not leak the admin token.
	if strings.Contains(c.LogValue().String(), "0123456789abcdef") {
		t.Error("admin token leaked in LogValue")
	}
}

func TestEnvNames(t *testing.T) {
	names := strings.Join(EnvNames(), " ")
	for _, n := range []string{"MDM_SERVER_URL", "MDM_CONFIG_FILE", "MDM_APNS_SANDBOX", "MDM_CLIENT_CERT_HEADER"} {
		if !strings.Contains(names, n) {
			t.Errorf("missing %s", n)
		}
	}
}

// deploy/config.example.json must only use known keys.
func TestExampleConfigKeys(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "config.example.json"))
	if err != nil {
		t.Skip("deploy/config.example.json not found")
	}
	cfg := Defaults()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("example config: %v", err)
	}
	if cfg.ServerURL == "" {
		t.Error("example lacks server_url")
	}
}
