// Package config loads server configuration from an optional JSON file and
// environment variables (environment wins over the file; file wins over
// defaults).
//
// Imports: stdlib and mdm/internal/identity (stdlib-only leaf).
//
// OWNER: implementer #12 (only cmd/ordinode consumes this package, so the
// struct may grow, but keep the env names below stable — README and deploy/
// document them).
//
//	Env var                        JSON key                       Default        Meaning
//	MDM_CONFIG_FILE                -                              ""             path of the JSON file
//	MDM_LISTEN_ADDR                listen_addr                    ":8080"        HTTP(S) listen address
//	MDM_SERVER_URL                 server_url                     (required)     external base URL, e.g. https://mdm.example.com
//	MDM_DATA_DIR                   data_dir                       "./data"       state directory
//	MDM_CA_DIR                     ca_dir                         <data_dir>/ca  CA files ca.crt / ca.key (pki.Config.Dir)
//	MDM_STORE                      store                          "memory"       "memory" | "postgres"
//	MDM_POSTGRES_DSN               postgres_dsn                   ""             required when store=postgres
//	MDM_TLS_CERT                   tls_cert                       ""             PEM cert file; with MDM_TLS_KEY enables TLS
//	MDM_TLS_KEY                    tls_key                        ""             PEM key file
//	MDM_TLS_AUTO                   tls_auto                       false          serve TLS with a CA-issued cert for the server_url host
//	MDM_CLIENT_CERT_MODE           client_cert_mode               see below      "tls" | "header"
//	MDM_CLIENT_CERT_HEADER         client_cert_header             ""             proxy header carrying the client cert (identity.Extractor.Header)
//	MDM_CLIENT_CERT_PROXY_SECRET   client_cert_proxy_secret       ""             shared secret the proxy sends (required in header mode, >= 16 chars)
//	MDM_CLIENT_CERT_PROXY_SECRET_HEADER client_cert_proxy_secret_header "X-MDM-Proxy-Secret" header carrying that secret
//	MDM_TRUSTED_PROXIES            trusted_proxies                ""             optional comma-separated CIDRs/IPs the proxy connects from
//	MDM_ADMIN_TOKEN                admin_token                    ""             bootstrap admin bearer secret (>= 16 chars)
//	MDM_APNS_CERT                  apns_cert                      ""             MDM push certificate PEM
//	MDM_APNS_KEY                   apns_key                       ""             MDM push key PEM
//	MDM_APNS_SANDBOX               apns_sandbox                   false          use the APNs development gateway
//	MDM_PROFILE_SIGNING_CERT       profile_signing_cert           ""             PEM cert (+chain) signing the enrollment profile
//	MDM_PROFILE_SIGNING_KEY        profile_signing_key            ""             PEM key for profile_signing_cert
//	MDM_APPLE_ALLOW_MTLS_IDENTITY  apple_allow_mtls_identity      false          let Apple check-in/connect authenticate by client cert without Mdm-Signature
//	MDM_ORG_NAME                   org_name                       "MDM"          organization shown in profiles / WAP doc
//	MDM_SIGN_PROFILES              sign_profiles                  true           sign the Apple enrollment profile
//	MDM_WINDOWS_PROVIDER_ID        windows_provider_id            "mdm"          DMClient provider ID
//	MDM_WINDOWS_POLL_MINUTES       windows_poll_minutes           0              DMClient poll interval (0 = package default)
//	MDM_LOG_LEVEL                  log_level                      "info"         debug|info|warn|error
//	MDM_LOG_FORMAT                 log_format                     "text"         text|json
//
// Client certificate mode: "tls" means this process terminates TLS and
// requests (but does not require) a client certificate (tls.RequestClientCert);
// "header" means a trusted reverse proxy terminates TLS and forwards the
// client certificate in client_cert_header. Default: "header" when
// client_cert_header is set, otherwise "tls".
//
// Header mode requires client_cert_proxy_secret: the proxy must send it in
// client_cert_proxy_secret_header on every request (and overwrite any
// client-supplied value of both headers); requests without it are treated
// as carrying no certificate. trusted_proxies optionally also restricts the
// source address. Header mode cannot be combined with this process serving
// TLS itself (tls_cert/tls_auto): clients would reach us directly.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/identity"
)

// Client certificate modes.
const (
	ClientCertTLS    = "tls"
	ClientCertHeader = "header"
)

// Store drivers.
const (
	StoreMemory   = "memory"
	StorePostgres = "postgres"
)

// Config is the resolved configuration.
type Config struct {
	ListenAddr       string `json:"listen_addr"`
	ServerURL        string `json:"server_url"`
	DataDir          string `json:"data_dir"`
	CADir            string `json:"ca_dir"`
	Store            string `json:"store"`
	PostgresDSN      string `json:"postgres_dsn"`
	TLSCert          string `json:"tls_cert"`
	TLSKey           string `json:"tls_key"`
	TLSAuto          bool   `json:"tls_auto"`
	ClientCertMode   string `json:"client_cert_mode"`
	ClientCertHeader string `json:"client_cert_header"`
	// ClientCertProxySecret is the shared secret proving a request came
	// through the trusted proxy (header mode).
	ClientCertProxySecret       string `json:"client_cert_proxy_secret"`
	ClientCertProxySecretHeader string `json:"client_cert_proxy_secret_header"`
	// TrustedProxies is a comma-separated list of CIDRs / IPs.
	TrustedProxies         string `json:"trusted_proxies"`
	AdminToken             string `json:"admin_token"`
	APNsCert               string `json:"apns_cert"`
	APNsKey                string `json:"apns_key"`
	APNsSandbox            bool   `json:"apns_sandbox"`
	ProfileSigningCert     string `json:"profile_signing_cert"`
	ProfileSigningKey      string `json:"profile_signing_key"`
	AppleAllowMTLSIdentity bool   `json:"apple_allow_mtls_identity"`
	OrgName                string `json:"org_name"`
	SignProfiles           bool   `json:"sign_profiles"`
	WindowsProviderID      string `json:"windows_provider_id"`
	WindowsPollMinutes     int    `json:"windows_poll_minutes"`
	LogLevel               string `json:"log_level"`
	LogFormat              string `json:"log_format"`

	// ConfigFile is the JSON file that was read ("" if none).
	ConfigFile string `json:"-"`
}

// Defaults returns the default configuration (ServerURL is empty and must be
// set by the file or environment).
func Defaults() Config {
	return Config{
		ListenAddr:        ":8080",
		DataDir:           "./data",
		Store:             StoreMemory,
		OrgName:           "MDM",
		SignProfiles:      true,
		WindowsProviderID: "mdm",
		LogLevel:          "info",
		LogFormat:         "text",
	}
}

// Load reads the configuration. getenv is os.Getenv in production (injected
// for tests). Returns an error for invalid values or missing server_url.
// The JSON file path comes from MDM_CONFIG_FILE.
func Load(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	return LoadFile(getenv("MDM_CONFIG_FILE"), getenv)
}

// LoadFile is Load with an explicit JSON file path (e.g. from a -config
// flag); an empty path falls back to MDM_CONFIG_FILE. Precedence:
// defaults < file < environment.
func LoadFile(path string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if path == "" {
		path = getenv("MDM_CONFIG_FILE")
	}
	cfg := Defaults()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("config: read file: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("config: parse %s: %w", path, err)
		}
		cfg.ConfigFile = path
	}
	if err := applyEnv(&cfg, getenv); err != nil {
		return nil, err
	}
	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

type envVar struct {
	name string
	set  func(c *Config, v string) error
}

func str(dst func(c *Config) *string) func(*Config, string) error {
	return func(c *Config, v string) error { *dst(c) = v; return nil }
}

func boolean(name string, dst func(c *Config) *bool) func(*Config, string) error {
	return func(c *Config, v string) error {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("config: %s=%q: want true or false", name, v)
		}
		*dst(c) = b
		return nil
	}
}

func integer(name string, dst func(c *Config) *int) func(*Config, string) error {
	return func(c *Config, v string) error {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("config: %s=%q: want an integer", name, v)
		}
		*dst(c) = n
		return nil
	}
}

var envVars = []envVar{
	{"MDM_LISTEN_ADDR", str(func(c *Config) *string { return &c.ListenAddr })},
	{"MDM_SERVER_URL", str(func(c *Config) *string { return &c.ServerURL })},
	{"MDM_DATA_DIR", str(func(c *Config) *string { return &c.DataDir })},
	{"MDM_CA_DIR", str(func(c *Config) *string { return &c.CADir })},
	{"MDM_STORE", str(func(c *Config) *string { return &c.Store })},
	{"MDM_POSTGRES_DSN", str(func(c *Config) *string { return &c.PostgresDSN })},
	{"MDM_TLS_CERT", str(func(c *Config) *string { return &c.TLSCert })},
	{"MDM_TLS_KEY", str(func(c *Config) *string { return &c.TLSKey })},
	{"MDM_TLS_AUTO", boolean("MDM_TLS_AUTO", func(c *Config) *bool { return &c.TLSAuto })},
	{"MDM_CLIENT_CERT_MODE", str(func(c *Config) *string { return &c.ClientCertMode })},
	{"MDM_CLIENT_CERT_HEADER", str(func(c *Config) *string { return &c.ClientCertHeader })},
	{"MDM_CLIENT_CERT_PROXY_SECRET", str(func(c *Config) *string { return &c.ClientCertProxySecret })},
	{"MDM_CLIENT_CERT_PROXY_SECRET_HEADER", str(func(c *Config) *string { return &c.ClientCertProxySecretHeader })},
	{"MDM_TRUSTED_PROXIES", str(func(c *Config) *string { return &c.TrustedProxies })},
	{"MDM_ADMIN_TOKEN", str(func(c *Config) *string { return &c.AdminToken })},
	{"MDM_APNS_CERT", str(func(c *Config) *string { return &c.APNsCert })},
	{"MDM_APNS_KEY", str(func(c *Config) *string { return &c.APNsKey })},
	{"MDM_APNS_SANDBOX", boolean("MDM_APNS_SANDBOX", func(c *Config) *bool { return &c.APNsSandbox })},
	{"MDM_PROFILE_SIGNING_CERT", str(func(c *Config) *string { return &c.ProfileSigningCert })},
	{"MDM_PROFILE_SIGNING_KEY", str(func(c *Config) *string { return &c.ProfileSigningKey })},
	{"MDM_APPLE_ALLOW_MTLS_IDENTITY", boolean("MDM_APPLE_ALLOW_MTLS_IDENTITY", func(c *Config) *bool { return &c.AppleAllowMTLSIdentity })},
	{"MDM_ORG_NAME", str(func(c *Config) *string { return &c.OrgName })},
	{"MDM_SIGN_PROFILES", boolean("MDM_SIGN_PROFILES", func(c *Config) *bool { return &c.SignProfiles })},
	{"MDM_WINDOWS_PROVIDER_ID", str(func(c *Config) *string { return &c.WindowsProviderID })},
	{"MDM_WINDOWS_POLL_MINUTES", integer("MDM_WINDOWS_POLL_MINUTES", func(c *Config) *int { return &c.WindowsPollMinutes })},
	{"MDM_LOG_LEVEL", str(func(c *Config) *string { return &c.LogLevel })},
	{"MDM_LOG_FORMAT", str(func(c *Config) *string { return &c.LogFormat })},
}

// EnvNames lists every environment variable Load reads (for docs/tests).
func EnvNames() []string {
	names := []string{"MDM_CONFIG_FILE"}
	for _, e := range envVars {
		names = append(names, e.name)
	}
	return names
}

func applyEnv(c *Config, getenv func(string) string) error {
	for _, e := range envVars {
		v := getenv(e.name)
		if v == "" { // unset and empty are indistinguishable with getenv
			continue
		}
		if err := e.set(c, v); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) normalize() {
	c.ServerURL = strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	c.Store = strings.ToLower(strings.TrimSpace(c.Store))
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	c.LogFormat = strings.ToLower(strings.TrimSpace(c.LogFormat))
	c.ClientCertMode = strings.ToLower(strings.TrimSpace(c.ClientCertMode))
	c.ClientCertHeader = strings.TrimSpace(c.ClientCertHeader)
	c.ClientCertProxySecretHeader = strings.TrimSpace(c.ClientCertProxySecretHeader)
	if c.ClientCertProxySecretHeader == "" {
		c.ClientCertProxySecretHeader = identity.DefaultProxySecretHeader
	}
	c.TrustedProxies = strings.TrimSpace(c.TrustedProxies)
	if c.ClientCertMode == "" {
		if c.ClientCertHeader != "" {
			c.ClientCertMode = ClientCertHeader
		} else {
			c.ClientCertMode = ClientCertTLS
		}
	}
	if c.CADir == "" && c.DataDir != "" {
		c.CADir = filepath.Join(c.DataDir, "ca")
	}
}

// Validate checks the configuration and returns every problem found, joined.
func (c *Config) Validate() error {
	var errs []error
	bad := func(key, format string, args ...any) {
		errs = append(errs, fmt.Errorf("config: %s: %s", key, fmt.Sprintf(format, args...)))
	}

	// listen_addr
	if _, port, err := net.SplitHostPort(c.ListenAddr); err != nil {
		bad("listen_addr", "%q is not host:port (e.g. \":8080\")", c.ListenAddr)
	} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		bad("listen_addr", "invalid port %q", port)
	}

	// server_url
	if c.ServerURL == "" {
		bad("server_url", "required (MDM_SERVER_URL), e.g. https://mdm.example.com")
	} else if u, err := url.Parse(c.ServerURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		bad("server_url", "%q must be an absolute http(s) URL", c.ServerURL)
	} else if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		bad("server_url", "%q must not contain user info, query or fragment", c.ServerURL)
	}

	if c.DataDir == "" {
		bad("data_dir", "must not be empty")
	}
	if c.CADir == "" {
		bad("ca_dir", "must not be empty")
	}

	// store
	switch c.Store {
	case StoreMemory:
	case StorePostgres:
		if c.PostgresDSN == "" {
			bad("postgres_dsn", "required when store is \"postgres\" (MDM_POSTGRES_DSN)")
		}
	default:
		bad("store", "%q: want \"memory\" or \"postgres\"", c.Store)
	}

	// TLS
	if (c.TLSCert == "") != (c.TLSKey == "") {
		bad("tls_cert/tls_key", "set both or neither")
	}
	if c.TLSAuto && c.TLSCert != "" {
		bad("tls_auto", "cannot be combined with tls_cert/tls_key")
	}
	checkFile(&errs, "tls_cert", c.TLSCert)
	checkFile(&errs, "tls_key", c.TLSKey)

	// client certificates
	switch c.ClientCertMode {
	case ClientCertTLS:
	case ClientCertHeader:
		if c.ClientCertHeader == "" {
			bad("client_cert_header", "required when client_cert_mode is \"header\" (e.g. X-SSL-Client-Cert)")
		}
		if len(c.ClientCertProxySecret) < identity.MinProxySecretLen {
			bad("client_cert_proxy_secret", "required when client_cert_mode is \"header\" (MDM_CLIENT_CERT_PROXY_SECRET, >= %d chars); the proxy must send it in %s", identity.MinProxySecretLen, c.ClientCertProxySecretHeader)
		}
		if c.TLSEnabled() {
			bad("client_cert_mode", "\"header\" cannot be combined with tls_cert/tls_auto: the proxy must terminate TLS")
		}
		if strings.EqualFold(c.ClientCertProxySecretHeader, c.ClientCertHeader) {
			bad("client_cert_proxy_secret_header", "must differ from client_cert_header")
		}
	default:
		bad("client_cert_mode", "%q: want \"tls\" or \"header\"", c.ClientCertMode)
	}
	if !validHeaderName(c.ClientCertProxySecretHeader) {
		bad("client_cert_proxy_secret_header", "%q is not a valid HTTP header name", c.ClientCertProxySecretHeader)
	}
	if _, err := identity.ParseTrustedProxies(c.TrustedProxies); err != nil {
		bad("trusted_proxies", "%v", err)
	}
	if c.ClientCertHeader != "" && !validHeaderName(c.ClientCertHeader) {
		bad("client_cert_header", "%q is not a valid HTTP header name", c.ClientCertHeader)
	}

	if c.AdminToken != "" && len(c.AdminToken) < 16 {
		bad("admin_token", "must be at least 16 characters")
	}

	// APNs
	if (c.APNsCert == "") != (c.APNsKey == "") {
		bad("apns_cert/apns_key", "set both or neither")
	}
	checkFile(&errs, "apns_cert", c.APNsCert)
	checkFile(&errs, "apns_key", c.APNsKey)

	// profile signing
	if (c.ProfileSigningCert == "") != (c.ProfileSigningKey == "") {
		bad("profile_signing_cert/profile_signing_key", "set both or neither")
	}
	checkFile(&errs, "profile_signing_cert", c.ProfileSigningCert)
	checkFile(&errs, "profile_signing_key", c.ProfileSigningKey)

	if strings.TrimSpace(c.OrgName) == "" {
		bad("org_name", "must not be empty")
	}
	if strings.TrimSpace(c.WindowsProviderID) == "" {
		bad("windows_provider_id", "must not be empty")
	}
	if c.WindowsPollMinutes < 0 || c.WindowsPollMinutes > 24*60 {
		bad("windows_poll_minutes", "%d: want 0..1440", c.WindowsPollMinutes)
	}

	if _, err := ParseLevel(c.LogLevel); err != nil {
		bad("log_level", "%q: want debug, info, warn or error", c.LogLevel)
	}
	if c.LogFormat != "text" && c.LogFormat != "json" {
		bad("log_format", "%q: want text or json", c.LogFormat)
	}
	return errors.Join(errs...)
}

func checkFile(errs *[]error, key, path string) {
	if path == "" {
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("config: %s: %w", key, err))
		return
	}
	if st.IsDir() {
		*errs = append(*errs, fmt.Errorf("config: %s: %s is a directory", key, path))
	}
}

func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

// ParseLevel maps a log level name to slog.Level.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("unknown log level %q", s)
}

// Level returns the configured slog level (info if invalid).
func (c *Config) Level() slog.Level {
	l, _ := ParseLevel(c.LogLevel)
	return l
}

// TLSEnabled reports whether this process serves HTTPS itself.
func (c *Config) TLSEnabled() bool { return c.TLSCert != "" || c.TLSAuto }

// ServerHost returns the host name (without port) of ServerURL.
func (c *Config) ServerHost() string {
	u, err := url.Parse(c.ServerURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// LogValue implements slog.LogValuer; secrets are never included.
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("listen_addr", c.ListenAddr),
		slog.String("server_url", c.ServerURL),
		slog.String("store", c.Store),
		slog.String("ca_dir", c.CADir),
		slog.Bool("tls", c.TLSEnabled()),
		slog.Bool("tls_auto", c.TLSAuto),
		slog.String("client_cert_mode", c.ClientCertMode),
		slog.String("client_cert_header", c.ClientCertHeader),
		slog.Bool("client_cert_proxy_secret_set", c.ClientCertProxySecret != ""),
		slog.String("trusted_proxies", c.TrustedProxies),
		slog.Bool("admin_token_set", c.AdminToken != ""),
		slog.Bool("apns", c.APNsCert != ""),
		slog.Bool("apns_sandbox", c.APNsSandbox),
		slog.Bool("custom_profile_signer", c.ProfileSigningCert != ""),
		slog.Bool("sign_profiles", c.SignProfiles),
		slog.Bool("apple_allow_mtls_identity", c.AppleAllowMTLSIdentity),
		slog.String("log_level", c.LogLevel),
	)
}
