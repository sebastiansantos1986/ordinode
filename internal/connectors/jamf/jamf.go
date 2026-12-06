// Package jamf is the read-only Jamf Pro connector (Jamf Pro API
// /api/v1/computers-inventory with sections GENERAL, HARDWARE,
// OPERATING_SYSTEM, DISK_ENCRYPTION, SECURITY, USER_AND_LOCATION,
// APPLICATIONS, EXTENSION_ATTRIBUTES), ported from PatchOps
// integrations/jamf.mjs. Auth: API client (OAuth client credentials,
// /api/oauth/token; role with "Read Computers") or, as a fallback, a
// standard account (/api/v1/auth/token).
//
// OWNER: module M3 "connectors". Imports allowed: standard library,
// internal/core, internal/connectors.
package jamf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Config holds the connector settings (ClientSecret / Password are credentials).
type Config struct {
	URL          string // https://yourcompany.jamfcloud.com
	ClientID     string
	ClientSecret string
	Username     string
	Password     string
	PageSize     int // 50..1000, 0 -> 200
	HTTP         *http.Client
}

// Configured reports URL plus client credentials or username/password.
func (c Config) Configured() bool {
	return c.URL != "" && ((c.ClientID != "" && c.ClientSecret != "") || (c.Username != "" && c.Password != ""))
}

// String never prints credentials.
func (c Config) String() string {
	return "jamf.Config{URL:" + c.URL + " ClientID:" + c.ClientID + " secrets:[redacted]}"
}

// GoString never prints credentials.
func (c Config) GoString() string { return c.String() }

var sections = []string{"GENERAL", "HARDWARE", "OPERATING_SYSTEM", "DISK_ENCRYPTION", "SECURITY", "USER_AND_LOCATION", "APPLICATIONS", "EXTENSION_ATTRIBUTES"}

const maxPages = 100000

// Connector implements core.SourceConnector.
type Connector struct {
	cfg       Config
	http      *connectors.HTTP
	token     connectors.TokenCache
	now       func() time.Time
	computers *connectors.Capability
}

var _ core.SourceConnector = (*Connector)(nil)

// New validates cfg (https URL required except for loopback test servers).
func New(cfg Config) (*Connector, error) {
	cfg.URL = strings.TrimSpace(cfg.URL)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.Username = strings.TrimSpace(cfg.Username)
	if !cfg.Configured() {
		return nil, fmt.Errorf("%w: jamf: URL plus an API client (ID and secret) or a username and password are required", core.ErrInvalid)
	}
	u, err := connectors.CheckBaseURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("jamf: %w", err)
	}
	cfg.URL = u
	if cfg.PageSize == 0 {
		cfg.PageSize = 200
	}
	cfg.PageSize = max(50, min(cfg.PageSize, 1000))
	return &Connector{
		cfg:       cfg,
		http:      &connectors.HTTP{Client: cfg.HTTP, Source: "Jamf"},
		now:       time.Now,
		computers: connectors.NewCapability("computers", "Computer inventory", "Read Computers"),
	}, nil
}

// String never prints credentials or tokens.
func (c *Connector) String() string { return "jamf.Connector{" + c.cfg.String() + "}" }

// GoString never prints credentials or tokens.
func (c *Connector) GoString() string { return c.String() }

// Kind implements core.SourceConnector.
func (c *Connector) Kind() core.SourceKind { return core.SourceJamf }

// Label implements core.SourceConnector.
func (c *Connector) Label() string { return "Jamf Pro" }

func (c *Connector) scrub(err error) error {
	return connectors.Scrub(err, c.cfg.ClientSecret, c.cfg.Password)
}

func (c *Connector) signin() *connectors.HTTP {
	return &connectors.HTTP{Client: c.cfg.HTTP, Source: "Jamf sign-in", Sleep: c.http.Sleep}
}

// accessToken uses the API client when configured. When that is refused
// (400/401/404: e.g. a Jamf Pro without API clients) and a username and
// password are configured too, the standard account is tried.
func (c *Connector) accessToken(ctx context.Context) (string, error) {
	return c.token.Get(ctx, c.now(), func(ctx context.Context) (string, time.Duration, error) {
		if c.cfg.ClientID != "" && c.cfg.ClientSecret != "" {
			tok, life, err := c.oauthToken(ctx)
			if err == nil {
				return tok, life, nil
			}
			st := connectors.StatusOf(err)
			if c.cfg.Username == "" || c.cfg.Password == "" || (st != http.StatusBadRequest && st != http.StatusUnauthorized && st != http.StatusNotFound) {
				return "", 0, err
			}
		}
		return c.basicToken(ctx)
	})
}

func (c *Connector) oauthToken(ctx context.Context) (string, time.Duration, error) {
	var res struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   any    `json:"expires_in"`
	}
	form := url.Values{"client_id": {c.cfg.ClientID}, "client_secret": {c.cfg.ClientSecret}, "grant_type": {"client_credentials"}}
	if _, err := c.signin().PostForm(ctx, c.cfg.URL+"/api/oauth/token", form, nil, &res); err != nil {
		return "", 0, err
	}
	if res.AccessToken == "" {
		return "", 0, &connectors.Error{Source: "Jamf sign-in", Msg: "no access token returned"}
	}
	secs, ok := connectors.Number(res.ExpiresIn)
	if !ok || secs <= 0 {
		secs = 1200
	}
	return res.AccessToken, time.Duration(secs) * time.Second, nil
}

func (c *Connector) basicToken(ctx context.Context) (string, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+"/api/v1/auth/token", http.NoBody)
	if err != nil {
		return "", 0, &connectors.Error{Source: "Jamf sign-in", Msg: "invalid URL"}
	}
	req.Header.Set("Authorization", connectors.BasicAuth(c.cfg.Username, c.cfg.Password))
	_, body, err := c.signin().Do(ctx, req)
	if err != nil {
		return "", 0, err
	}
	var res struct {
		Token   string `json:"token"`
		Expires string `json:"expires"`
	}
	if json.Unmarshal(body, &res) != nil || res.Token == "" {
		return "", 0, &connectors.Error{Source: "Jamf sign-in", Msg: "no access token returned"}
	}
	life := 1200 * time.Second
	if t := connectors.Time(res.Expires); t != nil {
		life = max(time.Minute, t.Sub(c.now()))
	}
	return res.Token, life, nil
}

// Collect implements core.SourceConnector.
func (c *Connector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	prog := connectors.NewProgress(progress)
	c.computers.Begin()
	recs, err := c.collect(ctx, prog)
	if err != nil {
		err = c.scrub(err)
		if ctx.Err() == nil {
			c.computers.Finish(core.SourceStateError, err.Error(), c.now())
		}
		return nil, err
	}
	c.computers.SetSyncMode("full")
	c.computers.Finish(core.SourceStateOK, "", c.now())
	return recs, nil
}

func (c *Connector) collect(ctx context.Context, prog *connectors.Progress) ([]core.SourceRecord, error) {
	q := make([]string, 0, len(sections))
	for _, s := range sections {
		q = append(q, "section="+s)
	}
	base := c.cfg.URL + "/api/v1/computers-inventory?" + strings.Join(q, "&")
	var records []core.SourceRecord
	count := 0
	for page := 0; page < maxPages; page++ {
		tok, err := c.accessToken(ctx)
		if err != nil {
			return nil, err
		}
		var res struct {
			TotalCount any               `json:"totalCount"`
			Results    []json.RawMessage `json:"results"`
		}
		u := base + "&page=" + strconv.Itoa(page) + "&page-size=" + strconv.Itoa(c.cfg.PageSize) + "&sort=id%3Aasc"
		if err := c.http.GetJSON(ctx, u, connectors.Bearer(tok), &res); err != nil {
			if connectors.StatusOf(err) == http.StatusUnauthorized {
				c.token.Reset()
			}
			return nil, err
		}
		for _, raw := range res.Results {
			rec, v, err := normalize(raw)
			if err != nil {
				continue
			}
			c.computers.Observe(v)
			records = append(records, rec)
		}
		count += len(res.Results)
		total, ok := connectors.Number(res.TotalCount)
		if !ok {
			total = float64(count)
		}
		prog.Set("computers", "Computers "+connectors.FormatCount(count)+" of "+connectors.FormatCount(int(total)))
		if len(res.Results) == 0 || float64(count) >= total {
			break
		}
	}
	return records, nil
}

// Capabilities implements core.SourceConnector (computers).
func (c *Connector) Capabilities() []core.SourceCapability {
	return []core.SourceCapability{c.computers.Snapshot()}
}

// ExportState implements core.SourceConnector (no incremental state: nil).
func (c *Connector) ExportState() ([]byte, error) { return nil, nil }

// ImportState implements core.SourceConnector.
func (c *Connector) ImportState(state []byte) error { return nil }

// NormalizeComputer converts one computers-inventory result.
func NormalizeComputer(raw json.RawMessage) (core.SourceRecord, error) {
	rec, _, err := normalize(raw)
	return rec, err
}

func normalize(raw json.RawMessage) (core.SourceRecord, any, error) {
	v, err := connectors.DecodeJSON(raw)
	if err != nil {
		return core.SourceRecord{}, nil, fmt.Errorf("%w: jamf: computer record is not valid JSON", core.ErrInvalid)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return core.SourceRecord{}, nil, fmt.Errorf("%w: jamf: computer record is not an object", core.ErrInvalid)
	}
	get := func(path ...string) any { return connectors.Get(m, path...) }
	str := func(path ...string) string { return connectors.Str(get(path...)) }

	managed := true
	if b, ok := get("general", "remoteManagement", "managed").(bool); ok && !b {
		managed = false
	}
	userName := str("userAndLocation", "realname")
	if userName == "" {
		userName = str("userAndLocation", "username")
	}
	rec := core.SourceRecord{
		Source:          core.SourceJamf,
		SourceID:        str("id"),
		Hostname:        str("general", "name"),
		SerialNumber:    core.NormalizeSerial(str("hardware", "serialNumber")),
		Platform:        "macos",
		Model:           connectors.Str(connectors.Coalesce(get("hardware", "model"), get("hardware", "modelIdentifier"))),
		ModelIdentifier: str("hardware", "modelIdentifier"),
		Manufacturer:    "Apple",
		Architecture:    NormalizeArchitecture(connectors.Str(connectors.Coalesce(get("hardware", "processorArchitecture"), get("hardware", "processorType")))),
		OS:              core.SourceOS{Name: "macOS", Version: str("operatingSystem", "version"), Build: str("operatingSystem", "build")},
		User:            core.SourceUser{Name: userName, Email: strings.ToLower(str("userAndLocation", "email"))},
		LastCheckIn:     connectors.Time(connectors.Coalesce(get("general", "lastContactTime"), get("general", "reportDate"))),
		EnrolledAt:      connectors.Time(get("general", "lastEnrolledDate")),
		Managed:         &managed,
		Compliance:      "unknown",
		Encrypted:       encryption(m),
		EncryptionState: encryptionState(m),
		Security: core.SourceSecurity{
			SIP:        flag(get("security", "sipStatus")),
			Gatekeeper: flag(get("security", "gatekeeperStatus")),
			Firewall:   connectors.Bool(get("security", "firewallEnabled")),
		},
		ExtensionAttributes: extensionAttributes(m),
	}
	if apps, ok := m["applications"].([]any); ok {
		rec.AppsCollected = true
		rec.Apps = []core.SourceApp{}
		for _, a := range apps {
			name := appSuffix.ReplaceAllString(connectors.StrAt(a, "name"), "")
			if name == "" {
				continue
			}
			rec.Apps = append(rec.Apps, core.SourceApp{Name: name, Version: connectors.StrAt(a, "version"), BundleID: connectors.StrAt(a, "bundleId"), Path: connectors.StrAt(a, "path")})
		}
	}
	// The raw copy leaves out the (large) application list.
	trimmed := make(map[string]any, len(m))
	for k, val := range m {
		if k != "applications" {
			trimmed[k] = val
		}
	}
	if b, err := json.Marshal(connectors.Redact(trimmed)); err == nil {
		rec.Raw = b
	}
	return rec, v, nil
}

var appSuffix = regexp.MustCompile(`(?i)\.app$`)

// flag maps Jamf status strings: ENABLED / APP_STORE* -> true, DISABLED ->
// false, empty / NOT_COLLECTED / UNKNOWN -> nil (booleans pass through).
func flag(v any) *bool {
	if b, ok := v.(bool); ok {
		return &b
	}
	t := strings.ToUpper(connectors.Str(v))
	if t == "" || t == "NOT_COLLECTED" || t == "UNKNOWN" {
		return nil
	}
	r := t == "ENABLED" || strings.HasPrefix(t, "APP_STORE")
	return &r
}

// encryptionState is the FileVault state in words (encrypting and
// decrypting are in progress).
func encryptionState(m map[string]any) string {
	switch strings.ToUpper(connectors.StrAt(m, "diskEncryption", "bootPartitionEncryptionDetails", "partitionFileVault2State")) {
	case "ENCRYPTED":
		return "encrypted"
	case "ENCRYPTING":
		return "encrypting"
	case "DECRYPTING":
		return "decrypting"
	case "UNENCRYPTED", "NOT_ENCRYPTED", "DECRYPTED":
		return "not_encrypted"
	}
	switch strings.ToUpper(connectors.StrAt(m, "operatingSystem", "fileVault2Status")) {
	case "ALL_ENCRYPTED", "BOOT_ENCRYPTED":
		return "encrypted"
	case "NOT_ENCRYPTED", "SOME_ENCRYPTED":
		return "not_encrypted"
	}
	return ""
}

func encryption(m map[string]any) *bool {
	yes, no := true, false
	switch strings.ToUpper(connectors.StrAt(m, "operatingSystem", "fileVault2Status")) {
	case "ALL_ENCRYPTED", "BOOT_ENCRYPTED":
		return &yes
	case "NOT_ENCRYPTED", "SOME_ENCRYPTED":
		return &no
	}
	switch strings.ToUpper(connectors.StrAt(m, "diskEncryption", "bootPartitionEncryptionDetails", "partitionFileVault2State")) {
	case "ENCRYPTED":
		return &yes
	case "UNENCRYPTED", "NOT_ENCRYPTED", "DECRYPTED", "DECRYPTING":
		return &no
	}
	return nil
}

// extensionAttributes collects extensionAttributes arrays at the top level
// and inside sections (depth <= 2). Duplicate names (case-insensitive) keep
// the last value; the result is sorted by name.
func extensionAttributes(m map[string]any) []core.ExtensionAttribute {
	byName := map[string]core.ExtensionAttribute{}
	var visit func(v any, depth int)
	visit = func(v any, depth int) {
		obj, ok := v.(map[string]any)
		if !ok || depth > 2 {
			return
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := obj[k]
			if arr, ok := child.([]any); ok {
				if k != "extensionAttributes" {
					continue
				}
				for _, a := range arr {
					name := connectors.StrAt(a, "name")
					if name == "" {
						continue
					}
					var vals []string
					src, isArr := connectors.Get(a, "values").([]any)
					if !isArr {
						src = []any{connectors.Get(a, "value")}
					}
					for _, x := range src {
						if s := connectors.Str(x); s != "" {
							vals = append(vals, s)
						}
					}
					byName[strings.ToLower(name)] = core.ExtensionAttribute{Name: name, Value: strings.Join(vals, ", ")}
				}
				continue
			}
			visit(child, depth+1)
		}
	}
	visit(m, 0)
	if len(byName) == 0 {
		return nil
	}
	out := make([]core.ExtensionAttribute, 0, len(byName))
	for _, a := range byName {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

var (
	armRE   = regexp.MustCompile(`arm64|aarch64|apple`)
	intelRE = regexp.MustCompile(`x86_64|x64|amd64|i386|intel`)
)

// NormalizeArchitecture maps arm64/aarch64/apple -> "arm64",
// x86_64/x64/amd64/i386/intel -> "x86_64", else "".
func NormalizeArchitecture(v string) string {
	t := strings.ToLower(v)
	switch {
	case armRE.MatchString(t):
		return "arm64"
	case intelRE.MatchString(t):
		return "x86_64"
	}
	return ""
}
