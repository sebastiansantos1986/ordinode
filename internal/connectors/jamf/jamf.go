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
	"net/http"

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

// Connector implements core.SourceConnector.
type Connector struct {
	cfg Config
}

var _ core.SourceConnector = (*Connector)(nil)

// New validates cfg (https URL required except for loopback test servers).
func New(cfg Config) (*Connector, error) { return nil, core.ErrNotImplemented }

// Kind implements core.SourceConnector.
func (c *Connector) Kind() core.SourceKind { return core.SourceJamf }

// Label implements core.SourceConnector.
func (c *Connector) Label() string { return "Jamf Pro" }

// Collect implements core.SourceConnector.
func (c *Connector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	return nil, core.ErrNotImplemented
}

// Capabilities implements core.SourceConnector (computers).
func (c *Connector) Capabilities() []core.SourceCapability { return nil }

// ExportState implements core.SourceConnector (no incremental state: nil).
func (c *Connector) ExportState() ([]byte, error) { return nil, core.ErrNotImplemented }

// ImportState implements core.SourceConnector.
func (c *Connector) ImportState(state []byte) error { return core.ErrNotImplemented }

// NormalizeComputer converts one computers-inventory result.
func NormalizeComputer(raw json.RawMessage) (core.SourceRecord, error) {
	return core.SourceRecord{}, core.ErrNotImplemented
}

// NormalizeArchitecture maps arm64/aarch64/apple -> "arm64",
// x86_64/x64/amd64/i386/intel -> "x86_64", else "".
func NormalizeArchitecture(v string) string { return "" }
