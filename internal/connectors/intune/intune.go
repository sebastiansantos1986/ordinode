// Package intune is the read-only Microsoft Intune connector (Microsoft
// Graph v1.0, app-only client credentials), ported from PatchOps
// integrations/intune.mjs. It implements core.SourceConnector and
// core.GroupResolver.
//
// Entra app permissions (application, admin consent): required
// DeviceManagementManagedDevices.Read.All; optional
// DeviceManagementConfiguration.Read.All (exact installed-KB lists from the
// contrib/intune/Detect-InstalledKBs.ps1 Remediation, read from the Graph
// BETA deviceHealthScripts/{id}/deviceRunStates endpoint) and
// GroupMember.Read.All + User.Read.All (group conditions).
//
// OWNER: module M3 "connectors". Imports allowed: standard library,
// internal/core, internal/connectors.
//
// Required tests: see internal/connectors/doc.go (Intune items).
package intune

import (
	"context"
	"net/http"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Config holds the connector settings. ClientSecret is a credential: it is
// never logged, persisted or returned (String/GoString redact it).
type Config struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	// IncludeApps fetches discovered apps per device (one Graph call per
	// PC whose lastSyncDateTime changed). Default true in config.
	IncludeApps bool
	// AppConcurrency: parallel app calls (1..10, 0 -> 4).
	AppConcurrency int
	// KBScriptID is the Remediation GUID (empty = exact KB lists off).
	KBScriptID string
	// GraphURL / GraphBetaURL / LoginURL override endpoints in tests
	// ("" -> https://graph.microsoft.com/v1.0, .../beta,
	// https://login.microsoftonline.com).
	GraphURL, GraphBetaURL, LoginURL string
	HTTP                             *http.Client
}

// Configured reports whether tenant, client ID and secret are all set.
func (c Config) Configured() bool {
	return c.TenantID != "" && c.ClientID != "" && c.ClientSecret != ""
}

// String never prints the secret.
func (c Config) String() string {
	return "intune.Config{TenantID:" + c.TenantID + " ClientID:" + c.ClientID + " ClientSecret:[redacted]}"
}

// GoString never prints the secret.
func (c Config) GoString() string { return c.String() }

// Connector implements core.SourceConnector and core.GroupResolver.
type Connector struct {
	cfg Config
}

var (
	_ core.SourceConnector = (*Connector)(nil)
	_ core.GroupResolver   = (*Connector)(nil)
)

// New validates cfg (ErrInvalid when not Configured or KBScriptID is not a GUID).
func New(cfg Config) (*Connector, error) { return nil, core.ErrNotImplemented }

// Kind implements core.SourceConnector.
func (c *Connector) Kind() core.SourceKind { return core.SourceIntune }

// Label implements core.SourceConnector.
func (c *Connector) Label() string { return "Microsoft Intune" }

// Collect implements core.SourceConnector.
func (c *Connector) Collect(ctx context.Context, full bool, progress func(string)) ([]core.SourceRecord, error) {
	return nil, core.ErrNotImplemented
}

// Capabilities implements core.SourceConnector (devices, kb_reports, groups).
func (c *Connector) Capabilities() []core.SourceCapability { return nil }

// ExportState implements core.SourceConnector (per-device app cache keyed
// by lastSyncDateTime, last group membership).
func (c *Connector) ExportState() ([]byte, error) { return nil, core.ErrNotImplemented }

// ImportState implements core.SourceConnector.
func (c *Connector) ImportState(state []byte) error { return core.ErrNotImplemented }

// ResolveGroups implements core.GroupResolver.
func (c *Connector) ResolveGroups(ctx context.Context, wanted []core.GroupCondition) (core.UserGroups, error) {
	return nil, core.ErrNotImplemented
}

// NormalizePlatform maps Graph operatingSystem to macos|windows|ios|android|linux|other.
func NormalizePlatform(operatingSystem string) string { return "" }

// WindowsName returns "Windows 11" for build >= 22000, "Windows 10" below,
// "Windows" when the build is unknown.
func WindowsName(osVersion string) string { return "" }

// ParseKBOutput extracts KB IDs after "ORDINODE_KBS:" (or the legacy
// "PATCHOPS_KBS:") from a Remediation detection output; nil when absent.
func ParseKBOutput(output string) []string { return nil }
