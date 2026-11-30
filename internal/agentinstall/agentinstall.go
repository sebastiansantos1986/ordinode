package agentinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

// AgentPreferenceDomain is the managed-preferences domain the macOS agent
// reads (ServerURL, EnrollmentToken) and the agent bundle identifier.
const AgentPreferenceDomain = "com.ordinode.agent"

// LocURIEnterpriseMSIPrefix is the EnterpriseDesktopAppManagement MSI node.
const LocURIEnterpriseMSIPrefix = "./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/"

// MSI enforcement defaults (minutes / count), as in the Microsoft examples.
const (
	MSITimeoutMinutes       = 10
	MSIRetryCount           = 3
	MSIRetryIntervalMinutes = 5
)

// Apple request types built here.
const (
	RequestInstallEnterpriseApplication = "InstallEnterpriseApplication"
	RequestInstallProfile               = "InstallProfile"
)

// DefaultOrganization is the PayloadOrganization of the agent config profile
// when none is given (ApplePayload has no organization input).
const DefaultOrganization = "Ordinode"

var (
	sha256Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	productCodeRe = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)
	bundleIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]{0,154}$`)
	teamIDRe      = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	versionRe     = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_\-]{0,63}$`)
	// secretRe: agent enrollment secrets (core.RandomSecret, base64url) and
	// install tickets ("ticket:" + base64url). Nothing that could add an MSI
	// property or break out of a quoted command-line value.
	secretRe = regexp.MustCompile(`^[A-Za-z0-9_\-:.]{16,200}$`)
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("agentinstall: "+format+": %w", append(a, core.ErrInvalid)...)
}

// ValidatePackage checks an AgentPackage for its platform (https URL,
// 64-hex SHA256, SizeBytes > 0; macOS BundleIdentifier; Windows ProductCode
// "{8-4-4-4-12}"). Errors wrap core.ErrInvalid.
//
// Additionally (implementer): Version is required ([0-9A-Za-z.+_-], <= 64),
// SHA256 must be lowercase, TeamID (macOS, optional) is 10 upper-case
// alphanumerics, Publisher (Windows, optional) <= 200 printable characters.
func ValidatePackage(p core.AgentPackage) error {
	if !p.Platform.Valid() {
		return invalid("unknown platform %q", p.Platform)
	}
	if err := validateHTTPSURL("package url", p.URL); err != nil {
		return err
	}
	if !sha256Re.MatchString(p.SHA256) {
		return invalid("sha256 must be 64 lowercase hex characters")
	}
	if p.SizeBytes <= 0 {
		return invalid("size_bytes must be > 0")
	}
	if !versionRe.MatchString(p.Version) {
		return invalid("version %q is empty or contains invalid characters", p.Version)
	}
	switch p.Platform {
	case core.PlatformMacOS:
		if !bundleIDRe.MatchString(p.BundleIdentifier) {
			return invalid("macOS packages need a bundle_identifier")
		}
		if p.TeamID != "" && !teamIDRe.MatchString(p.TeamID) {
			return invalid("team_id must be 10 upper-case letters or digits")
		}
		if p.ProductCode != "" {
			return invalid("product_code is for Windows packages")
		}
	case core.PlatformWindows:
		if !productCodeRe.MatchString(p.ProductCode) {
			return invalid("product_code must be a GUID in braces {8-4-4-4-12}")
		}
		if len(p.Publisher) > 200 || strings.IndexFunc(p.Publisher, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return invalid("publisher is too long or contains control characters")
		}
	}
	return nil
}

// validateHTTPSURL accepts an absolute https URL with a host, no user info
// and no characters that would need quoting on an MSI command line.
func validateHTTPSURL(what, raw string) error {
	if raw == "" || len(raw) > 2048 {
		return invalid("%s is empty or too long", what)
	}
	if strings.ContainsAny(raw, "\" \t\r\n\x00") {
		return invalid("%s contains spaces, quotes or control characters", what)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return invalid("%s: %v", what, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return invalid("%s must be an absolute https URL", what)
	}
	if u.User != nil {
		return invalid("%s must not contain credentials", what)
	}
	return nil
}

func validateSecret(secret string) error {
	if !secretRe.MatchString(secret) {
		return invalid("enrollment secret is missing or has invalid characters")
	}
	return nil
}

func validateRequest(req core.AgentInstallRequest, platform core.Platform) error {
	if req.Package.Platform != platform {
		return invalid("package is for platform %q, want %q", req.Package.Platform, platform)
	}
	if err := ValidatePackage(req.Package); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// macOS

type envelope struct {
	CommandUUID string         `plist:"CommandUUID"`
	Command     map[string]any `plist:"Command"`
}

// ApplePayload builds the complete command plist (CommandUUID = cmdID) for
// CommandInstallAgent or CommandInstallAgentConfig.
//
// CommandInstallAgentConfig needs ServerURL; EnrollmentSecret is put in
// the profile when set. An empty EnrollmentSecret builds the "scrubbed"
// profile (same identifier, so it replaces the installed one) that the
// agent service queues once the agent has enrolled, so the device stops
// carrying the ticket in its managed preferences. CommandInstallAgent
// needs only the package and never contains the secret.
func ApplePayload(cmdID string, typ core.CommandType, req core.AgentInstallRequest) ([]byte, error) {
	if cmdID == "" {
		return nil, invalid("empty CommandUUID")
	}
	var cmd map[string]any
	switch typ {
	case core.CommandInstallAgentConfig:
		profile, err := AgentConfigProfile(req.ServerURL, req.EnrollmentSecret, DefaultOrganization)
		if err != nil {
			return nil, err
		}
		cmd = map[string]any{"RequestType": RequestInstallProfile, "Payload": profile}
	case core.CommandInstallAgent:
		if err := validateRequest(req, core.PlatformMacOS); err != nil {
			return nil, err
		}
		cmd = map[string]any{
			"RequestType": RequestInstallEnterpriseApplication,
			"Manifest":    manifest(req.Package),
		}
	default:
		return nil, invalid("unsupported agent command type %q", typ)
	}
	b, err := plist.Marshal(envelope{CommandUUID: cmdID, Command: cmd})
	if err != nil {
		return nil, fmt.Errorf("agentinstall: marshal %s: %w", typ, err)
	}
	return b, nil
}

// manifest is the inline InstallEnterpriseApplication manifest. The whole
// file is one SHA-256 chunk (sha256-size = file size).
func manifest(p core.AgentPackage) map[string]any {
	meta := map[string]any{
		"kind":              "software",
		"title":             "Ordinode Agent",
		"bundle-identifier": p.BundleIdentifier,
		"bundle-version":    p.Version,
		"sizeInBytes":       p.SizeBytes,
	}
	return map[string]any{
		"items": []any{map[string]any{
			"assets": []any{map[string]any{
				"kind":        "software-package",
				"url":         p.URL,
				"sha256-size": p.SizeBytes,
				"sha256s":     []any{p.SHA256},
			}},
			"metadata": meta,
		}},
	}
}

// deterministicUUID derives an RFC 4122-shaped (version 5 style) UUID from
// the inputs so the builder stays pure and repeatable.
func deterministicUUID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	s := strings.ToUpper(hex.EncodeToString(b))
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

// AgentConfigProfile returns the unsigned .mobileconfig carrying the agent
// enrollment settings (PayloadIdentifier AgentPreferenceDomain + ".config").
// It holds one com.apple.ManagedClient.preferences payload that forces
// ServerURL and EnrollmentToken in the AgentPreferenceDomain domain
// (device scope; the agent is a root LaunchDaemon). An empty
// enrollmentSecret leaves EnrollmentToken out: installed after the agent
// enrolled, that profile replaces the one carrying the ticket.
func AgentConfigProfile(serverURL, enrollmentSecret, organization string) ([]byte, error) {
	if err := validateHTTPSURL("server url", serverURL); err != nil {
		return nil, err
	}
	if enrollmentSecret != "" {
		if err := validateSecret(enrollmentSecret); err != nil {
			return nil, err
		}
	}
	settings := map[string]any{"ServerURL": serverURL}
	description := "Server address and one-time enrollment ticket for the Ordinode Agent."
	if enrollmentSecret != "" {
		settings["EnrollmentToken"] = enrollmentSecret
	} else {
		description = "Server address of the Ordinode Agent."
	}
	organization = strings.TrimSpace(organization)
	if organization == "" {
		organization = DefaultOrganization
	}
	if len(organization) > 200 {
		organization = organization[:200]
	}
	ident := AgentPreferenceDomain + ".config"
	prefs := map[string]any{
		"PayloadType":        "com.apple.ManagedClient.preferences",
		"PayloadIdentifier":  ident + ".preferences",
		"PayloadUUID":        deterministicUUID(ident, "preferences", serverURL, enrollmentSecret),
		"PayloadVersion":     1,
		"PayloadDisplayName": "Ordinode Agent settings",
		"PayloadContent": map[string]any{
			AgentPreferenceDomain: map[string]any{
				"Forced": []any{map[string]any{
					"mcx_preference_settings": settings,
				}},
			},
		},
	}
	top := map[string]any{
		"PayloadType":         "Configuration",
		"PayloadIdentifier":   ident,
		"PayloadUUID":         deterministicUUID(ident, serverURL, enrollmentSecret),
		"PayloadVersion":      1,
		"PayloadDisplayName":  "Ordinode Agent",
		"PayloadDescription":  description,
		"PayloadOrganization": organization,
		"PayloadScope":        "System",
		"PayloadContent":      []any{prefs},
	}
	b, err := plist.Marshal(top)
	if err != nil {
		return nil, fmt.Errorf("agentinstall: marshal profile: %w", err)
	}
	return b, nil
}

// ---------------------------------------------------------------------------
// Windows

// MSILocURI returns the DownloadInstall node of a product code. The braces
// are percent-encoded as in Microsoft's EnterpriseDesktopAppManagement
// examples (%7B...%7D).
func MSILocURI(productCode string) string {
	pc := strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(productCode, "{"), "}"))
	return LocURIEnterpriseMSIPrefix + "%7B" + pc + "%7D/DownloadInstall"
}

// MSICommandLine returns the msiexec arguments passed to the agent MSI.
// Values are quoted; ValidatePackage / the secret check guarantee they
// contain no quotes or whitespace.
func MSICommandLine(serverURL, secret string) string {
	return `/quiet SERVERURL="` + serverURL + `" ENROLLMENTTOKEN="` + secret + `"`
}

// WindowsOps builds the OMA-DM operations for CommandInstallAgent: an Add
// of the DownloadInstall node (Format node) then an Exec with the
// MsiInstallJob document (Format xml). Every value is XML-escaped inside
// the document (the SyncML encoder escapes the document again as text).
func WindowsOps(req core.AgentInstallRequest) ([]core.WindowsOp, error) {
	if err := validateRequest(req, core.PlatformWindows); err != nil {
		return nil, err
	}
	if err := validateHTTPSURL("server url", req.ServerURL); err != nil {
		return nil, err
	}
	if err := validateSecret(req.EnrollmentSecret); err != nil {
		return nil, err
	}
	p := req.Package
	pc := "{" + strings.ToUpper(strings.Trim(p.ProductCode, "{}")) + "}"
	var b strings.Builder
	b.WriteString(`<MsiInstallJob id="`)
	b.WriteString(xmlEscape(pc))
	b.WriteString(`"><Product Version="`)
	b.WriteString(xmlEscape(p.Version))
	b.WriteString(`"><Download><ContentURLList><ContentURL>`)
	b.WriteString(xmlEscape(p.URL))
	b.WriteString(`</ContentURL></ContentURLList></Download><Validation><FileHash>`)
	b.WriteString(xmlEscape(strings.ToUpper(p.SHA256)))
	b.WriteString(`</FileHash></Validation><Enforcement><CommandLine>`)
	b.WriteString(xmlEscape(MSICommandLine(req.ServerURL, req.EnrollmentSecret)))
	fmt.Fprintf(&b, `</CommandLine><TimeOut>%d</TimeOut><RetryCount>%d</RetryCount><RetryInterval>%d</RetryInterval></Enforcement></Product></MsiInstallJob>`,
		MSITimeoutMinutes, MSIRetryCount, MSIRetryIntervalMinutes)
	loc := MSILocURI(p.ProductCode)
	return []core.WindowsOp{
		{Verb: core.VerbAdd, LocURI: loc, Format: "node"},
		{Verb: core.VerbExec, LocURI: loc, Format: "xml", Type: "text/plain", Data: b.String()},
	}, nil
}

// xmlEscape escapes text for both element content and double-quoted
// attribute values.
func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}
