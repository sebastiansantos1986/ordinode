// Package appcatalog is Ordinode's catalog of third-party apps that the
// Ordinode Agent can patch (docs/plans/app-patching.md).
//
// One Entry describes one app on one platform: how the agent finds it on a
// computer (Windows uninstall key DisplayName / Publisher; macOS bundle ID),
// where Ordinode learns the vendor's latest version (an official HTTPS
// endpoint on an allow-listed host), where the installer comes from (a URL
// template on an allow-listed host), who must have signed it (Windows
// Authenticode signer name; macOS Developer ID Team ID), the installer type
// with its silent arguments, and which processes to close first.
//
// The catalog is data reviewed like code: catalog.json is embedded in the
// binary and its SHA-256 is pinned in EmbeddedSHA256 (a test fails when the
// file changes without the pin, so every change is a deliberate, reviewed
// commit). Catalog refreshes from Ordinode's repository between releases
// must be signed with Ed25519 (LoadSigned); nothing is fetched at run time
// yet.
//
// Safety rules enforced by Load (a catalog that breaks one is rejected as a
// whole):
//   - every URL is https and its host is in the catalog's allowed_hosts;
//   - download templates may only use the {version*} placeholders, and the
//     discovered version must match VersionRE before it is substituted;
//   - every entry names its expected signer (no unsigned installers);
//   - installer arguments come from a small vocabulary (ArgRE / MSIPropRE),
//     never shell metacharacters or paths;
//   - detection patterns use a regex subset that means the same in Go (RE2)
//     and .NET (the Windows agent) (PatternRE).
//
// Imports allowed: standard library and internal/core.
package appcatalog
