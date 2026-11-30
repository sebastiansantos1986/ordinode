# agentinstall — implementation notes (module M4)

- Pure builders; validation is strict because the values end up on an MSI
  command line and in a profile:
  - `ValidatePackage` additionally requires `Version` (`[0-9A-Za-z.+_-]`,
    <= 64), a **lowercase** SHA-256 (the agent service lower-cases on save),
    an optional macOS `TeamID` of 10 upper-case alphanumerics, and no
    `ProductCode` on macOS packages.
  - URLs: absolute `https`, no user info, no spaces, quotes or control
    characters (so `SERVERURL="..."` cannot be broken out of).
  - The enrollment secret must match `[A-Za-z0-9_\-:.]{16,200}`: a
    `core.RandomSecret` or an install ticket (`ticket:<base64url>`, see
    `internal/agentapi/NOTES.md`).
- Windows: LocURI `./Device/Vendor/MSFT/EnterpriseDesktopAppManagement/MSI/%7B<GUID>%7D/DownloadInstall`
  (braces percent-encoded as in Microsoft's examples, GUID upper-cased).
  Ops: `Add` (Format `node`) then `Exec` (Format `xml`, Type `text/plain`)
  with the `MsiInstallJob` document. Every value is XML-escaped inside the
  document; the SyncML encoder escapes the document again as `<Data>` text.
  The command line quotes its values:
  `/quiet SERVERURL="<url>" ENROLLMENTTOKEN="<secret>"`.
- macOS `InstallAgent`: `InstallEnterpriseApplication` with an inline
  `Manifest`; the whole package is one SHA-256 chunk (`sha256-size` = file
  size, `sha256s` = [digest]). It never carries the secret.
- macOS `InstallAgentConfig` without `EnrollmentSecret` builds the same
  profile without `EnrollmentToken`; agentapi queues it after the agent
  enrolled so the Mac stops carrying the ticket.
- macOS `InstallAgentConfig`: `InstallProfile` of an unsigned, device-scope
  profile (`PayloadScope System`) with one
  `com.apple.ManagedClient.preferences` payload forcing `ServerURL` and
  `EnrollmentToken` for `com.ordinode.agent`. Payload UUIDs are derived
  deterministically from the inputs. `ApplePayload` has no organization
  input, so it uses `DefaultOrganization` ("Ordinode");
  `AgentConfigProfile` takes one.
- Untested on devices: the MsiInstallJob and the inline manifest follow the
  Microsoft / Apple documentation but have not been run against Windows or
  macOS clients (the packages do not exist yet).
