// Package posture merges Ordinode MDM devices, Ordinode Agent inventory and
// the read-only external sources (Intune, Jamf, CrowdStrike) into one
// FleetDevice per physical device and evaluates explainable posture checks
// (PatchOps services/control-plane/src/posture-engine.mjs,
// posture-service.mjs and fleet-config.mjs). *Service implements
// core.PostureService.
//
// OWNER: module M1 "feeds+posture" (docs/merge-patchops.md).
// Imports allowed: standard library, internal/core, internal/posture/query.
// (It talks to the source service and feeds only through core.SourceService
// and core.FeedService, and reads catalog entries straight from the store:
// it never imports internal/feeds, internal/connectors or internal/patching.)
//
// Inputs of a computation (Service.Snapshot):
//   - Ordinode Devices (Store.ListDevices, every page; status unenrolled
//     excluded) -> MDMRecords: Source mdm, SourceID Device.ID, fields from
//     the Device and its newest MDM inventory snapshots (DeviceInformation,
//     SecurityInfo -> Encrypted/Firewall/SIP, InstalledApplicationList ->
//     Apps with AppsCollected); LastCheckIn = Device.LastSeenAt; Managed =
//     status enrolled.
//   - Agents (Store.ListAgents status active) -> AgentRecords: Source agent,
//     SourceID Agent.ID, from Agent.Health (KBs, encryption, user,
//     architecture) and the newest InventorySourceAgent snapshot of the
//     agent's device (OS, apps); LastCheckIn = Agent.LastSeenAt.
//   - External records: core.SourceService.Records (nil service = none).
//   - Catalog entries (Store.ListCatalogEntries), rules / tracked patches /
//     dashboards (Store settings, defaults when unset), feeds, user groups.
//
// Merge (Merge): group by DeviceKey (serial via core.NormalizeSerial, else
// short hostname, else source id). Every record of an Ordinode Device (mdm
// and agent records with the same Device.ID) always lands in the same group,
// and the group's FleetDevice.ID is that Device.ID. Agent records never key
// by what they report; an agent-only device joins a Jamf / Intune /
// CrowdStrike group only by the corroborated serial rule of
// joinAgentOnlyDevices (serial + hostname, or model with TrustSerial; one
// claimant; no MDM record). TrustSerial: agent fallback-only for every
// field (AgentJoin "trusted"); otherwise none of the agent's data is used,
// popups skip the device and it is not agent coverage (AgentJoin "claim",
// FleetDevice.AgentActionable; the agent source is SourcePresence
// Unconfirmed); "serial_claim" conflict
// when refused or unconfirmed. Field precedence per
// platform: macOS mdm > jamf > agent > intune > crowdstrike; Windows
// intune > mdm > agent > crowdstrike > jamf; first non-empty wins. OS
// version: freshest precise record, approximate (CrowdStrike) only fills
// gaps; macOS "26.5.0" shown as "26.5". App inventory source: macOS agent >
// mdm > jamf > crowdstrike > intune; Windows agent > crowdstrike > intune >
// mdm > jamf. Only macos/windows devices are kept.
//
// Checks (severity): disk not encrypted (critical); OS unsupported (Windows
// build < 22000, macOS >= 3 releases behind using core.MacReleaseIndex)
// (critical); jailbroken (critical); Intune noncompliant/conflict/error
// (high); stale > 2x StaleDays (high) / > StaleDays (medium); SIP off
// (high); Mac missing from Jamf / PC missing from Intune when that source
// is connected (high); not in CrowdStrike / sensor not reporting / RFM
// (high); contained (medium); unmanaged in Jamf (medium); Intune grace
// period (medium); Gatekeeper off (medium); OS update pending (medium);
// older release / firewall off / no Intune compliance signal (low); OS
// below configured minimum (high); apps behind (catalog severity, else
// watch-listed major gap high / minor medium, others low); software rule
// violations and OS rules (rule severity); tracked KBs missing (highest
// patch severity); CVEs: any exploited/KEV -> critical, else critical CVEs
// -> high, else high CVEs -> medium. NEW in Ordinode: "MDM enrolled but no
// Ordinode Agent" is NOT a check (agent is optional); "agent not
// reporting" (agent LastSeenAt older than 3x policy inventory interval
// while MDM saw the device in the last 7 days) is medium.
// Risk score = min(100, sum of core.SeverityWeight); fleet score = average
// of 100 - risk. App targets: catalog approved version, else newest version
// in the fleet (macOS built-in com.apple.* apps skipped except Safari).
//
// macOS updates (osupdates.go, issue #27, read-only): per Mac
// FleetDevice.MacOSUpdate from the same OS baselines (status up_to_date |
// security_update | major_upgrade | unsupported | unknown, the target
// release, OS CVEs it closes and how many are exploited, Apple support of
// the major, hardware support from SOFA SupportedModels by any source's
// model identifier, else the marketing name; unknown hardware on an
// unsupported major keeps the target on its own major, CheckHardware);
// OSUpdates /
// WriteOSUpdatesCSV / WriteJamfSerialsCSV serve GET /posture/os-updates.
//
// Caching and history: stale-while-revalidate (issue #12, see
// readSnapshot). Readers get the cached snapshot at once; a background
// build (single flight) replaces it when it is 5 minutes old, the catalog
// changes, or after Invalidate (source sync, feed refresh, device delete
// or unenroll, every configuration save). Run builds at server start and
// every 2 minutes, so check-ins show up within ~2 minutes. Only the first
// build ever is waited for; Snapshot(fresh) (Sync now) builds and waits.
// One posture history point per
// server-local day (MetricSeriesPosture, 180 kept) and one count per
// dashboard query per day (MetricSeriesQueryPrefix, 180 kept). Sample-fleet
// mode is NOT ported (no fake data in the product; the generator lives in
// posturetest for tests only).
//
// Required tests (fixtures only): serial correlation across mdm + agent +
// intune + jamf + crowdstrike, placeholder serials fall back to hostname,
// macOS 15 -> 26 ordering, every check above, approved baselines override
// fleet-newest, missing-MDM only when that MDM is connected, CVE merge with
// KEV (feeds fake), rules v2 / OS rules / tracked KB inference, dashboards
// sanitize + default dashboards, unknown-rule widget warning, CSV formula
// neutralisation, cache invalidation, history points, and the PatchOps
// tests of posture.test.mjs and fleet.test.mjs that apply.
package posture
