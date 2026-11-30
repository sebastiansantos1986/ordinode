package posture

import (
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Pure engine (no I/O). Exported so internal/patching tests and the
// posturetest fixtures can build snapshots without a store.

// MDMRecords converts Ordinode MDM devices and their inventory snapshots
// (newest first, any sources) into SourceRecords with Source core.SourceMDM.
// Devices with status unenrolled or unmanaged produce no record.
func MDMRecords(devices []core.Device, inventory map[string][]core.InventorySnapshot) []core.SourceRecord {
	return nil
}

// AgentRecords converts active agents into SourceRecords with Source
// core.SourceAgent; inventory maps Device.ID to the newest
// InventorySourceAgent snapshot of that device.
func AgentRecords(agents []core.Agent, inventory map[string]*core.InventorySnapshot) []core.SourceRecord {
	return nil
}

// DeviceKey is the correlation key of a record ("sn:", "host:", "src:").
func DeviceKey(r core.SourceRecord) string { return "" }

// AppKey normalizes an app display name for fleet-wide comparison (".app",
// "(x64)", trailing versions such as "7-Zip 25.01", "update N" removed).
func AppKey(name string) string { return "" }

// IsMacSystemApp reports built-in Apple apps (com.apple.* except Safari,
// or a known system app name without bundle id).
func IsMacSystemApp(app core.SourceApp) bool { return false }

// Merge groups records into FleetDevices (unevaluated: Issues nil).
// deviceIDs maps "<source>:<source_id>" of mdm/agent records to the
// Ordinode Device.ID so those groups get it as FleetDevice.ID.
func Merge(records []core.SourceRecord, deviceIDs map[string]string) []core.FleetDevice {
	return nil
}

// Input is everything Compute needs besides the records.
type Input struct {
	Now        time.Time
	Settings   core.PostureSettings
	Published  core.OSBaselines // vendor feeds (zero = none)
	Connected  map[core.SourceKind]bool
	Catalog    []core.CatalogEntry
	Rules      []core.SoftwareRule
	Patches    []core.TrackedPatch
	Feeds      core.FeedService // nil = no OS CVEs / KEV
	UserGroups core.UserGroups
	DeviceIDs  map[string]string // see Merge
	// AgentStaleAfter: agent not reporting threshold (0 -> 3 x 900s).
	AgentStaleAfter time.Duration
}

// Compute merges, evaluates and aggregates (PatchOps computePosture).
func Compute(records []core.SourceRecord, in Input) (*core.PostureSnapshot, error) {
	return nil, core.ErrNotImplemented
}

// Summarize returns the list form of a device.
func Summarize(d *core.FleetDevice) core.FleetDeviceSummary { return core.FleetDeviceSummary{} }
