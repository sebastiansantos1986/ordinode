package core

import (
	"context"
	"time"
)

// Scanner diagnostics (issue #15): GET /api/v1/posture/vulnerabilities/
// diagnose explains, for one device, why each CVE of the scanner
// comparison is found by both scanners, by Ordinode only or by
// CrowdStrike only, with the evidence Ordinode used. Read-only, admin
// only, bounded (VulnDiagnoseMaxLimit findings).

// VulnDiagnoseRequest selects the device and, optionally, the comparison
// product ("Windows build 26200", "Google Chrome"; case-insensitive,
// a part of the name is enough), the bucket ("both", "ordinode_only",
// "crowdstrike_only", "not_covered"; "" = every bucket but both) and a
// CVE.
type VulnDiagnoseRequest struct {
	Device  string
	Product string
	Bucket  string
	CVE     string
	Limit   int // 0 -> VulnDiagnoseDefaultLimit; max VulnDiagnoseMaxLimit
}

// Diagnostic limits.
const (
	VulnDiagnoseDefaultLimit = 200
	VulnDiagnoseMaxLimit     = 1000
)

// Comparison buckets of one device + CVE finding.
const (
	VulnBucketBoth            = "both"
	VulnBucketOrdinodeOnly    = "ordinode_only"
	VulnBucketCrowdStrikeOnly = "crowdstrike_only"
	VulnBucketNotCovered      = "not_covered"
)

// VulnDiagnosis is the answer of the diagnostic endpoint.
type VulnDiagnosis struct {
	GeneratedAt time.Time `json:"generated_at"` // of the posture snapshot
	DeviceID    string    `json:"device_id"`
	Hostname    string    `json:"hostname"`
	Platform    string    `json:"platform"`
	// Compared: the device counts in the comparison card (it has a
	// CrowdStrike record, an app inventory and vulnerability data).
	Compared bool            `json:"compared"`
	Note     string          `json:"note,omitempty"`
	OS       VulnDiagnosisOS `json:"os"`
	// AppsSource: the inventory Ordinode scanned apps from.
	AppsSource SourceKind `json:"apps_source,omitempty"`
	// Products: the comparison of this device per product (every
	// product, not only the filtered one).
	Products []ScannerProductCompare `json:"products"`
	// Apps: installed apps of the filtered product (or of every product
	// of the listed findings), with the version Ordinode compares.
	Apps []VulnDiagnosisApp `json:"apps,omitempty"`
	// Findings: the device's findings matching the request, ordered by
	// bucket (ordinode_only, crowdstrike_only, not_covered, both), product
	// and CVE; Total counts them before Limit.
	Findings  []VulnDiagnosisFinding `json:"findings"`
	Total     int                    `json:"total"`
	Truncated bool                   `json:"truncated"`
}

// VulnDiagnosisOS is the OS version evidence of the device.
type VulnDiagnosisOS struct {
	Name    string `json:"name"`
	Version string `json:"version"` // the version Ordinode scanned
	// Source: the record the version came from ("" = unknown).
	Source SourceKind `json:"source,omitempty"`
	// Sources: every record's OS version and check-in.
	Sources []VulnDiagnosisOSSource `json:"sources"`
	// Feed: what the public feed knows for this version (nil = no feed).
	Feed *OSFeedSummary `json:"feed,omitempty"`
}

// VulnDiagnosisOSSource is one record's view of the OS.
type VulnDiagnosisOSSource struct {
	Source      SourceKind `json:"source"`
	Version     string     `json:"version"`
	LastCheckIn *time.Time `json:"last_check_in,omitempty"`
	Used        bool       `json:"used"`
	// Unconfirmed: an Ordinode Agent joined by an unconfirmed serial claim
	// (SourcePresence.Unconfirmed); its version is not the device's.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// VulnDiagnosisApp is one installed app of a curated product.
type VulnDiagnosisApp struct {
	Name      string `json:"name"`
	Version   string `json:"version"` // as the inventory reports it
	BundleID  string `json:"bundle_id,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Path      string `json:"path,omitempty"`
	Product   string `json:"product"`          // curated product
	Compared  string `json:"compared_version"` // the version matched against NVD ("" = none)
	// CrowdStrike: the versions CrowdStrike's findings name for this
	// product on the device ("Chrome 142.0.7444.162" -> 142.0.7444.162).
	CrowdStrike []string `json:"crowdstrike_versions,omitempty"`
}

// VulnDiagnosisFinding is one device + CVE finding with its evidence.
type VulnDiagnosisFinding struct {
	CVE     string `json:"cve"`
	Bucket  string `json:"bucket"`
	Kind    string `json:"kind"`    // "os" | "app" | ""
	Product string `json:"product"` // comparison product
	// What each scanner reported.
	CrowdStrike *VulnDiagnosisReport `json:"crowdstrike,omitempty"`
	Ordinode    *VulnDiagnosisReport `json:"ordinode,omitempty"`
	// Evidence from the public feeds: for an Ordinode finding, the
	// feed data that matched; for a CrowdStrike-only one, why Ordinode's
	// data did not match.
	OS  *OSFeedEvidence  `json:"os_evidence,omitempty"`
	App *AppFeedEvidence `json:"app_evidence,omitempty"`
}

// VulnDiagnosisReport is one scanner's view of a finding.
type VulnDiagnosisReport struct {
	Product     string   `json:"product,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	FixedIn     string   `json:"fixed_in,omitempty"`
	KBs         []string `json:"kbs,omitempty"`
	Remediation []string `json:"remediation,omitempty"`
	Feed        string   `json:"feed,omitempty"`
	Status      string   `json:"status,omitempty"`
}

// OSFeedSummary is what an OS feed knows for one OS version.
type OSFeedSummary struct {
	Feed string `json:"feed"` // "microsoft" | "apple"
	// Known: the feed covers the build (Windows) / major (macOS).
	Known bool `json:"known"`
	// Windows: feature build, UBR, newest fixing UBR of the build, the
	// builds of its servicing branch, months indexed.
	Build    int    `json:"build,omitempty"`
	UBR      int    `json:"ubr,omitempty"`
	Latest   string `json:"latest,omitempty"` // newest fixed version the feed lists for the build / major
	Branch   []int  `json:"branch,omitempty"`
	Months   int    `json:"months,omitempty"`
	CVEs     int    `json:"cves"` // CVEs the feed lists for the build / major
	Open     int    `json:"open"` // of those, open on this version
	ViaSib   int    `json:"open_lowered_by_branch,omitempty"`
	Hotpatch int    `json:"open_hotpatch_only,omitempty"`
	// Fixes: the open CVEs grouped by fix (KB + fixed version + product +
	// month), most CVEs first (max 20).
	Fixes []OSFeedFixGroup `json:"fixes,omitempty"`
}

// OSFeedFixGroup is a group of open OS CVEs with the same fix.
type OSFeedFixGroup struct {
	KB      string `json:"kb,omitempty"`
	FixedIn string `json:"fixed_in"`
	Product string `json:"feed_product,omitempty"`
	Month   string `json:"feed_month,omitempty"`
	CVEs    int    `json:"cves"`
}

// OSFeedEvidence explains one OS CVE against the feed for one version.
type OSFeedEvidence struct {
	CVE     string `json:"cve"`
	Feed    string `json:"feed"`
	Matched bool   `json:"matched"` // Ordinode reports it open on this version
	Reason  string `json:"reason"`
	// The feed row used (Windows: MSRC product, month document, KB,
	// fixed build; macOS: the SOFA release).
	Product string `json:"feed_product,omitempty"`
	Month   string `json:"feed_month,omitempty"`
	KB      string `json:"kb,omitempty"`
	FixedIn string `json:"fixed_in,omitempty"`
	// ListedFixedIn: the fixed build MSRC lists for the device's build
	// when an earlier fix of the same servicing branch (ViaBuild) was used.
	ListedFixedIn string `json:"listed_fixed_in,omitempty"`
	ViaBuild      int    `json:"via_build,omitempty"`
	Hotpatch      bool   `json:"hotpatch,omitempty"`
	// OtherBuilds: where the feed lists the CVE when not for this build
	// ("10.0.26100.7171", "macOS 15.7.2").
	OtherBuilds []string `json:"other_builds,omitempty"`
}

// AppFeedEvidence explains one app CVE against NVD for one installed app.
type AppFeedEvidence struct {
	CVE     string `json:"cve"`
	Matched bool   `json:"matched"`
	Reason  string `json:"reason"`
	App     string `json:"app,omitempty"`     // installed app name
	Product string `json:"product,omitempty"` // curated product
	Version string `json:"compared_version,omitempty"`
	// Ranges: the NVD ranges of the CVE for the product, written
	// "<cpe>: >= a, < b [windows] [edition]" with "(contains)" on the ones
	// that contain the version and apply to the platform.
	Ranges  []string `json:"ranges,omitempty"`
	FixedIn string   `json:"fixed_in,omitempty"`
	// Derived: "derived from description" when NVD has not analyzed the
	// CVE yet and the range was read from its description (Chrome,
	// Firefox: Google's "prior to <version>", Mozilla's "Firefox < N").
	Derived string `json:"derived,omitempty"`
	// OtherProducts: curated products whose NVD data list the CVE.
	OtherProducts []string `json:"other_products,omitempty"`
	// Synced: when NVD data of the product's CPEs were last downloaded
	// completely ("" = never: NVD download incomplete).
	Synced map[string]string `json:"synced,omitempty"`
}

// OSVulnExplainer is optionally implemented by a FeedService: evidence
// for the diagnostic endpoint (never does I/O).
type OSVulnExplainer interface {
	OSFeedSummary(platform, osVersion string) *OSFeedSummary
	ExplainOS(platform, osVersion string, cves []string) []OSFeedEvidence
}

// AppVulnExplainer is optionally implemented by an IntelService:
// evidence for the diagnostic endpoint (never does I/O). compared is the
// version Ordinode compares ("" when the app is not a curated product
// or has no usable version); product the curated product name.
type AppVulnExplainer interface {
	ExplainApp(platform string, app SourceApp, cves []string) (product, compared string, ev []AppFeedEvidence)
}

// VulnDiagnoser is implemented by the posture service (assert it on
// Services.Posture).
type VulnDiagnoser interface {
	// DiagnoseVulnerabilities: ErrNotFound for an unknown device,
	// ErrInvalid for a bad bucket or limit.
	DiagnoseVulnerabilities(ctx context.Context, req VulnDiagnoseRequest) (*VulnDiagnosis, error)
}
