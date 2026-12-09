package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
)

// Routes added by the PatchOps merge (fleet_routes.go is the contract).
// Every handler answers 501 not_implemented when the core.Services field
// backing it is nil. Viewers are limited to GET/HEAD by ServeHTTP, so every
// write below is admin-only (bootstrap token, API tokens, admin users).

func (a *API) fleetRoutes() {
	p := core.PathAPIPrefix
	get, post, put, del := http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete

	// Posture
	a.handle(p+"posture", route{get: a.postureOverview})
	a.handle(p+"posture/summary", route{get: a.postureSummary})
	a.handle(p+"posture/devices", route{get: a.postureDevices})
	a.handle(p+"posture/sync", route{post: a.postureSync})
	a.handle(p+"posture/export.csv", route{get: a.postureExportCSV})
	a.handle(p+"posture/app-paths.csv", route{get: a.postureAppPathsCSV})
	a.handle(p+"posture/apps", route{get: a.postureApps})
	a.handle(p+"posture/apps/{id}/devices", route{get: a.postureAppRiskDevices})
	a.handle(p+"posture/app-risk", route{get: a.postureAppRisk})
	a.handle(p+"posture/app-risk.csv", route{get: a.postureAppRiskCSV})
	a.handle(p+"posture/app-risk/summary", route{get: a.postureAppRiskSummary})
	a.handle(p+"posture/app-risk/{id}/devices", route{get: a.postureAppRiskDevices})
	a.handle(p+"posture/scan", route{get: a.getPostureScan, post: a.postPostureScan})
	a.handle(p+"posture/encryption", route{get: a.postureEncryption})
	a.handle(p+"posture/encryption.csv", route{get: a.postureEncryptionCSV})
	a.handle(p+"posture/os-updates", route{get: a.postureOSUpdates})
	a.handle(p+"posture/os-updates.csv", route{get: a.postureOSUpdatesCSV})

	// Compliance (macOS Security Compliance Project baselines)
	a.registerPopupRoutes()
	a.registerAppPatchRoutes() // handlers_apppatch.go
	a.handle(p+"compliance/baselines", route{get: a.complianceBaselines})
	a.handle(p+"compliance/report", route{get: a.complianceReport})
	a.handle(p+"compliance/profiles.zip", route{get: a.complianceProfiles})
	a.handle(p+"compliance/script", route{get: a.complianceScript})
	a.handle(p+"compliance/jamf/groups", route{get: a.adminOnly(a.complianceJamfGroups)})
	a.handle(p+"compliance/jamf/setup", route{post: a.adminOnly(a.complianceJamfSetup)})
	a.handle(p+"agents/install-info", route{get: a.adminOnly(a.agentInstallInfo)})
	a.handle(p+"compliance/windows", route{get: a.complianceWindows})
	a.handle(p+"compliance/windows/policies/{id}/devices", route{get: a.complianceWindowsDevices})
	a.handle(p+"compliance/windows/baselines", route{post: a.adminOnly(a.complianceWindowsCreate)})
	a.handle(p+"posture/apps.csv", route{get: a.postureAppsCSV})
	a.handle(p+"posture/devices/{id}", route{get: a.postureDevice})
	a.handle(p+"posture/vulnerabilities", route{get: a.postureVulnerabilities})
	a.handle(p+"posture/vulnerabilities/diagnose", route{get: a.adminOnly(a.postureVulnDiagnose)})
	a.handle(p+"posture/query", route{get: a.postureQuery})
	a.handle(p+"posture/query/parse", route{get: a.postureQueryParse})
	a.handle(p+"posture/query.csv", route{get: a.postureQueryCSV})
	a.handle(p+"posture/config", route{get: a.postureConfig})
	a.handle(p+"posture/software-rules", route{put: a.putSoftwareRules})
	a.handle(p+"posture/software-rules/preview", route{post: a.previewSoftwareRule})
	a.handle(p+"posture/tracked-patches", route{put: a.putTrackedPatches})
	a.handle(p+"posture/dashboards", route{get: a.listDashboards, post: a.createDashboard})
	a.handle(p+"posture/dashboards/{id}", route{get: a.dashboardData, put: a.updateDashboard, del: a.deleteDashboard})

	// Sources and feeds
	a.handle(p+"sources", route{get: a.listSources})
	a.handle(p+"sources/sync", route{post: a.syncSources})
	a.handle(p+"sources/{source}", route{get: a.getSource})
	a.handle(p+"feeds/refresh", route{post: a.refreshFeeds})

	// Patch catalog, findings, remediation drafts
	a.handle(p+"catalog", route{get: a.listCatalog, post: a.saveCatalogEntry})
	a.handle(p+"catalog/{id}", route{del: a.deleteCatalogEntry})
	a.handle(p+"findings", route{get: a.listFindings})
	a.handle(p+"devices/{id}/patches", route{get: a.devicePatches})
	a.handle(p+"remediations", route{get: a.listRemediations, post: a.createRemediation})

	// Update plans
	a.handle(p+"update-plans", route{get: a.listUpdatePlans, post: a.createUpdatePlan})
	a.handle(p+"update-plans/preview", route{post: a.previewUpdatePlan})
	a.handle(p+"update-plans/{id}", route{get: a.getUpdatePlan, put: a.updateUpdatePlan, del: a.deleteUpdatePlan})
	a.handle(p+"update-plans/deploy/titles", route{get: a.adminOnly(a.deployTitles)})
	a.handle(p+"update-plans/{id}/rings/{ring}/deploy", route{get: a.adminOnly(a.previewRingDeploy), post: a.adminOnly(a.deployRing)})
	a.handle(p+"update-plans/{id}/rings/{ring}/deploy-windows", route{get: a.adminOnly(a.previewWindowsRing), post: a.adminOnly(a.deployWindowsRing)})
	a.handle(p+"update-plans/{id}/windows-package", route{get: a.adminOnly(a.windowsPackage)})
	a.handle(p+"update-plans/deploy/entra-groups", route{get: a.adminOnly(a.entraGroups)})
	a.handle(p+"update-plans/{id}/rings/{ring}/stop", route{post: a.adminOnly(a.stopRingDeploy)})
	a.handle(p+"update-plans/{id}/rings/{ring}/deploy-status", route{get: a.adminOnly(a.ringDeployStatus)})
	a.handle(p+"update-plans/{id}/devices.csv", route{get: a.updatePlanDevicesCSV})

	// Evidence reports
	a.handle(p+"reports/evidence", route{get: a.evidenceReport})

	// Ordinode Agent
	a.handle(p+"agents", route{get: a.listAgents})
	a.handle(p+"agents/{id}", route{get: a.getAgent, del: a.deleteAgent})
	a.handle(p+"agents/{id}/revoke", route{post: a.revokeAgent})
	// Not in fleet_routes.go (contract gap, see NOTES.md): admin approval of
	// an agent-to-device link (core.AgentLinker on Services.Devices).
	a.handle(p+"agents/{id}/link", route{post: a.linkAgent})
	a.handle(p+"agents/pending-links", route{get: a.notViewer(a.listPendingLinks)})
	a.handle(p+"agents/{id}/pending-link", route{del: a.rejectPendingLink})
	a.handle(p+"devices/{id}/agent", route{get: a.deviceAgent})
	a.handle(p+"agent-tokens", route{get: a.listAgentTokens, post: a.createAgentToken})
	a.handle(p+"agent-tokens/{id}", route{del: a.revokeAgentToken})
	a.handle(p+"agent-policy", route{get: a.getAgentPolicy, put: a.putAgentPolicy})
	a.handle(p+"agent-deployment", route{get: a.getAgentDeployment, put: a.putAgentDeployment})
	a.handle(p+"devices/{id}/actions/install-agent", route{post: a.installAgent})

	// End-user notifications (simulation)
	a.handle(p+"notifications", route{get: a.listNotifications, post: a.createNotification})
	a.handle(p+"notification-settings", route{get: a.getNotificationSettings, put: a.putNotificationSettings})
	a.handle(p+"notification-actions", route{get: a.listNotificationActions})
}

// available answers 501 and returns false when the service is nil.
func (a *API) available(w http.ResponseWriter, r *http.Request, svc any) bool {
	if svc == nil || isNilValue(reflect.ValueOf(svc)) {
		a.writeError(w, r, http.StatusNotImplemented, "not_implemented", "this feature is not enabled on this server")
		return false
	}
	return true
}

func isNilValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// itemsBody is the {"items":[...]} request body of the PUT set endpoints.
type itemsBody[T any] struct {
	Items []T `json:"items"`
}

// writeCSV renders a CSV produced by fn into a buffer first, so that a
// failure still answers with a JSON error, then sends it as an attachment.
func (a *API) writeCSV(w http.ResponseWriter, r *http.Request, filename string, fn func(io.Writer) error) {
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		a.fail(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// safeFilename keeps [A-Za-z0-9._-] only.
func safeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "export"
	}
	return b.String()
}

// recordAudit writes an audit event for actions whose service does not
// audit itself (sync / refresh requests). Failures are logged.
func (a *API) recordAudit(r *http.Request, action, targetType, targetID string, details map[string]string) {
	if a.cfg.Services.Audit == nil {
		return
	}
	if err := a.cfg.Services.Audit.Record(r.Context(), core.AuditEvent{
		Action: action, TargetType: targetType, TargetID: targetID, Details: details,
	}); err != nil {
		a.log.Warn("api: audit event not recorded", "action", action, "err", err)
	}
}

// ---------------------------------------------------------------------------
// Query errors keep their character position

// queryErrorBody is the error envelope of query syntax errors.
type queryErrorBody struct {
	Error queryErrorDetail `json:"error"`
}

type queryErrorDetail struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Position *int   `json:"position,omitempty"`
}

// errorPosition finds the 0-based character position carried by a query
// error (posture/query.Error has an int field Position; the API may only
// import core, so the field is read by reflection). -1 when absent.
func errorPosition(err error) int {
	for err != nil {
		v := reflect.ValueOf(err)
		for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
			if v.IsNil() {
				break
			}
			v = v.Elem()
		}
		if v.Kind() == reflect.Struct {
			if f := v.FieldByName("Position"); f.IsValid() && f.CanInt() {
				return int(f.Int())
			}
		}
		switch u := err.(type) {
		case interface{ Unwrap() []error }:
			for _, e := range u.Unwrap() {
				if p := errorPosition(e); p >= 0 {
					return p
				}
			}
			return -1
		default:
			err = errors.Unwrap(err)
		}
	}
	return -1
}

// failQuery is fail plus the "position" of a query syntax error.
func (a *API) failQuery(w http.ResponseWriter, r *http.Request, err error) {
	if !errors.Is(err, core.ErrInvalid) {
		a.fail(w, r, err)
		return
	}
	body := queryErrorBody{Error: queryErrorDetail{Code: "bad_request", Message: err.Error()}}
	if p := errorPosition(err); p >= 0 {
		body.Error.Position = &p
	}
	a.writeJSON(w, http.StatusBadRequest, body)
}

// ---------------------------------------------------------------------------
// Posture

func (a *API) postureOverview(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	o, err := s.Overview(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, o)
}

// postureSummary is the Home dashboard and Posture page header data: the
// overview without the device list (GET /posture/devices pages that).
func (a *API) postureSummary(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	v, err := s.Summary(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, v)
}

// postureDevices pages the merged devices
// (?q=&platform=&risk=&source=&issue=&app=&app_platform=&offset=&limit=).
func (a *API) postureDevices(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	pg, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := s.Devices(r.Context(), core.FleetDeviceFilter{Search: q.Get("q"), Platform: q.Get("platform"), Risk: q.Get("risk"),
		Source: q.Get("source"), Issue: q.Get("issue"), App: q.Get("app"), AppPlatform: q.Get("app_platform"), Page: pg})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if res.Items == nil {
		res.Items = []core.FleetDeviceSummary{}
	}
	a.writeJSON(w, http.StatusOK, res)
}

// postureSync runs every configured source sync to completion (Sources may
// be nil: then only the posture is recomputed) and returns the fresh
// overview.
// anySourceConfigured reports whether an external source is configured
// (true when the statuses cannot be read, so Sync reports the problem).
func anySourceConfigured(ctx context.Context, src core.SourceService) bool {
	list, err := src.Statuses(ctx)
	if err != nil {
		return true
	}
	for _, st := range list {
		if st.Configured {
			return true
		}
	}
	return false
}

func (a *API) postureSync(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var body struct {
		Full bool `json:"full"`
	}
	if err := decodeJSON(w, r, &body, true); err != nil {
		a.fail(w, r, err)
		return
	}
	// Without a configured external source (agent-only installs) "Sync
	// now" still rebuilds the posture snapshot, which picks up agent
	// check-ins at once.
	if src := a.cfg.Services.Sources; src != nil && anySourceConfigured(r.Context(), src) {
		a.recordAudit(r, "source.sync_requested", "source", "", map[string]string{
			"full": fmt.Sprint(body.Full), "wait": "true",
		})
		if err := src.Sync(r.Context(), core.SyncRequest{Full: body.Full, Wait: true}); err != nil {
			a.fail(w, r, err)
			return
		}
	}
	if _, err := s.Snapshot(r.Context(), true); err != nil {
		a.fail(w, r, err)
		return
	}
	o, err := s.Overview(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, o)
}

func (a *API) postureExportCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	name := "posture-" + time.Now().Format("2006-01-02") + ".csv"
	a.writeCSV(w, r, name, func(out io.Writer) error { return s.ExportCSV(r.Context(), out) })
}

// postureAppPathsCSV exports computer, app path and per-source check-ins
// for one app (?app=, &platform=windows|macos, &show=all|installed|missing,
// &tz=IANA zone for the check-in times).
func (a *API) postureAppPathsCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	pq := posture.AppPathsQuery{App: q.Get("app"), Platform: q.Get("platform"), Show: q.Get("show")}
	if len(pq.App) > 200 {
		a.fail(w, r, fmt.Errorf("%w: application name is too long", core.ErrInvalid))
		return
	}
	if tz := q.Get("tz"); tz != "" && len(tz) < 64 {
		if loc, err := time.LoadLocation(tz); err == nil {
			pq.Location = loc
		}
	}
	label := strings.TrimSpace(pq.App)
	if id := q.Get("rule"); id != "" {
		cfg, err := s.Config(r.Context())
		if err != nil {
			a.fail(w, r, err)
			return
		}
		for i := range cfg.SoftwareRules {
			if cfg.SoftwareRules[i].ID == id {
				rule := cfg.SoftwareRules[i].SoftwareRule
				pq.Rule, label = &rule, rule.Name
				break
			}
		}
		if pq.Rule == nil {
			a.fail(w, r, fmt.Errorf("%w: rule not found", core.ErrNotFound))
			return
		}
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var buf bytes.Buffer
	if err := posture.WriteAppPathsCSV(snap.Devices, pq, &buf); err != nil {
		a.fail(w, r, err)
		return
	}
	name := "ordinode-app-paths-" + safeFilename(strings.ReplaceAll(label, " ", "-")) + "-" + time.Now().Format("2006-01-02") + ".csv"
	a.writeCSV(w, r, name, func(out io.Writer) error { _, err := out.Write(buf.Bytes()); return err })
}

func encryptionQuery(r *http.Request) posture.EncryptionQuery {
	q := r.URL.Query()
	n := func(s string) int {
		v := 0
		for _, c := range s {
			if c < '0' || c > '9' || v > 1e7 {
				return v
			}
			v = v*10 + int(c-'0')
		}
		return v
	}
	return posture.EncryptionQuery{Status: q.Get("status"), Platform: q.Get("platform"), Source: q.Get("source"), Search: q.Get("q"),
		Offset: n(q.Get("offset")), Limit: n(q.Get("limit"))}
}

// postureEncryption is the Encryption page (?status=&platform=&source=&q=).
func (a *API) postureEncryption(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := posture.Encryption(snap.Devices, encryptionQuery(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res.GeneratedAt = snap.GeneratedAt
	a.writeJSON(w, http.StatusOK, res)
}

// postureEncryptionCSV downloads the same filter (&tz=).
func (a *API) postureEncryptionCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var loc *time.Location
	if tz := r.URL.Query().Get("tz"); tz != "" && len(tz) < 64 {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var buf bytes.Buffer
	if err := posture.WriteEncryptionCSV(snap.Devices, encryptionQuery(r), loc, &buf); err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeCSV(w, r, "ordinode-encryption-"+time.Now().Format("2006-01-02")+".csv", func(out io.Writer) error { _, err := out.Write(buf.Bytes()); return err })
}

func osUpdatesQuery(r *http.Request) (posture.OSUpdatesQuery, error) {
	q := r.URL.Query()
	if p := strings.ToLower(q.Get("platform")); p != "" && p != "macos" {
		return posture.OSUpdatesQuery{}, fmt.Errorf("%w: platform must be macos", core.ErrInvalid)
	}
	e := encryptionQuery(r) // same offset/limit parsing
	out := posture.OSUpdatesQuery{Status: q.Get("status"), Source: q.Get("source"), Search: q.Get("q"), Offset: e.Offset, Limit: e.Limit}
	switch strings.ToLower(q.Get("exploited")) {
	case "", "0", "false", "no":
	case "1", "true", "yes":
		out.Exploited = true
	default:
		return out, fmt.Errorf("%w: exploited must be true or false", core.ErrInvalid)
	}
	if v := q.Get("major"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return out, fmt.Errorf("%w: major must be a macOS major version such as 26", core.ErrInvalid)
		}
		out.Major = n
	}
	if v := q.Get("min_cves"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100000 {
			return out, fmt.Errorf("%w: min_cves must be a number from 0", core.ErrInvalid)
		}
		out.MinCVEs = n
	}
	return out, nil
}

func (a *API) osUpdatesOptions() posture.OSUpdatesOptions {
	o := posture.OSUpdatesOptions{JamfURL: a.cfg.JamfURL}
	if f := a.cfg.Services.Feeds; f != nil && f.Ready() {
		o.Published = f.Baselines()
	}
	return o
}

// postureOSUpdates is the macOS updates page (read-only, issue #27):
// ?platform=macos&status=&source=&exploited=&min_cves=&major=&q=&offset=&limit=.
func (a *API) postureOSUpdates(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	q, err := osUpdatesQuery(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := posture.OSUpdates(snap.Devices, q, a.osUpdatesOptions())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res.GeneratedAt = snap.GeneratedAt
	a.writeJSON(w, http.StatusOK, res)
}

// postureOSUpdatesCSV downloads the same filter (&tz=); &format=jamf_serials
// is the serial numbers of the matching Jamf-managed Macs only.
func (a *API) postureOSUpdatesCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	q, err := osUpdatesQuery(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "jamf_serials" {
		a.fail(w, r, fmt.Errorf("%w: format must be jamf_serials or empty", core.ErrInvalid))
		return
	}
	var loc *time.Location
	if tz := r.URL.Query().Get("tz"); tz != "" && len(tz) < 64 {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var buf bytes.Buffer
	name := "ordinode-macos-updates-"
	if format == "jamf_serials" {
		name = "ordinode-jamf-serials-"
		err = posture.WriteJamfSerialsCSV(snap.Devices, q, a.osUpdatesOptions(), &buf)
	} else {
		err = posture.WriteOSUpdatesCSV(snap.Devices, q, a.osUpdatesOptions(), loc, &buf)
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeCSV(w, r, name+time.Now().Format("2006-01-02")+".csv", func(out io.Writer) error { _, err := out.Write(buf.Bytes()); return err })
}

func appInventoryQuery(r *http.Request) posture.AppInventoryQuery {
	q := r.URL.Query()
	atoi := func(s string) int {
		n := 0
		for _, c := range s {
			if c < '0' || c > '9' || n > 1e7 {
				return n
			}
			n = n*10 + int(c-'0')
		}
		return n
	}
	return posture.AppInventoryQuery{App: q.Get("app"), Names: q["name"], Version: q.Get("version"), Platform: q.Get("platform"), Sort: q.Get("sort"),
		Missing: q.Get("show") == "missing",
		Offset:  atoi(q.Get("offset")), Limit: atoi(q.Get("limit"))}
}

// postureAppInventory lists every app on every computer
// (?app=&version=&platform=&sort=&offset=&limit=).
func (a *API) postureAppInventory(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := posture.AppInventory(snap.Devices, appInventoryQuery(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

// postureAppInventoryCSV downloads every row of the same filter (&tz=).
func (a *API) postureAppInventoryCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var loc *time.Location
	if tz := r.URL.Query().Get("tz"); tz != "" && len(tz) < 64 {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	q := appInventoryQuery(r)
	var buf bytes.Buffer
	if err := posture.WriteAppInventoryCSV(snap.Devices, q, loc, &buf); err != nil {
		a.fail(w, r, err)
		return
	}
	label := "all"
	if len(q.Names) > 0 {
		label = safeFilename(strings.ReplaceAll(strings.TrimSpace(q.Names[0]), " ", "-"))
		if len(q.Names) > 1 {
			label += "-and-more"
		}
	} else if q.App != "" {
		label = safeFilename(strings.ReplaceAll(strings.TrimSpace(q.App), " ", "-"))
	}
	a.writeCSV(w, r, "ordinode-app-inventory-"+label+"-"+time.Now().Format("2006-01-02")+".csv", func(out io.Writer) error { _, err := out.Write(buf.Bytes()); return err })
}

func (a *API) postureDevice(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	d, err := s.Device(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, d)
}

func (a *API) postureVulnerabilities(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	v, err := s.Vulnerabilities(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, v)
}

// postureVulnDiagnose serves GET posture/vulnerabilities/diagnose (issue
// #15): one device's scanner comparison findings with Ordinode's
// evidence. Admin only, read-only, at most core.VulnDiagnoseMaxLimit
// findings.
func (a *API) postureVulnDiagnose(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	dg, ok := s.(core.VulnDiagnoser)
	if !ok {
		a.writeError(w, r, http.StatusNotImplemented, "not_implemented", "this feature is not enabled on this server")
		return
	}
	q := r.URL.Query()
	limit, err := intParam(q, "limit")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := dg.DiagnoseVulnerabilities(r.Context(), core.VulnDiagnoseRequest{Device: q.Get("device"), Product: q.Get("product"),
		Bucket: q.Get("bucket"), CVE: q.Get("cve"), Limit: limit})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

// maxPostureQueryLen mirrors posture/query.MaxQueryLength (characters).
const maxPostureQueryLen = 4000

// checkPostureQueryLen rejects over-long queries before they are parsed.
func checkPostureQueryLen(q string) error {
	if len(q) > utf8.UTFMax*maxPostureQueryLen || utf8.RuneCountInString(q) > maxPostureQueryLen {
		return fmt.Errorf("%w: query is too long (max %d characters)", core.ErrInvalid, maxPostureQueryLen)
	}
	return nil
}

func (a *API) postureQuery(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	if err := checkPostureQueryLen(q.Get("q")); err != nil {
		a.fail(w, r, err)
		return
	}
	limit, err := intParam(q, "limit")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := s.Query(r.Context(), core.QueryRequest{Query: q.Get("q"), GroupBy: q.Get("group_by"), Limit: limit})
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

// postureQueryCSV downloads every device matching ?q= (also the Power BI
// feed: Csv.Document(Web.Contents(...))). &tz= sets the time zone.
func (a *API) postureQueryCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	if err := checkPostureQueryLen(q.Get("q")); err != nil {
		a.fail(w, r, err)
		return
	}
	var loc *time.Location
	if tz := q.Get("tz"); tz != "" && len(tz) < 64 {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var buf bytes.Buffer
	if err := posture.WriteQueryCSV(r.Context(), snap.Devices, q.Get("q"), snap.GeneratedAt, loc, &buf); err != nil {
		a.failQuery(w, r, err)
		return
	}
	name := "ordinode-query-" + time.Now().Format("2006-01-02") + ".csv"
	if raw := strings.TrimSpace(q.Get("name")); raw != "" && len(raw) < 100 {
		name = "ordinode-" + safeFilename(strings.ReplaceAll(raw, " ", "-")) + "-" + time.Now().Format("2006-01-02") + ".csv"
	}
	a.writeCSV(w, r, name, func(out io.Writer) error { _, err := out.Write(buf.Bytes()); return err })
}

func (a *API) postureQueryParse(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	if err := checkPostureQueryLen(r.URL.Query().Get("q")); err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := s.Parse(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

func (a *API) postureConfig(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	c, err := s.Config(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, c)
}

func (a *API) putSoftwareRules(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var body itemsBody[core.SoftwareRule]
	if err := decodeJSON(w, r, &body, false); err != nil {
		a.fail(w, r, err)
		return
	}
	if body.Items == nil {
		body.Items = []core.SoftwareRule{}
	}
	out, err := s.SaveSoftwareRules(r.Context(), body.Items)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(out))
}

func (a *API) previewSoftwareRule(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var rule core.SoftwareRule
	if err := decodeJSON(w, r, &rule, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.PreviewSoftwareRule(r.Context(), rule)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) putTrackedPatches(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var body itemsBody[core.TrackedPatch]
	if err := decodeJSON(w, r, &body, false); err != nil {
		a.fail(w, r, err)
		return
	}
	if body.Items == nil {
		body.Items = []core.TrackedPatch{}
	}
	out, err := s.SaveTrackedPatches(r.Context(), body.Items)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(out))
}

func (a *API) listDashboards(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	out, err := s.ListDashboards(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(out))
}

func (a *API) createDashboard(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var d core.Dashboard
	if err := decodeJSON(w, r, &d, false); err != nil {
		a.fail(w, r, err)
		return
	}
	d.ID = "" // create
	out, err := s.SaveDashboard(r.Context(), d)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, out)
}

func (a *API) updateDashboard(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	var d core.Dashboard
	if err := decodeJSON(w, r, &d, false); err != nil {
		a.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	if d.ID != "" && d.ID != id {
		a.fail(w, r, invalidf("body id %q does not match the path", d.ID))
		return
	}
	// The dashboard must exist: PUT never creates.
	refs, err := s.ListDashboards(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	found := false
	for _, ref := range refs {
		found = found || ref.ID == id
	}
	if !found {
		a.fail(w, r, fmt.Errorf("dashboard %s: %w", id, core.ErrNotFound))
		return
	}
	d.ID = id
	out, err := s.SaveDashboard(r.Context(), d)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) dashboardData(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	out, err := s.DashboardData(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) deleteDashboard(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return
	}
	if err := s.DeleteDashboard(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Sources and feeds

// sourcesResponse is GET /sources.
type sourcesResponse struct {
	Items []core.SourceStatus `json:"items"`
	Feeds []core.FeedStatus   `json:"feeds"`
}

func (a *API) listSources(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Sources
	if !a.available(w, r, s) {
		return
	}
	items, err := s.Statuses(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	resp := sourcesResponse{Items: items, Feeds: []core.FeedStatus{}}
	if resp.Items == nil {
		resp.Items = []core.SourceStatus{}
	}
	if f := a.cfg.Services.Feeds; f != nil {
		fs, err := f.Statuses(r.Context())
		if err != nil && !errors.Is(err, core.ErrNotImplemented) {
			a.fail(w, r, err)
			return
		}
		if fs != nil {
			resp.Feeds = fs
		}
	}
	a.writeJSON(w, http.StatusOK, resp)
}

func (a *API) getSource(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Sources
	if !a.available(w, r, s) {
		return
	}
	kind := core.SourceKind(r.PathValue("source"))
	if !kind.Valid() {
		a.fail(w, r, fmt.Errorf("unknown source %q: %w", string(kind), core.ErrNotFound))
		return
	}
	st, err := s.Status(r.Context(), kind)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, st)
}

// syncSources starts a background sync ("Sync now") and answers 202 with
// the statuses (state "syncing" for the started ones).
func (a *API) syncSources(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Sources
	if !a.available(w, r, s) {
		return
	}
	var req core.SyncRequest
	if err := decodeJSON(w, r, &req, true); err != nil {
		a.fail(w, r, err)
		return
	}
	if req.Source != "" && !req.Source.External() {
		a.fail(w, r, invalidf("source %q cannot be synced (want one of crowdstrike, jamf, intune)", string(req.Source)))
		return
	}
	req.Wait = false
	if err := s.Sync(r.Context(), req); err != nil {
		a.fail(w, r, err)
		return
	}
	a.recordAudit(r, "source.sync_requested", "source", string(req.Source), map[string]string{"full": fmt.Sprint(req.Full)})
	items, err := s.Statuses(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusAccepted, itemsResponse(items))
}

// refreshFeeds forces a background refresh of the public feeds.
func (a *API) refreshFeeds(w http.ResponseWriter, r *http.Request) {
	f := a.cfg.Services.Feeds
	if !a.available(w, r, f) {
		return
	}
	if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
		a.fail(w, r, err)
		return
	}
	if !f.Refreshing() {
		if a.cfg.RefreshFeeds != nil {
			a.cfg.RefreshFeeds()
		} else {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
				defer cancel()
				if err := f.Refresh(ctx, true); err != nil {
					a.log.Warn("api: feed refresh failed", "err", err)
				}
			}()
		}
	}
	a.recordAudit(r, "feeds.refresh_requested", "source", "feeds", nil)
	items, err := f.Statuses(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusAccepted, itemsResponse(items))
}

// ---------------------------------------------------------------------------
// Patch catalog, findings, remediation drafts

func (a *API) listCatalog(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	out, err := s.ListCatalog(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(out))
}

func (a *API) saveCatalogEntry(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	var in core.CatalogInput
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.SaveCatalogEntry(r.Context(), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) deleteCatalogEntry(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	if err := s.DeleteCatalogEntry(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) listFindings(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	f := core.FindingFilter{
		Platform: q.Get("platform"), Severity: q.Get("severity"), Status: q.Get("status"),
		DeviceID: q.Get("device_id"), CatalogID: q.Get("catalog_id"), Page: page,
	}
	if f.Severity != "" && !core.ValidSeverity(f.Severity) {
		a.fail(w, r, invalidf("unknown severity %q", f.Severity))
		return
	}
	switch f.Status {
	case "", core.FindingOutdated, core.FindingCompliant, core.FindingUnmanaged, core.FindingStatusAll:
	default:
		a.fail(w, r, invalidf("unknown finding status %q", f.Status))
		return
	}
	out, err := s.Findings(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(out, page))
}

func (a *API) devicePatches(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	out, err := s.DevicePatches(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) listRemediations(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.ListRemediations(r.Context(), core.RemediationFilter{DeviceID: q.Get("device_id"), Page: page})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(out, page))
}

func (a *API) createRemediation(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	var req core.CreateRemediationRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.CreateRemediation(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, out)
}

// ---------------------------------------------------------------------------
// Update plans

func (a *API) listUpdatePlans(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	out, err := s.UpdatePlans(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) createUpdatePlan(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	var p core.UpdatePlan
	if err := decodeJSON(w, r, &p, false); err != nil {
		a.fail(w, r, err)
		return
	}
	p.ID = ""
	out, err := s.SaveUpdatePlan(r.Context(), p)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, out)
}

func (a *API) previewUpdatePlan(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	var p core.UpdatePlan
	if err := decodeJSON(w, r, &p, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.PreviewUpdatePlan(r.Context(), p)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

// ---- update plan deployments (Jamf) ----

func (a *API) planDeploy(w http.ResponseWriter, r *http.Request) (core.PlanDeployService, bool) {
	s := a.cfg.Services.PlanDeploy
	if s == nil {
		a.fail(w, r, fmt.Errorf("%w: deploying is turned off; set MDM_JAMF_DEPLOY=true (Macs through Jamf) or MDM_INTUNE_WRITE=true (Windows through Intune)", core.ErrNotImplemented))
		return nil, false
	}
	return s, true
}

// ringIndex reads {ring} (1-based in the URL).
func ringIndex(r *http.Request) (int, error) {
	n, err := strconv.Atoi(r.PathValue("ring"))
	if err != nil || n < 1 || n > 20 {
		return 0, invalidf("ring must be a number from 1")
	}
	return n - 1, nil
}

func (a *API) deployTitles(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	t, err := s.DeployTitles(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": t})
}

func (a *API) previewRingDeploy(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	n, err := ringIndex(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	pv, err := s.PreviewRingDeploy(r.Context(), r.PathValue("id"), n)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, pv)
}

func (a *API) deployRing(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	n, err := ringIndex(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var req struct {
		AppTitleID string `json:"app_title_id"`
		Confirm    int    `json:"confirm_computers"`
	}
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	dep, err := s.DeployRing(r.Context(), r.PathValue("id"), n, req.AppTitleID, req.Confirm)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, dep)
}

func (a *API) stopRingDeploy(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	n, err := ringIndex(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	dep, err := s.StopRing(r.Context(), r.PathValue("id"), n)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, dep)
}

func (a *API) ringDeployStatus(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	n, err := ringIndex(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	st, err := s.RingDeployStatus(r.Context(), r.PathValue("id"), n)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, st)
}

func (a *API) getUpdatePlan(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	members := false
	switch v := strings.ToLower(r.URL.Query().Get("members")); v {
	case "", "0", "false":
	case "1", "true":
		members = true
	default:
		a.fail(w, r, invalidf("query parameter \"members\" must be 1 or 0"))
		return
	}
	out, err := s.UpdatePlan(r.Context(), r.PathValue("id"), members)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) updateUpdatePlan(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	var p core.UpdatePlan
	if err := decodeJSON(w, r, &p, false); err != nil {
		a.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	if p.ID != "" && p.ID != id {
		a.fail(w, r, invalidf("body id %q does not match the path", p.ID))
		return
	}
	// PUT never creates: the plan must exist.
	if _, err := s.UpdatePlan(r.Context(), id, false); err != nil {
		a.fail(w, r, err)
		return
	}
	p.ID = id
	out, err := s.SaveUpdatePlan(r.Context(), p)
	if err != nil {
		a.failQuery(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) deleteUpdatePlan(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	if err := s.DeleteUpdatePlan(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) updatePlanDevicesCSV(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	id := r.PathValue("id")
	a.writeCSV(w, r, "update-plan-"+safeFilename(id)+"-devices.csv", func(out io.Writer) error {
		return s.PlanMembersCSV(r.Context(), id, out)
	})
}

// evidenceReport: ?kind=posture|update_plan&plan_id=&format=json|csv.
func (a *API) evidenceReport(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Patching
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	req := core.EvidenceRequest{Kind: q.Get("kind"), PlanID: q.Get("plan_id")}
	if req.Kind == "" {
		req.Kind = "posture"
	}
	switch req.Kind {
	case "posture":
		if req.PlanID != "" {
			a.fail(w, r, invalidf("plan_id is only valid with kind=update_plan"))
			return
		}
	case "update_plan":
		if req.PlanID == "" {
			a.fail(w, r, invalidf("plan_id is required with kind=update_plan"))
			return
		}
	default:
		a.fail(w, r, invalidf("unknown evidence kind %q (want posture or update_plan)", req.Kind))
		return
	}
	switch format := strings.ToLower(q.Get("format")); format {
	case "", "json":
		out, err := s.Evidence(r.Context(), req)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		a.writeJSON(w, http.StatusOK, out)
	case "csv":
		name := "evidence-" + strings.ReplaceAll(req.Kind, "_", "-")
		if req.PlanID != "" {
			name += "-" + safeFilename(req.PlanID)
		}
		name += "-" + time.Now().Format("2006-01-02") + ".csv"
		a.writeCSV(w, r, name, func(out io.Writer) error { return s.EvidenceCSV(r.Context(), req, out) })
	default:
		a.fail(w, r, invalidf("unknown format %q (want json or csv)", format))
	}
}

// ---------------------------------------------------------------------------
// Ordinode Agent

func (a *API) listAgents(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	plat, err := parsePlatform(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	status := core.AgentStatus(q.Get("status"))
	switch status {
	case "", core.AgentStatusActive, core.AgentStatusRevoked:
	default:
		a.fail(w, r, invalidf("unknown agent status %q", string(status)))
		return
	}
	out, err := s.List(r.Context(), core.AgentFilter{
		Platform: plat, Status: status, DeviceID: q.Get("device_id"),
		Search: strings.TrimSpace(q.Get("search")), Page: page,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(out, page))
}

func (a *API) getAgent(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	ag, err := s.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, ag)
}

func (a *API) revokeAgent(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
		a.fail(w, r, err)
		return
	}
	if err := s.Revoke(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// linkAgentBody is the POST /agents/{id}/link body.
type linkAgentBody struct {
	DeviceID string `json:"device_id"`
}

// notViewer refuses console viewers (403) on a read route that exposes
// admin decisions.
func (a *API) notViewer(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p := principalFrom(r); p != nil && p.role() != core.RoleAdmin {
			a.writeError(w, r, http.StatusForbidden, "forbidden", "admins only")
			return
		}
		h(w, r)
	}
}

// hasPendingLink reports whether agentID waits for a link decision.
func (a *API) hasPendingLink(r *http.Request, agentID string) (bool, error) {
	if a.cfg.AgentLinks == nil {
		return false, nil
	}
	links, err := a.cfg.AgentLinks.PendingLinks(r.Context())
	if err != nil {
		return false, err
	}
	for _, l := range links {
		if l.AgentID == agentID {
			return true, nil
		}
	}
	return false, nil
}

// linkAgent is the admin approval of an agent-to-device link (admin only,
// audited):
//   - an agent with a pending link (it claimed the serial of an existing
//     device without a device-bound token) is linked through the agent
//     service (device_id optional: "" = the candidate device);
//   - any other agent is moved by core (core.AgentLinker on
//     Services.Devices), e.g. an agent-only device an MDM enrollment did
//     not adopt automatically; device_id required.
func (a *API) linkAgent(w http.ResponseWriter, r *http.Request) {
	var body linkAgentBody
	if err := decodeJSON(w, r, &body, true); err != nil {
		a.fail(w, r, err)
		return
	}
	id := r.PathValue("id")
	body.DeviceID = strings.TrimSpace(body.DeviceID)
	pending, err := a.hasPendingLink(r, id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var ag *core.Agent
	switch {
	case pending:
		ag, err = a.cfg.AgentLinks.ApproveLink(r.Context(), id, body.DeviceID)
	default:
		linker, ok := a.cfg.Services.Devices.(core.AgentLinker)
		if !ok {
			a.writeError(w, r, http.StatusNotImplemented, "not_implemented", "not implemented")
			return
		}
		if body.DeviceID == "" {
			a.fail(w, r, invalidf("field \"device_id\" is required"))
			return
		}
		ag, err = linker.LinkAgent(r.Context(), id, body.DeviceID)
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, ag)
}

func (a *API) listPendingLinks(w http.ResponseWriter, r *http.Request) {
	if a.cfg.AgentLinks == nil {
		a.writeError(w, r, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	links, err := a.cfg.AgentLinks.PendingLinks(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, itemsResponse(links))
}

func (a *API) rejectPendingLink(w http.ResponseWriter, r *http.Request) {
	if a.cfg.AgentLinks == nil {
		a.writeError(w, r, http.StatusNotImplemented, "not_implemented", "not implemented")
		return
	}
	if err := a.cfg.AgentLinks.RejectLink(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteAgent(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	if err := s.Delete(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deviceAgent returns the active agent of a device (404 if none).
func (a *API) deviceAgent(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	id := r.PathValue("id")
	if _, err := a.cfg.Services.Devices.Get(r.Context(), id); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.List(r.Context(), core.AgentFilter{DeviceID: id, Status: core.AgentStatusActive, Page: core.Page{Limit: 1}})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if len(out) == 0 {
		a.writeError(w, r, http.StatusNotFound, "not_found", "the device has no active agent")
		return
	}
	a.writeJSON(w, http.StatusOK, out[0])
}

func (a *API) listAgentTokens(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	page, err := parsePage(r.URL.Query())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.ListTokens(r.Context(), page)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(out, page))
}

func (a *API) createAgentToken(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	var req core.CreateAgentTokenRequest
	if err := decodeJSON(w, r, &req, true); err != nil {
		a.fail(w, r, err)
		return
	}
	if req.Platform != "" && !req.Platform.Valid() {
		a.fail(w, r, invalidf("unknown platform %q", string(req.Platform)))
		return
	}
	tok, secret, err := s.CreateToken(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var info *AgentInstallInfo
	if a.cfg.AgentInstall != nil {
		i := a.cfg.AgentInstall()
		info = &i
	}
	a.writeJSON(w, http.StatusCreated, agentTokenCreated(*tok, secret, a.cfg.ServerURL, info))
}

// agentTokenCreated builds the response with ready-to-copy installer
// invocations (values shell / PowerShell quoted). The Mac agent is a root
// LaunchDaemon, so its installer runs with sudo; the Mac command does not
// carry the token: install-on-mac.sh prompts for it with echo off and
// writes it to a root-only file, so it never ends up in shell history or
// in a process argument list (ps).
func agentTokenCreated(tok core.AgentEnrollmentToken, secret, serverURL string, info *AgentInstallInfo) AgentTokenCreated {
	win := "powershell -ExecutionPolicy Bypass -File .\\Install-OrdinodeAgent.ps1 -ServerUrl " + psQuote(serverURL) + " -EnrollmentToken " + psQuote(secret)
	mac := "sudo ORDINODE_SERVER_URL=" + shQuote(serverURL) + " sh install-on-mac.sh"
	if info != nil {
		if info.CASHA256 != "" {
			win += " -ServerCACertificate .\\ordinode-ca.cer"
		}
		// Download the script agent, check it is the server's exact file,
		// install. The token is asked for (hidden), never put on the
		// command line. -k is only used with a pinned CA: the SHA-256 check
		// is what proves the script came from this server.
		k := ""
		if info.CASHA256 != "" {
			k = "k"
		}
		mac = "curl -fsSL" + k + " " + shQuote(info.MacOSURL) + " -o /tmp/ordinode-agent.sh && echo " +
			shQuote(info.MacOSSHA256+"  /tmp/ordinode-agent.sh") + " | shasum -a 256 -c - && sudo zsh /tmp/ordinode-agent.sh install --server " + shQuote(serverURL)
		if info.CASHA256 != "" {
			mac += " --ca-sha256 " + info.CASHA256
		}
	}
	return AgentTokenCreated{Token: tok, Secret: secret, WindowsCommand: win, MacOSCommand: mac}
}

// shQuote quotes s for POSIX sh.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// psQuote quotes s for PowerShell (single-quoted literal).
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (a *API) revokeAgentToken(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	if err := s.RevokeToken(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) getAgentPolicy(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	p, err := s.Policy(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, p)
}

func (a *API) putAgentPolicy(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Agents
	if !a.available(w, r, s) {
		return
	}
	var p core.AgentPolicy
	if err := decodeJSON(w, r, &p, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.SetPolicy(r.Context(), p)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) getAgentDeployment(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.AgentDeploy
	if !a.available(w, r, s) {
		return
	}
	out, err := s.DeploymentSettings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) putAgentDeployment(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.AgentDeploy
	if !a.available(w, r, s) {
		return
	}
	var in core.AgentDeploymentSettings
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.SetDeploymentSettings(r.Context(), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) installAgent(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.AgentDeploy
	if !a.available(w, r, s) {
		return
	}
	if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
		a.fail(w, r, err)
		return
	}
	cmds, err := s.Deploy(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, itemsResponse(redactCommands(cmds)))
}

// ---------------------------------------------------------------------------
// End-user notifications (simulation only)

func (a *API) listNotifications(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Notifications
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	statuses, err := notificationStatuses(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.ListNotifications(r.Context(), core.NotificationFilter{DeviceID: q.Get("device_id"), Statuses: statuses, Page: page})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(out, page))
}

// notificationStatuses reads repeatable / comma separated ?status=.
func notificationStatuses(q url.Values) ([]string, error) {
	var out []string
	for _, v := range q["status"] {
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			switch s {
			case "":
				continue
			case core.NotificationQueued, core.NotificationDelivered, core.NotificationAcknowledged:
				out = append(out, s)
			default:
				return nil, invalidf("unknown notification status %q", s)
			}
		}
	}
	return out, nil
}

func (a *API) createNotification(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Notifications
	if !a.available(w, r, s) {
		return
	}
	var req core.CreateNotificationRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.CreateNotification(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusCreated, out)
}

func (a *API) getNotificationSettings(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Notifications
	if !a.available(w, r, s) {
		return
	}
	out, err := s.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) putNotificationSettings(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Notifications
	if !a.available(w, r, s) {
		return
	}
	var in core.NotificationSettings
	if err := decodeJSON(w, r, &in, false); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.SetSettings(r.Context(), in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) listNotificationActions(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Notifications
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := s.ListActions(r.Context(), core.NotificationActionFilter{
		DeviceID: q.Get("device_id"), NotificationID: q.Get("notification_id"), Page: page,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, listResponse(out, page))
}

// --- Compliance -------------------------------------------------------------

func (a *API) complianceBaselines(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": s.Baselines()})
}

func (a *API) complianceReport(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	rep, err := s.Report(r.Context(), firstNonEmptyStr(q.Get("baseline"), "cis_lvl1"), q.Get("macos"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, rep)
}

func (a *API) complianceProfiles(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	var only []string
	if v := q.Get("rules"); v != "" {
		only = strings.Split(v, ",")
	}
	data, name, err := s.Profiles(firstNonEmptyStr(q.Get("baseline"), "cis_lvl1"), firstNonEmptyStr(q.Get("macos"), "26"), only)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (a *API) complianceScript(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	q := r.URL.Query()
	text, name, err := s.Script(firstNonEmptyStr(q.Get("baseline"), "cis_lvl1"), firstNonEmptyStr(q.Get("macos"), "26"), q.Get("kind"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, text)
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func (a *API) complianceJamfGroups(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	g, err := s.JamfGroups(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": g})
}

func (a *API) complianceJamfSetup(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	var req core.ComplianceSetupRequest
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := s.SetupJamf(r.Context(), req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

func (a *API) complianceWindows(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	rep, err := s.Windows(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, rep)
}

func (a *API) complianceWindowsDevices(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	list, err := s.WindowsPolicyDevices(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) complianceWindowsCreate(w http.ResponseWriter, r *http.Request) {
	s := a.cfg.Services.Compliance
	if !a.available(w, r, s) {
		return
	}
	var req struct {
		TemplateID string `json:"template_id"`
	}
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	res, err := s.CreateWindowsBaseline(r.Context(), req.TemplateID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

func (a *API) windowsPackage(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	pkg, err := s.WindowsPackage(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, pkg)
}

func (a *API) entraGroups(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	g, err := s.EntraGroups(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": g})
}

func (a *API) previewWindowsRing(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	n, err := ringIndex(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	pv, err := s.PreviewWindowsRing(r.Context(), r.PathValue("id"), n)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, pv)
}

func (a *API) deployWindowsRing(w http.ResponseWriter, r *http.Request) {
	s, ok := a.planDeploy(w, r)
	if !ok {
		return
	}
	n, err := ringIndex(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	var req core.WindowsRingDeploy
	if err := decodeJSON(w, r, &req, false); err != nil {
		a.fail(w, r, err)
		return
	}
	dep, err := s.DeployWindowsRing(r.Context(), r.PathValue("id"), n, req)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, dep)
}

func (a *API) agentInstallInfo(w http.ResponseWriter, r *http.Request) {
	if a.cfg.AgentInstall == nil {
		a.fail(w, r, fmt.Errorf("%w: agent downloads are not configured", core.ErrNotImplemented))
		return
	}
	a.writeJSON(w, http.StatusOK, a.cfg.AgentInstall())
}
