package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture"
)

// 3rd-party apps vulnerability & patch view (internal/posture/apprisk.go).
//
//	GET  posture/app-risk            (also GET posture/apps?sort=risk…)
//	GET  posture/app-risk.csv        (also GET posture/apps.csv?sort=risk…)
//	GET  posture/app-risk/summary    donuts and tiles only (dashboard widgets)
//	GET  posture/app-risk/{id}/devices (also posture/apps/{id}/devices)
//	POST posture/scan                refresh inventory + feeds (not viewers or read-only tokens; 202)
//	GET  posture/scan                state of the last scan
//
// posture/apps and posture/apps.csv already serve the App inventory page
// and Power BI feeds; they switch to this view only when the request has
// sort=risk or one of the parameters only this view has (q, status,
// severity, auto_update, manageable). from/to are accepted and ignored:
// the snapshot keeps no per-app history.

// scanInterval is how often POST posture/scan may start a scan.
const scanInterval = 5 * time.Minute

// scanJob is the state of a posture/scan run.
type scanJob struct {
	ID         string     `json:"id"`
	Status     string     `json:"status"` // running | done | failed | idle
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Error      string     `json:"error,omitempty"`
	Steps      []string   `json:"steps,omitempty"` // what the scan ran: sources, feeds, posture
	// Throttled: this request did not start a scan (one ran less than 5
	// minutes ago, or one is running); RetryAfter seconds until one may.
	Throttled  bool `json:"throttled,omitempty"`
	RetryAfter int  `json:"retry_after,omitempty"`

	done chan struct{}
}

type scanState struct {
	mu  sync.Mutex
	job *scanJob
}

// appRiskResponse is the posture result plus the scan state.
type appRiskResponse struct {
	*posture.AppRiskResult
	Scan *scanJob `json:"scan,omitempty"`
}

// isAppRiskRequest tells a request for the 3rd-party apps view on the
// shared posture/apps paths from an App inventory request.
func isAppRiskRequest(q url.Values) bool {
	if q.Get("sort") == "risk" {
		return true
	}
	for _, k := range []string{"q", "status", "severity", "auto_update", "manageable"} {
		if q.Has(k) {
			return true
		}
	}
	return false
}

func appRiskQuery(r *http.Request) (posture.AppRiskQuery, error) {
	q := r.URL.Query()
	page, err := parsePage(q)
	if err != nil {
		return posture.AppRiskQuery{}, err
	}
	out := posture.AppRiskQuery{Platform: q.Get("platform"), Q: q.Get("q"), Status: q["status"], Severity: q["severity"],
		AutoUpdate: q["auto_update"], Manageable: q["manageable"], Sort: q.Get("sort"), Offset: page.Offset}
	if q.Get("limit") != "" {
		out.Limit = page.Limit
	}
	return out, nil
}

func (a *API) snapshot(w http.ResponseWriter, r *http.Request) *core.PostureSnapshot {
	s := a.cfg.Services.Posture
	if !a.available(w, r, s) {
		return nil
	}
	snap, err := s.Snapshot(r.Context(), false)
	if err != nil {
		a.fail(w, r, err)
		return nil
	}
	return snap
}

// lastScanAt: the newest of the last finished scan and the last source
// sync, else the snapshot time (agent inventory is evaluated with every
// snapshot).
func (a *API) lastScanAt(ctx context.Context, snap *core.PostureSnapshot) *time.Time {
	var best *time.Time
	take := func(t *time.Time) {
		if t != nil && !t.IsZero() && (best == nil || t.After(*best)) {
			x := *t
			best = &x
		}
	}
	if job := a.scanSnapshot(); job != nil && job.Status == "done" {
		take(job.FinishedAt)
	}
	if src := a.cfg.Services.Sources; src != nil {
		if list, err := src.Statuses(ctx); err == nil {
			for _, st := range list {
				if st.Configured {
					take(st.SyncedAt)
				}
			}
		}
	}
	if best == nil && !snap.GeneratedAt.IsZero() {
		t := snap.GeneratedAt
		best = &t
	}
	return best
}

func (a *API) postureAppRisk(w http.ResponseWriter, r *http.Request) {
	q, err := appRiskQuery(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	snap := a.snapshot(w, r)
	if snap == nil {
		return
	}
	res, err := posture.AppRisk(snap, q)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res.LastScanAt = a.lastScanAt(r.Context(), snap)
	a.writeJSON(w, http.StatusOK, appRiskResponse{AppRiskResult: res, Scan: a.scanSnapshot()})
}

// postureAppRiskSummary is the donuts and tiles of the view
// (?platform=all|windows|macos), for dashboard widgets.
func (a *API) postureAppRiskSummary(w http.ResponseWriter, r *http.Request) {
	snap := a.snapshot(w, r)
	if snap == nil {
		return
	}
	res, err := posture.AppRiskSummaryOf(snap, r.URL.Query().Get("platform"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	res.LastScanAt = a.lastScanAt(r.Context(), snap)
	a.writeJSON(w, http.StatusOK, res)
}

func (a *API) postureAppRiskCSV(w http.ResponseWriter, r *http.Request) {
	q, err := appRiskQuery(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	snap := a.snapshot(w, r)
	if snap == nil {
		return
	}
	var buf bytes.Buffer
	if err := posture.WriteAppRiskCSV(snap, q, &buf); err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeCSV(w, r, "ordinode-third-party-apps-"+time.Now().Format("2006-01-02")+".csv", func(out io.Writer) error { _, err := out.Write(buf.Bytes()); return err })
}

func (a *API) postureAppRiskDevices(w http.ResponseWriter, r *http.Request) {
	page, err := parsePage(r.URL.Query())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	limit := 0
	if r.URL.Query().Get("limit") != "" {
		limit = page.Limit
	}
	snap := a.snapshot(w, r)
	if snap == nil {
		return
	}
	res, err := posture.AppRiskDevices(snap, r.PathValue("id"), page.Offset, limit)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, res)
}

// postureApps serves posture/apps: the App inventory, or the 3rd-party
// apps view for sort=risk (isAppRiskRequest).
func (a *API) postureApps(w http.ResponseWriter, r *http.Request) {
	if isAppRiskRequest(r.URL.Query()) {
		a.postureAppRisk(w, r)
		return
	}
	a.postureAppInventory(w, r)
}

func (a *API) postureAppsCSV(w http.ResponseWriter, r *http.Request) {
	if isAppRiskRequest(r.URL.Query()) {
		a.postureAppRiskCSV(w, r)
		return
	}
	a.postureAppInventoryCSV(w, r)
}

// scanSnapshot copies the current scan state (nil when none ran).
func (a *API) scanSnapshot() *scanJob {
	a.scans.mu.Lock()
	defer a.scans.mu.Unlock()
	if a.scans.job == nil {
		return nil
	}
	c := *a.scans.job
	c.Steps = append([]string(nil), c.Steps...)
	c.done = nil
	return &c
}

func (a *API) getPostureScan(w http.ResponseWriter, r *http.Request) {
	if !a.available(w, r, a.cfg.Services.Posture) {
		return
	}
	job := a.scanSnapshot()
	if job == nil {
		job = &scanJob{Status: "idle"}
	}
	a.writeJSON(w, http.StatusOK, job)
}

// postPostureScan starts a background refresh: due source syncs (waited
// for), a feed and NVD/EPSS refresh request, then a fresh posture
// snapshot. One scan per scanInterval; a request inside it (or while one
// runs) gets the current job with throttled=true. Always 202.
func (a *API) postPostureScan(w http.ResponseWriter, r *http.Request) {
	ps := a.cfg.Services.Posture
	if !a.available(w, r, ps) {
		return
	}
	if err := decodeJSON(w, r, &struct{}{}, true); err != nil {
		a.fail(w, r, err)
		return
	}
	now := time.Now()
	a.scans.mu.Lock()
	if j := a.scans.job; j != nil && (j.Status == "running" || now.Sub(*j.StartedAt) < scanInterval) {
		c := *j
		c.Steps = append([]string(nil), j.Steps...)
		c.done = nil
		a.scans.mu.Unlock()
		c.Throttled = true
		if wait := scanInterval - now.Sub(*j.StartedAt); wait > 0 {
			c.RetryAfter = int(wait.Seconds()) + 1
			w.Header().Set("Retry-After", strconv.Itoa(c.RetryAfter))
		}
		a.writeJSON(w, http.StatusAccepted, &c)
		return
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	job := &scanJob{ID: "scan_" + hex.EncodeToString(b[:]), Status: "running", StartedAt: &now, done: make(chan struct{})}
	a.scans.job = job
	c := *job
	c.done = nil
	a.scans.mu.Unlock()

	a.recordAudit(r, "posture.scan_requested", "posture", job.ID, nil)
	ctx := core.WithActor(context.Background(), core.ActorFromContext(r.Context()))
	go a.runScan(ctx, job)
	a.writeJSON(w, http.StatusAccepted, &c)
}

func (a *API) runScan(parent context.Context, job *scanJob) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	step := func(s string) {
		a.scans.mu.Lock()
		job.Steps = append(job.Steps, s)
		a.scans.mu.Unlock()
	}
	var err error
	// The job always ends: a panic in a step (a connector, the feeds, the
	// posture build) fails the scan instead of taking the server down
	// and leaving the job "running" (which would throttle every later
	// scan).
	defer func() {
		if r := recover(); r != nil {
			a.log.Error("api: posture scan panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = errors.New("internal error")
			a.finishScan(job, err)
		}
	}()
	if src := a.cfg.Services.Sources; src != nil && anySourceConfigured(ctx, src) {
		step("sources")
		err = src.Sync(ctx, core.SyncRequest{Wait: true})
	}
	if f := a.cfg.Services.Feeds; err == nil && f != nil && !f.Refreshing() {
		step("feeds")
		if a.cfg.RefreshFeeds != nil {
			a.cfg.RefreshFeeds() // the server scheduler refreshes feeds and NVD/EPSS, then invalidates posture
		} else if ferr := f.Refresh(ctx, false); ferr != nil {
			a.log.Warn("api: scan feed refresh failed", "err", ferr)
		}
	}
	if err == nil {
		step("posture")
		_, err = a.cfg.Services.Posture.Snapshot(ctx, true)
	}
	a.finishScan(job, err)
}

// finishScan records the end of job (err nil: done) and wakes its waiters.
func (a *API) finishScan(job *scanJob, err error) {
	end := time.Now()
	a.scans.mu.Lock()
	job.FinishedAt = &end
	if err != nil {
		// Internal error text stays in the server log.
		last := "scan"
		if n := len(job.Steps); n > 0 {
			last = job.Steps[n-1]
		}
		job.Status, job.Error = "failed", "the "+last+" step failed; see the server log"
		a.log.Warn("api: posture scan failed", "err", err)
	} else {
		job.Status = "done"
	}
	a.scans.mu.Unlock()
	close(job.done)
}
