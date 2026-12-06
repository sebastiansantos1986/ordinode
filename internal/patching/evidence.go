package patching

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Evidence report kinds.
const (
	EvidencePosture    = "posture"
	EvidenceUpdatePlan = "update_plan"
)

// maxSnapshotPages bounds the inventory history read per device for the
// "before" version of an update-plan evidence report.
const maxSnapshotPages = 20

// Evidence implements core.PatchService.
func (s *Service) Evidence(ctx context.Context, req core.EvidenceRequest) (*core.EvidenceReport, error) {
	switch strings.TrimSpace(req.Kind) {
	case EvidencePosture:
		return s.postureEvidence(ctx)
	case EvidenceUpdatePlan:
		if strings.TrimSpace(req.PlanID) == "" {
			return nil, invalidf("plan_id is required for an update plan report")
		}
		return s.planEvidence(ctx, req.PlanID)
	}
	return nil, invalidf("kind must be posture or update_plan")
}

func (s *Service) newReport(kind, title string) *core.EvidenceReport {
	return &core.EvidenceReport{ID: "evr_" + s.cfg.IDs.NewID(), Kind: kind, Title: title, GeneratedAt: s.now(),
		Organization: s.cfg.Organization, Summary: map[string]int{}, Rows: []core.EvidenceRow{}}
}

func sourceNames(d *core.FleetDevice) string {
	names := make([]string, 0, len(d.Sources))
	for k, p := range d.Sources {
		if p.Unconfirmed { // claim-joined agent: seen, not coverage
			names = append(names, string(k)+" (unconfirmed)")
			continue
		}
		names = append(names, string(k))
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func (s *Service) postureEvidence(ctx context.Context) (*core.EvidenceReport, error) {
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	rep := s.newReport(EvidencePosture, "Security posture evidence")
	rep.Summary["devices"] = len(snap.Devices)
	for _, level := range []string{"critical", "high", "medium", "low", "healthy"} {
		rep.Summary[level] = 0
	}
	for i := range snap.Devices {
		d := &snap.Devices[i]
		rep.Summary[d.RiskLevel]++
		parts := []string{}
		if src := sourceNames(d); src != "" {
			parts = append(parts, "sources: "+src)
		}
		if len(d.Issues) == 0 {
			parts = append(parts, "no issues")
		}
		for _, is := range d.Issues {
			parts = append(parts, is.Severity+": "+is.Title)
		}
		rep.Rows = append(rep.Rows, core.EvidenceRow{DeviceID: d.ID, Hostname: d.Hostname, Platform: d.Platform,
			Status: d.RiskLevel, Evidence: strings.Join(parts, "; "), ObservedAt: d.LastCheckIn})
	}
	return rep, nil
}

// planWindowStart is the beginning of the plan window: the earlier of the
// plan's creation and its first ring start (local midnight).
func (s *Service) planWindowStart(p core.UpdatePlan) time.Time {
	start := p.CreatedAt
	for _, r := range p.Rings {
		if r.Start == "" {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02", r.Start, s.cfg.Location)
		if err == nil && (start.IsZero() || t.Before(start)) {
			start = t
		}
	}
	return start
}

// snapshotSource is the inventory snapshot source that produced a
// FleetDevice's apps ("" when no Ordinode inventory history exists).
func snapshotSource(k core.SourceKind) core.CommandType {
	switch k {
	case core.SourceAgent:
		return core.InventorySourceAgent
	case core.SourceMDM:
		return core.CommandInstalledApplicationList
	}
	return ""
}

func appFromInventory(a core.InstalledApp) core.SourceApp {
	v := a.ShortVersion
	if v == "" {
		v = a.Version
	}
	return core.SourceApp{Name: a.Name, Version: v, BundleID: a.Identifier, Publisher: a.Publisher, InstallSource: a.InstallSource}
}

// beforeVersion returns the plan app version of the oldest inventory
// snapshot (of the source that feeds the device's apps) collected in the
// plan window, with its time.
func (s *Service) beforeVersion(ctx context.Context, d *core.FleetDevice, m *planMatchers, since time.Time) (string, *time.Time) {
	src := snapshotSource(d.AppsSource)
	if d.DeviceID == "" || src == "" {
		return "", nil
	}
	var version string
	var at *time.Time
	limit := core.MaxPageLimit
	for pg := 0; pg < maxSnapshotPages; pg++ {
		snaps, err := s.cfg.Store.ListInventorySnapshots(ctx, d.DeviceID, core.Page{Limit: limit, Offset: pg * limit})
		if err != nil {
			s.cfg.Log.Warn("patching: inventory history", "device", d.DeviceID, "err", err)
			break
		}
		done := len(snaps) < limit
		for _, sn := range snaps { // newest first
			if sn.CollectedAt.Before(since) {
				done = true
				break
			}
			if sn.Source != src || sn.InstalledApps == nil {
				continue
			}
			best, ok := "", false
			for _, a := range sn.InstalledApps {
				app := appFromInventory(a)
				if m.appMatch(app) && (!ok || core.CompareVersions(app.Version, best) > 0) {
					best, ok = app.Version, true
				}
			}
			if ok {
				t := sn.CollectedAt
				version, at = best, &t
			}
		}
		if done {
			break
		}
	}
	return version, at
}

func (s *Service) planEvidence(ctx context.Context, planID string) (*core.EvidenceReport, error) {
	p, err := s.cfg.Store.GetUpdatePlan(ctx, planID)
	if err != nil {
		return nil, err
	}
	snap, err := s.cfg.Posture.Snapshot(ctx, false)
	if err != nil {
		return nil, err
	}
	now := s.now()
	m, err := compilePlan(*p, now)
	if err != nil {
		return nil, err
	}
	res := evaluate(*p, snap.Devices, m, now, s.cfg.Location)
	byID := make(map[string]*core.FleetDevice, len(snap.Devices))
	for i := range snap.Devices {
		byID[snap.Devices[i].ID] = &snap.Devices[i]
	}
	since := s.planWindowStart(*p)

	rep := s.newReport(EvidenceUpdatePlan, "Update plan evidence: "+p.Name)
	rep.Summary["devices"] = 0
	rep.Summary[MemberUpdated] = res.Totals.Updated
	rep.Summary[MemberPending] = res.Totals.Pending
	rep.Summary[MemberNoData] = res.Totals.NoData
	rep.Summary["total"] = res.Totals.Total
	rep.Notifications = map[string]int{"sent": 0, "delivered": 0, "acknowledged": 0, "deferred": 0, "devices_acted": 0}

	for _, r := range res.Rings {
		for _, mem := range r.Members {
			d := byID[mem.DeviceID]
			row := core.EvidenceRow{DeviceID: mem.DeviceID, Hostname: mem.Hostname, Platform: mem.Platform, Ring: r.Name,
				AfterVersion: mem.Version, Status: mem.Status, ObservedAt: mem.LastSeen}
			var parts []string
			if d != nil {
				if before, at := s.beforeVersion(ctx, d, m, since); before != "" {
					row.BeforeVersion = before
					parts = append(parts, "first "+string(d.AppsSource)+" inventory in plan window "+at.UTC().Format(time.RFC3339)+": "+before)
				}
				if d.AppsSource != "" {
					current := string(d.AppsSource) + " inventory"
					if mem.LastSeen != nil {
						current += " " + mem.LastSeen.UTC().Format(time.RFC3339)
					}
					if mem.Version != "" {
						current += ": " + mem.Version
					}
					parts = append(parts, current)
				} else {
					parts = append(parts, "no application inventory")
				}
				if sent, delivered, acked := s.deviceNotificationCounts(ctx, d.DeviceID, since); sent > 0 {
					rep.Notifications["sent"] += sent
					rep.Notifications["delivered"] += delivered
					rep.Notifications["acknowledged"] += acked
					parts = append(parts, fmt.Sprintf("notifications (simulation): %d sent, %d delivered, %d acknowledged", sent, delivered, acked))
				}
				if acts := s.deviceActions(ctx, d.DeviceID, since); len(acts) > 0 {
					rep.Notifications["devices_acted"]++
					names := make([]string, 0, len(acts))
					for _, a := range acts {
						names = append(names, a.Action)
						rep.Notifications[a.Action]++
						if a.Action == "defer" {
							rep.Notifications["deferred"]++
						}
					}
					parts = append(parts, "notification actions (simulation): "+strings.Join(names, ", "))
				}
			}
			row.Evidence = strings.Join(parts, "; ")
			rep.Rows = append(rep.Rows, row)
		}
	}
	rep.Summary["devices"] = len(rep.Rows)
	return rep, nil
}

// deviceNotificationCounts counts the end-user notifications created for an
// Ordinode device since the plan window start: sent (created), delivered
// (the agent fetched them) and acknowledged (the user answered).
func (s *Service) deviceNotificationCounts(ctx context.Context, deviceID string, since time.Time) (sent, delivered, acked int) {
	if deviceID == "" {
		return 0, 0, 0
	}
	for off := 0; off < 20*core.MaxPageLimit; off += core.MaxPageLimit {
		list, err := s.cfg.Store.ListNotifications(ctx, core.NotificationFilter{DeviceID: deviceID, Page: core.Page{Limit: core.MaxPageLimit, Offset: off}})
		if err != nil {
			s.cfg.Log.Warn("patching: notifications", "device", deviceID, "err", err)
			return sent, delivered, acked
		}
		for _, n := range list { // newest first
			if n.CreatedAt.Before(since) {
				return sent, delivered, acked
			}
			sent++
			if n.DeliveredAt != nil || n.AcknowledgedAt != nil {
				delivered++
			}
			if n.AcknowledgedAt != nil {
				acked++
			}
		}
		if len(list) < core.MaxPageLimit {
			break
		}
	}
	return sent, delivered, acked
}

// deviceActions returns the notification actions recorded for an Ordinode
// device since the plan window start, oldest first.
func (s *Service) deviceActions(ctx context.Context, deviceID string, since time.Time) []core.NotificationAction {
	if deviceID == "" {
		return nil
	}
	acts, err := s.cfg.Store.ListNotificationActions(ctx, core.NotificationActionFilter{DeviceID: deviceID, Page: core.Page{Limit: core.MaxPageLimit}})
	if err != nil {
		s.cfg.Log.Warn("patching: notification actions", "device", deviceID, "err", err)
		return nil
	}
	out := make([]core.NotificationAction, 0, len(acts))
	for i := len(acts) - 1; i >= 0; i-- { // store order is newest first
		if !acts[i].ReceivedAt.Before(since) {
			out = append(out, acts[i])
		}
	}
	return out
}

// EvidenceCSV implements core.PatchService.
func (s *Service) EvidenceCSV(ctx context.Context, req core.EvidenceRequest, w io.Writer) error {
	rep, err := s.Evidence(ctx, req)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"device_id", "hostname", "platform", "ring", "before_version", "after_version", "status", "evidence", "observed_at"})
	for _, r := range rep.Rows {
		obs := ""
		if r.ObservedAt != nil {
			obs = r.ObservedAt.UTC().Format(time.RFC3339)
		}
		_ = cw.Write(neutralizeRow([]string{r.DeviceID, r.Hostname, r.Platform, r.Ring, r.BeforeVersion, r.AfterVersion, r.Status, r.Evidence, obs}))
	}
	cw.Flush()
	return cw.Error()
}
