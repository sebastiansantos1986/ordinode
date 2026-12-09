package storetest

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// core.PatchJobStore (app patching); skipped for stores without it.
func patchJobs(tests []func(t *testing.T, s core.FullStore, ps core.PatchJobStore)) []test {
	names := []string{"CreateGetUpdate", "Errors", "ListFiltersOrderPaging", "DeviceCascade"}
	out := make([]test, len(tests))
	for i, fn := range tests {
		fn := fn
		out[i] = test{names[i], func(t *testing.T, s core.Store) {
			fs, ok := s.(core.FullStore)
			ps, ok2 := s.(core.PatchJobStore)
			if !ok || !ok2 {
				t.Skip("store does not implement core.PatchJobStore")
			}
			fn(t, fs, ps)
		}}
	}
	return out
}

func patchJob(id, dev string, created time.Time) *core.PatchJob {
	return &core.PatchJob{
		ID: id, DeviceID: dev, AgentID: "a-" + dev, Platform: "windows", AppID: "google-chrome-win", AppName: "Google Chrome",
		Mode: core.PatchModeNow, Via: core.PatchViaAgent, Status: core.PatchQueued, FromVersion: "130.0.1", TargetVersion: "131.0.2",
		DownloadURL: "https://dl.google.com/x.msi", MaxDeferrals: 3, Deadline: ptime(created.Add(72 * time.Hour)),
		CreatedBy: "user:admin", CreatedAt: created, UpdatedAt: created, ExpiresAt: created.Add(14 * 24 * time.Hour),
	}
}

func utcJob(j *core.PatchJob) *core.PatchJob {
	c := *j
	c.CreatedAt, c.UpdatedAt, c.ExpiresAt = j.CreatedAt.UTC(), j.UpdatedAt.UTC(), j.ExpiresAt.UTC()
	for _, p := range []**time.Time{&c.Deadline, &c.NotBefore, &c.StartedAt, &c.FinishedAt} {
		if *p != nil {
			v := (*p).UTC()
			*p = &v
		}
	}
	return &c
}

var patchJobTests = []func(t *testing.T, s core.FullStore, ps core.PatchJobStore){
	func(t *testing.T, s core.FullStore, ps core.PatchJobStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		j := patchJob("j1", "d1", t0.In(est))
		must(t, ps.CreatePatchJob(ctx, j))
		j.AppName = "mutated after create"
		got, err := ps.GetPatchJob(ctx, "j1")
		must(t, err)
		want := utcJob(patchJob("j1", "d1", t0))
		wantEqual(t, got, want, "GetPatchJob")

		u := *got
		u.Status, u.Phase, u.Progress, u.Attempts = core.PatchRunning, "downloading", 40, 1
		u.StartedAt = ptime(at(time.Minute).In(est))
		u.UpdatedAt = at(time.Minute)
		u.DeviceID, u.AppID, u.CreatedAt = "ignored", "ignored", at(time.Hour)
		must(t, ps.UpdatePatchJob(ctx, &u))
		got, err = ps.GetPatchJob(ctx, "j1")
		must(t, err)
		w := *want
		w.Status, w.Phase, w.Progress, w.Attempts = core.PatchRunning, "downloading", 40, 1
		w.StartedAt, w.UpdatedAt = ptime(at(time.Minute)), at(time.Minute)
		wantEqual(t, got, &w, "update keeps device, app and created_at")
	},
	func(t *testing.T, s core.FullStore, ps core.PatchJobStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		wantErr(t, ps.CreatePatchJob(ctx, patchJob("j1", "missing", t0)), core.ErrNotFound, "missing device")
		must(t, ps.CreatePatchJob(ctx, patchJob("j1", "d1", t0)))
		wantErr(t, ps.CreatePatchJob(ctx, patchJob("j1", "d1", t0)), core.ErrConflict, "duplicate")
		bad := patchJob("j2", "d1", t0)
		bad.Status = "bogus"
		wantErr(t, ps.CreatePatchJob(ctx, bad), core.ErrInvalid, "status")
		_, err := ps.GetPatchJob(ctx, "nope")
		wantErr(t, err, core.ErrNotFound, "get")
		wantErr(t, ps.UpdatePatchJob(ctx, patchJob("nope", "d1", t0)), core.ErrNotFound, "update missing")
		u := patchJob("j1", "d1", t0)
		u.Status = "bogus"
		wantErr(t, ps.UpdatePatchJob(ctx, u), core.ErrInvalid, "update status")
	},
	func(t *testing.T, s core.FullStore, ps core.PatchJobStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		mk := func(id, dev, app, st string, created time.Duration) {
			j := patchJob(id, dev, at(created))
			j.AppID, j.Status = app, st
			must(t, ps.CreatePatchJob(ctx, j))
		}
		mk("b", "d1", "zoom-win", core.PatchQueued, 0)
		mk("a", "d1", "zoom-win", core.PatchSucceeded, 0)
		mk("c", "d2", "putty-win", core.PatchDeferred, time.Minute)
		mk("d", "d2", "zoom-win", core.PatchFailed, 2*time.Minute)
		ids := func(f core.PatchJobFilter) []string {
			js, err := ps.ListPatchJobs(ctx, f)
			must(t, err)
			out := []string{}
			for _, j := range js {
				out = append(out, j.ID)
			}
			return out
		}
		wantEqual(t, ids(core.PatchJobFilter{}), []string{"d", "c", "a", "b"}, "newest first, id tie-break")
		wantEqual(t, ids(core.PatchJobFilter{AppID: "zoom-win"}), []string{"d", "a", "b"}, "app")
		wantEqual(t, ids(core.PatchJobFilter{DeviceID: "d2"}), []string{"d", "c"}, "device")
		wantEqual(t, ids(core.PatchJobFilter{AgentID: "a-d1"}), []string{"a", "b"}, "agent")
		wantEqual(t, ids(core.PatchJobFilter{Statuses: core.PatchJobOpen}), []string{"c", "b"}, "open")
		wantEqual(t, ids(core.PatchJobFilter{Page: core.Page{Limit: 2, Offset: 1}}), []string{"c", "a"}, "page")
	},
	func(t *testing.T, s core.FullStore, ps core.PatchJobStore) {
		createDevice(t, s, macDevice("d1", "udid-1"))
		createDevice(t, s, macDevice("d2", "udid-2"))
		must(t, ps.CreatePatchJob(ctx, patchJob("j1", "d1", t0)))
		must(t, ps.CreatePatchJob(ctx, patchJob("j2", "d2", t0)))
		must(t, s.DeleteDevice(ctx, "d1"))
		_, err := ps.GetPatchJob(ctx, "j1")
		wantErr(t, err, core.ErrNotFound, "job of a deleted device")
		if _, err := ps.GetPatchJob(ctx, "j2"); err != nil {
			t.Fatal(err)
		}
		// A job for a computer that is not an Ordinode device (Jamf / Intune).
		ext := patchJob("j3", "", t0)
		ext.Via, ext.Status, ext.FleetDeviceID = core.PatchViaJamf, core.PatchSubmitted, "ext:sn:C02X"
		must(t, ps.CreatePatchJob(ctx, ext))
		got, err := ps.GetPatchJob(ctx, "j3")
		must(t, err)
		wantEqual(t, got, utcJob(ext), "job without device")
	},
}
