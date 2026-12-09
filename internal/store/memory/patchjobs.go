package memory

import (
	"context"
	"slices"
	"sort"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// core.PatchJobStore.

var _ core.PatchJobStore = (*Store)(nil)

func validPatchStatus(st string) bool {
	switch st {
	case core.PatchQueued, core.PatchRunning, core.PatchDeferred, core.PatchSubmitted,
		core.PatchSucceeded, core.PatchFailed, core.PatchCanceled, core.PatchExpired:
		return true
	}
	return false
}

func clonePatchJob(j *core.PatchJob) *core.PatchJob {
	c := *j
	c.CreatedAt, c.UpdatedAt, c.ExpiresAt = j.CreatedAt.UTC(), j.UpdatedAt.UTC(), j.ExpiresAt.UTC()
	c.Deadline, c.NotBefore = utcPtr(j.Deadline), utcPtr(j.NotBefore)
	c.StartedAt, c.FinishedAt = utcPtr(j.StartedAt), utcPtr(j.FinishedAt)
	return &c
}

func (s *Store) CreatePatchJob(ctx context.Context, j *core.PatchJob) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if !validPatchStatus(j.Status) {
		return invalid("patch job status %q", j.Status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.fleet.patchJobs[j.ID]; ok {
		return conflict("patch job id already exists")
	}
	if _, ok := s.devices[j.DeviceID]; !ok && j.DeviceID != "" { // "" = a Jamf / Intune computer without an Ordinode device
		return notFound("device", j.DeviceID)
	}
	s.fleet.patchJobs[j.ID] = clonePatchJob(j)
	return nil
}

func (s *Store) GetPatchJob(ctx context.Context, id string) (*core.PatchJob, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	j, ok := s.fleet.patchJobs[id]
	if !ok {
		return nil, notFound("patch job", id)
	}
	return clonePatchJob(j), nil
}

func (s *Store) UpdatePatchJob(ctx context.Context, j *core.PatchJob) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if !validPatchStatus(j.Status) {
		return invalid("patch job status %q", j.Status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.fleet.patchJobs[j.ID]
	if !ok {
		return notFound("patch job", j.ID)
	}
	n := clonePatchJob(j)
	// device_id, app_id and created_at never change (as in PostgreSQL).
	n.DeviceID, n.AppID, n.CreatedAt = old.DeviceID, old.AppID, old.CreatedAt
	s.fleet.patchJobs[j.ID] = n
	return nil
}

func (s *Store) ListPatchJobs(ctx context.Context, f core.PatchJobFilter) ([]core.PatchJob, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*core.PatchJob
	for _, j := range s.fleet.patchJobs {
		if (f.AppID != "" && j.AppID != f.AppID) || (f.DeviceID != "" && j.DeviceID != f.DeviceID) ||
			(f.AgentID != "" && j.AgentID != f.AgentID) || (len(f.Statuses) > 0 && !slices.Contains(f.Statuses, j.Status)) {
			continue
		}
		matched = append(matched, j)
	}
	sort.Slice(matched, func(i, k int) bool {
		a, b := matched[i], matched[k]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		return a.ID < b.ID
	})
	lo, hi := page(f.Page, len(matched))
	out := make([]core.PatchJob, 0, hi-lo)
	for _, j := range matched[lo:hi] {
		out = append(out, *clonePatchJob(j))
	}
	return out, nil
}
