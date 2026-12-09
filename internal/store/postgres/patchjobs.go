package postgres

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// core.PatchJobStore (migrations/0010_patch_jobs.sql).

var _ core.PatchJobStore = (*Store)(nil)

var patchJobCols = []string{"id", "device_id", "agent_id", "app_id", "status", "created_at", "updated_at", "data"}

var (
	sqlInsertPatchJob = insertSQL("patch_jobs", patchJobCols, "data")
	sqlSelectPatchJob = "SELECT " + selectList(patchJobCols, "data") + " FROM patch_jobs"
)

func validPatchStatus(st string) bool {
	switch st {
	case core.PatchQueued, core.PatchRunning, core.PatchDeferred, core.PatchSubmitted,
		core.PatchSucceeded, core.PatchFailed, core.PatchCanceled, core.PatchExpired:
		return true
	}
	return false
}

func scanPatchJob(r rowScanner) (*core.PatchJob, error) {
	var (
		j                  core.PatchJob
		id, agent, app, st string
		dev, data          sql.NullString
		created, updated   time.Time
	)
	if err := r.Scan(&id, &dev, &agent, &app, &st, &created, &updated, &data); err != nil {
		return nil, err
	}
	if err := decodeJSON(data, &j); err != nil {
		return nil, err
	}
	j.ID, j.DeviceID, j.AgentID, j.AppID, j.Status = id, dev.String, agent, app, st
	j.CreatedAt, j.UpdatedAt = created.UTC(), updated.UTC()
	return &j, nil
}

func (s *Store) CreatePatchJob(ctx context.Context, j *core.PatchJob) error {
	if !validPatchStatus(j.Status) {
		return invalid("patch job status %q", j.Status)
	}
	data, err := jsonText("patch job", j)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertPatchJob,
		j.ID, nullString(j.DeviceID), j.AgentID, j.AppID, j.Status, ts(j.CreatedAt), ts(j.UpdatedAt), data)
	return mapErr(err, "create patch job")
}

func (s *Store) GetPatchJob(ctx context.Context, id string) (*core.PatchJob, error) {
	j, err := scanPatchJob(s.db.QueryRowContext(ctx, sqlSelectPatchJob+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get patch job")
	}
	return j, nil
}

func (s *Store) UpdatePatchJob(ctx context.Context, j *core.PatchJob) error {
	if !validPatchStatus(j.Status) {
		return invalid("patch job status %q", j.Status)
	}
	data, err := jsonText("patch job", j)
	if err != nil {
		return err
	}
	// device_id, app_id and created_at never change.
	return s.execOne(ctx, "update patch job",
		"UPDATE patch_jobs SET agent_id = $2, status = $3, updated_at = $4, data = $5::text::jsonb WHERE id = $1",
		j.ID, j.AgentID, j.Status, ts(j.UpdatedAt), data)
}

func (s *Store) ListPatchJobs(ctx context.Context, f core.PatchJobFilter) ([]core.PatchJob, error) {
	var w where
	if f.AppID != "" {
		w.add("app_id = ?", f.AppID)
	}
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	if f.AgentID != "" {
		w.add("agent_id = ?", f.AgentID)
	}
	if len(f.Statuses) > 0 {
		ph := make([]string, len(f.Statuses))
		args := make([]any, len(f.Statuses))
		for i, st := range f.Statuses {
			ph[i], args[i] = "?", st
		}
		w.add("status IN ("+strings.Join(ph, ", ")+")", args...)
	}
	q := sqlSelectPatchJob + w.sql() + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.query(ctx, "list patch jobs", q, w.args...)
	if err != nil {
		return nil, err
	}
	return scanAll(rows, "list patch jobs", scanPatchJob)
}

// nullString stores "" as NULL.
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
