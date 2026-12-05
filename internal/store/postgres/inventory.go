package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// --- Inventory -------------------------------------------------------------------

var snapshotCols = []string{"id", "device_id", "command_id", "source", "collected_at", "data"}

var (
	sqlInsertSnapshot = insertSQL("inventory_snapshots", snapshotCols, "data")
	sqlSelectSnapshot = "SELECT " + selectList(snapshotCols, "data") + " FROM inventory_snapshots"
)

func (s *Store) AddInventorySnapshot(ctx context.Context, snap *core.InventorySnapshot) error {
	data, err := jsonArg(snap, false) // data is NOT NULL: always the full JSON document
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertSnapshot,
		snap.ID, snap.DeviceID, snap.CommandID, string(snap.Source), ts(snap.CollectedAt), data)
	return mapErr(err, "add inventory snapshot")
}

// scanSnapshot reads one row of snapshotCols.
func scanSnapshot(rows *sql.Rows) (core.InventorySnapshot, error) {
	var (
		sn        core.InventorySnapshot
		id        string
		dev       string
		cmd       string
		source    string
		data      sql.NullString
		collected time.Time
	)
	if err := rows.Scan(&id, &dev, &cmd, &source, &collected, &data); err != nil {
		return sn, mapErr(err, "scan inventory snapshot")
	}
	if err := jsonScan(data, &sn); err != nil {
		return sn, err
	}
	// Columns are authoritative for the indexed fields.
	sn.ID, sn.DeviceID, sn.CommandID, sn.Source = id, dev, cmd, core.CommandType(source)
	sn.CollectedAt = collected.UTC()
	return sn, nil
}

func (s *Store) ListInventorySnapshots(ctx context.Context, deviceID string, p core.Page) ([]core.InventorySnapshot, error) {
	w := where{}
	w.add("device_id = ?", deviceID)
	q := sqlSelectSnapshot + w.sql() + ` ORDER BY collected_at DESC, id COLLATE "C" ASC` + w.page(p)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list inventory snapshots")
	}
	defer rows.Close()
	var out []core.InventorySnapshot
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("list inventory snapshots: %w", err)
		}
		out = append(out, sn)
	}
	return out, mapErr(rows.Err(), "list inventory snapshots")
}

var _ core.PostureInventoryLister = (*Store)(nil)

// sqlPostureInventory: the newest $1 snapshots of each device (the
// ListInventorySnapshots order, served by inventory_device_collected_idx),
// skipping unenrolled devices without an active agent. The app list is
// sent only for the rows core.PostureAppsKept names (picked in "apps" with
// the same rule); the other rows' documents are sent without it, so only
// small documents cross the wire and get decoded.
const sqlPostureInventory = `
WITH w AS (
	SELECT s.id, s.device_id, s.source,
		ROW_NUMBER() OVER (PARTITION BY s.device_id ORDER BY s.collected_at DESC, s.id COLLATE "C" ASC) AS rn
	FROM inventory_snapshots s
	WHERE s.device_id NOT IN (SELECT d.id FROM devices d WHERE d.status = 'unenrolled'
		AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.device_id = d.id AND a.status = 'active'))
), r AS (
	SELECT * FROM w WHERE rn <= $1
), apps AS (
	SELECT DISTINCT ON (r.device_id, r.source = 'Agent') r.id
	FROM r JOIN inventory_snapshots s ON s.id = r.id
	WHERE r.source IN ('Agent', 'InstalledApplicationList')
		OR (jsonb_typeof(s.data->'installed_apps') = 'array' AND jsonb_array_length(s.data->'installed_apps') > 0)
	ORDER BY r.device_id, r.source = 'Agent', r.rn
)
SELECT s.id, s.device_id, s.command_id, s.source, s.collected_at,
	CASE WHEN s.id IN (SELECT id FROM apps) THEN s.data::text ELSE (s.data - 'installed_apps')::text END
FROM r JOIN inventory_snapshots s ON s.id = r.id`

// PostureInventory implements core.PostureInventoryLister in one query.
func (s *Store) PostureInventory(ctx context.Context, window int) (map[string][]core.InventorySnapshot, error) {
	rows, err := s.db.QueryContext(ctx, sqlPostureInventory, core.Page{Limit: window}.Normalize().Limit)
	if err != nil {
		return nil, mapErr(err, "posture inventory")
	}
	defer rows.Close()
	out := map[string][]core.InventorySnapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("posture inventory: %w", err)
		}
		out[sn.DeviceID] = append(out[sn.DeviceID], sn)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "posture inventory")
	}
	for _, list := range out {
		core.SortInventorySnapshots(list)
	}
	return out, nil
}

var _ core.InventorySnapshotPruner = (*Store)(nil)

// DeleteInventorySnapshots implements core.InventorySnapshotPruner.
func (s *Store) DeleteInventorySnapshots(ctx context.Context, deviceID string, ids []string) error {
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM inventory_snapshots WHERE device_id = $1 AND id = $2", deviceID, id); err != nil {
			return mapErr(err, "delete inventory snapshot")
		}
	}
	return nil
}

// PruneInventorySnapshots implements core.InventorySnapshotPruner.
func (s *Store) PruneInventorySnapshots(ctx context.Context, deviceID string, source core.CommandType, keep int) (int, error) {
	if keep < 0 {
		keep = 0
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM inventory_snapshots WHERE device_id = $1 AND source = $2 AND id NOT IN (
		SELECT id FROM inventory_snapshots WHERE device_id = $1 AND source = $2
		ORDER BY collected_at DESC, id COLLATE "C" ASC LIMIT $3)`, deviceID, string(source), keep)
	if err != nil {
		return 0, mapErr(err, "prune inventory snapshots")
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return int(n), nil
}

// --- Audit -----------------------------------------------------------------------

var auditCols = []string{"id", "at", "actor", "action", "target_type", "target_id", "details"}

var (
	sqlInsertAudit = insertSQL("audit_events", auditCols, "details")
	sqlSelectAudit = "SELECT " + selectList(auditCols, "details") + " FROM audit_events"
)

func (s *Store) AddAuditEvent(ctx context.Context, e *core.AuditEvent) error {
	details, err := jsonArg(e.Details, len(e.Details) == 0)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertAudit, e.ID, ts(e.Time), e.Actor, e.Action, e.TargetType, e.TargetID, details)
	return mapErr(err, "add audit event")
}

func (s *Store) ListAuditEvents(ctx context.Context, f core.AuditFilter) ([]core.AuditEvent, error) {
	var w where
	if f.TargetType != "" {
		w.add("target_type = ?", f.TargetType)
	}
	if f.TargetID != "" {
		w.add("target_id = ?", f.TargetID)
	}
	if f.Actor != "" {
		w.add("actor = ?", f.Actor)
	}
	if f.Action != "" {
		w.add("action = ?", f.Action)
	}
	if f.Since != nil {
		w.add("at >= ?", ts(*f.Since))
	}
	q := sqlSelectAudit + w.sql() + ` ORDER BY at DESC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.db.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, mapErr(err, "list audit events")
	}
	defer rows.Close()
	var out []core.AuditEvent
	for rows.Next() {
		var (
			e       core.AuditEvent
			details sql.NullString
		)
		if err := rows.Scan(&e.ID, &e.Time, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &details); err != nil {
			return nil, mapErr(err, "list audit events")
		}
		if err := jsonScan(details, &e.Details); err != nil {
			return nil, fmt.Errorf("list audit events: %w", err)
		}
		e.Time = e.Time.UTC()
		out = append(out, e)
	}
	return out, mapErr(rows.Err(), "list audit events")
}
