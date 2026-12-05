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

var _ core.LatestInventoryLister = (*Store)(nil)

// LatestInventorySnapshots implements core.LatestInventoryLister: one
// query that returns (and decodes) only the newest snapshot of each
// (device, source) pair. The IDs are picked first so that only the chosen
// rows' documents are converted to text (DISTINCT ON over the full rows
// converted every snapshot: ~1 s instead of ~0.15 s for 32,000 snapshots).
func (s *Store) LatestInventorySnapshots(ctx context.Context) (map[string][]core.InventorySnapshot, error) {
	q := sqlSelectSnapshot + ` WHERE id IN (SELECT DISTINCT ON (device_id, source) id FROM inventory_snapshots
		ORDER BY device_id, source, collected_at DESC, id COLLATE "C" ASC)`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, mapErr(err, "latest inventory snapshots")
	}
	defer rows.Close()
	out := map[string][]core.InventorySnapshot{}
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, fmt.Errorf("latest inventory snapshots: %w", err)
		}
		out[sn.DeviceID] = append(out[sn.DeviceID], sn)
	}
	if err := rows.Err(); err != nil {
		return nil, mapErr(err, "latest inventory snapshots")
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
