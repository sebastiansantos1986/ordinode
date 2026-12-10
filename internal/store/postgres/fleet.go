// core.FleetStore on PostgreSQL (PatchOps merge, module M5). Tables are
// created by migrations/0004_patchops_merge.sql. Same conventions as the MDM
// tables: JSONB written as $n::text::jsonb and read as col::text, text
// tie-breakers COLLATE "C", times UTC.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var _ core.FleetStore = (*Store)(nil)

// maxRawBytes: SourceRecord.Raw larger than this is dropped (contract: "may
// be dropped by the store when larger than 64 KiB"; both stores do it).
const maxRawBytes = 64 << 10

func invalid(format string, a ...any) error {
	return fmt.Errorf("postgres: "+format+": %w", append(a, core.ErrInvalid)...)
}

// --- JSON helpers ----------------------------------------------------------------

// jsonText encodes v for a JSONB parameter. Encoding failures (an invalid
// json.RawMessage) are ErrInvalid. \u0000 escapes, which JSONB rejects,
// are replaced by �.
func jsonText(what string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", invalid("%s: not encodable as JSON", what)
	}
	return string(sanitizeNUL(b)), nil
}

// rawJSONText validates caller-provided JSON bytes for a JSONB parameter.
func rawJSONText(what string, b []byte) (string, error) {
	if !json.Valid(b) {
		return "", invalid("%s: not valid JSON", what)
	}
	return string(sanitizeNUL(b)), nil
}

// sanitizeNUL replaces every \u0000 escape of valid JSON text by �
// (PostgreSQL JSONB cannot store U+0000). In valid JSON a backslash only
// occurs inside strings and always starts a two-byte or \uXXXX escape.
func sanitizeNUL(b []byte) []byte {
	if !strings.Contains(string(b), `\u0000`) {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] != '\\' || i+1 >= len(b) {
			out = append(out, b[i])
			i++
			continue
		}
		if b[i+1] == 'u' && i+6 <= len(b) && string(b[i+2:i+6]) == "0000" {
			out = append(out, `�`...)
			i += 6
			continue
		}
		out = append(out, b[i], b[i+1])
		i += 2
	}
	return out
}

var timeType = reflect.TypeOf(time.Time{})

// utcTimes converts every time.Time reachable from the pointer v (struct
// fields, pointers, slices) to UTC. Times decoded from JSONB keep the
// offset they were written with; the Store contract returns UTC.
func utcTimes(v any) { utcValue(reflect.ValueOf(v)) }

func utcValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			utcValue(v.Elem())
		}
	case reflect.Struct:
		if v.Type() == timeType {
			if v.CanSet() {
				t := v.Interface().(time.Time)
				if !t.IsZero() {
					v.Set(reflect.ValueOf(t.UTC()))
				}
			}
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				utcValue(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return // []byte / json.RawMessage
		}
		for i := 0; i < v.Len(); i++ {
			utcValue(v.Index(i))
		}
	}
}

func decodeJSON(n sql.NullString, v any) error {
	if err := jsonScan(n, v); err != nil {
		return err
	}
	utcTimes(v)
	return nil
}

func scanAll[T any](rows *sql.Rows, what string, scan func(rowScanner) (*T, error)) ([]T, error) {
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, mapErr(err, what)
		}
		out = append(out, *v)
	}
	return out, mapErr(rows.Err(), what)
}

func (s *Store) query(ctx context.Context, what, q string, args ...any) (*sql.Rows, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, mapErr(err, what)
	}
	return rows, nil
}

// --- Device correlation ------------------------------------------------------------

// serialKeySQL is the expression of the devices_serial_key_idx index
// (migrations/0004): NormalizeSerial without the placeholder/length filter.
const serialKeySQL = `regexp_replace(translate(serial_number, 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'), '[^A-Z0-9]', '', 'g')`

// serialNonASCIISQL matches devices_serial_nonascii_idx. Serials with
// non-ASCII characters are candidates too (Go maps U+0131/U+017F to ASCII)
// and are filtered with core.NormalizeSerial below.
const serialNonASCIISQL = `serial_number ~ '[^\x01-\x7f]'`

func (s *Store) ListDevicesBySerial(ctx context.Context, platform core.Platform, serial string) ([]core.Device, error) {
	key := core.NormalizeSerial(serial)
	if key == "" {
		return []core.Device{}, nil
	}
	rows, err := s.query(ctx, "list devices by serial",
		sqlSelectDevice+" WHERE platform = $1 AND ("+serialKeySQL+" = $2 OR "+serialNonASCIISQL+")",
		string(platform), key)
	if err != nil {
		return nil, err
	}
	all, err := scanAll(rows, "list devices by serial", scanDevice)
	if err != nil {
		return nil, err
	}
	out := make([]core.Device, 0, len(all))
	for _, d := range all {
		if core.NormalizeSerial(d.SerialNumber) == key {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// --- Agent enrollment tokens ---------------------------------------------------------

var agentTokenCols = []string{
	"id", "secret_hash", "description", "platform", "device_id", "max_uses", "uses",
	"expires_at", "revoked_at", "last_used_at", "created_at",
	"trust_serial", // 0008
}

var (
	sqlInsertAgentToken = insertSQL("agent_tokens", agentTokenCols)
	sqlSelectAgentToken = "SELECT " + selectList(agentTokenCols) + " FROM agent_tokens"
)

func scanAgentToken(r rowScanner) (*core.AgentEnrollmentToken, error) {
	var (
		t                core.AgentEnrollmentToken
		platform         string
		revoked, lastUse sql.NullTime
	)
	if err := r.Scan(&t.ID, &t.SecretHash, &t.Description, &platform, &t.DeviceID, &t.MaxUses, &t.Uses,
		&t.ExpiresAt, &revoked, &lastUse, &t.CreatedAt, &t.TrustSerial); err != nil {
		return nil, err
	}
	t.Platform = core.Platform(platform)
	t.ExpiresAt = t.ExpiresAt.UTC()
	t.RevokedAt, t.LastUsedAt = timePtr(revoked), timePtr(lastUse)
	t.CreatedAt = t.CreatedAt.UTC()
	return &t, nil
}

func (s *Store) CreateAgentToken(ctx context.Context, t *core.AgentEnrollmentToken) error {
	_, err := s.db.ExecContext(ctx, sqlInsertAgentToken,
		t.ID, t.SecretHash, t.Description, string(t.Platform), t.DeviceID, t.MaxUses, t.Uses,
		ts(t.ExpiresAt), nullTS(t.RevokedAt), nullTS(t.LastUsedAt), ts(t.CreatedAt), t.TrustSerial)
	return mapErr(err, "create agent token")
}

func (s *Store) GetAgentToken(ctx context.Context, id string) (*core.AgentEnrollmentToken, error) {
	t, err := scanAgentToken(s.db.QueryRowContext(ctx, sqlSelectAgentToken+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get agent token")
	}
	return t, nil
}

func (s *Store) GetAgentTokenBySecretHash(ctx context.Context, secretHash string) (*core.AgentEnrollmentToken, error) {
	t, err := scanAgentToken(s.db.QueryRowContext(ctx, sqlSelectAgentToken+" WHERE secret_hash = $1", secretHash))
	if err != nil {
		return nil, mapErr(err, "get agent token by secret hash")
	}
	return t, nil
}

func (s *Store) ListAgentTokens(ctx context.Context, p core.Page) ([]core.AgentEnrollmentToken, error) {
	var w where
	rows, err := s.query(ctx, "list agent tokens",
		sqlSelectAgentToken+` ORDER BY created_at DESC, id COLLATE "C" ASC`+w.page(p), w.args...)
	if err != nil {
		return nil, err
	}
	return scanAll(rows, "list agent tokens", scanAgentToken)
}

func (s *Store) RevokeAgentToken(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "revoke agent token",
		"UPDATE agent_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1", id, ts(at))
}

// ConsumeAgentToken is one conditional UPDATE ... RETURNING (see
// ConsumeEnrollmentToken): concurrent consumers serialize on the row lock,
// so Uses never exceeds MaxUses.
func (s *Store) ConsumeAgentToken(ctx context.Context, id string, at time.Time) error {
	var got string
	err := s.db.QueryRowContext(ctx, `UPDATE agent_tokens
SET uses = uses + 1, last_used_at = $2
WHERE id = $1
  AND revoked_at IS NULL
  AND expires_at > $2
  AND (max_uses = 0 OR uses < max_uses)
RETURNING id`, id, ts(at)).Scan(&got)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mapErr(err, "consume agent token")
	}
	var one int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM agent_tokens WHERE id = $1", id).Scan(&one); err != nil {
		return mapErr(err, "consume agent token")
	}
	return fmt.Errorf("postgres: consume agent token %q: %w", id, core.ErrTokenInvalid)
}

func (s *Store) ReleaseAgentToken(ctx context.Context, id string) error {
	return s.execOne(ctx, "release agent token",
		"UPDATE agent_tokens SET uses = GREATEST(uses - 1, 0) WHERE id = $1", id)
}

// --- Agents ----------------------------------------------------------------------------

var agentCols = []string{
	"id", "device_id", "platform", "serial_number", "hostname", "agent_version", "status",
	"cert_fingerprint", "cert_serial", "cert_not_after", "enrollment_token_id", "health",
	"enrolled_at", "last_seen_at", "revoked_at", "created_at", "updated_at",
	// 0005: Agent.PendingLink (pending iff link_requested_at IS NOT NULL).
	"link_candidate_device_id", "link_claimed_serial", "link_requested_at",
	"trust_serial", // 0008
}

var (
	sqlInsertAgent = insertSQL("agents", agentCols, "health")
	sqlSelectAgent = "SELECT " + selectList(agentCols, "health") + " FROM agents"
	sqlUpdateAgent = `UPDATE agents SET device_id = $2, platform = $3, serial_number = $4, hostname = $5,
agent_version = $6, status = $7, cert_fingerprint = $8, cert_serial = $9, cert_not_after = $10,
enrollment_token_id = $11, health = $12::text::jsonb, enrolled_at = $13, last_seen_at = $14,
revoked_at = $15, updated_at = $16, link_candidate_device_id = $17, link_claimed_serial = $18,
link_requested_at = $19, trust_serial = $20 WHERE id = $1`
)

// agentArgs returns the values of agentCols.
func agentArgs(a *core.Agent) ([]any, error) {
	health, err := jsonText("agent health", a.Health)
	if err != nil {
		return nil, err
	}
	var (
		candidate, claimed string
		requested          any
	)
	if p := a.PendingLink; p != nil {
		candidate, claimed, requested = p.CandidateDeviceID, p.ClaimedSerial, ts(p.RequestedAt)
	}
	return []any{
		a.ID, a.DeviceID, string(a.Platform), a.SerialNumber, a.Hostname, a.AgentVersion, string(a.Status),
		a.CertFingerprint, a.CertSerial, nullTS(a.CertNotAfter), a.EnrollmentTokenID, health,
		ts(a.EnrolledAt), nullTS(a.LastSeenAt), nullTS(a.RevokedAt), ts(a.CreatedAt), ts(a.UpdatedAt),
		candidate, claimed, requested, a.TrustSerial,
	}, nil
}

func scanAgent(r rowScanner) (*core.Agent, error) {
	var (
		a                       core.Agent
		platform, status        string
		notAfter, seen, revoked sql.NullTime
		health                  sql.NullString
		candidate, claimed      string
		requested               sql.NullTime
	)
	if err := r.Scan(&a.ID, &a.DeviceID, &platform, &a.SerialNumber, &a.Hostname, &a.AgentVersion, &status,
		&a.CertFingerprint, &a.CertSerial, &notAfter, &a.EnrollmentTokenID, &health,
		&a.EnrolledAt, &seen, &revoked, &a.CreatedAt, &a.UpdatedAt,
		&candidate, &claimed, &requested, &a.TrustSerial); err != nil {
		return nil, err
	}
	if requested.Valid {
		a.PendingLink = &core.AgentPendingLink{CandidateDeviceID: candidate, ClaimedSerial: claimed, RequestedAt: requested.Time.UTC()}
	}
	a.Platform, a.Status = core.Platform(platform), core.AgentStatus(status)
	a.CertNotAfter, a.LastSeenAt, a.RevokedAt = timePtr(notAfter), timePtr(seen), timePtr(revoked)
	a.EnrolledAt, a.CreatedAt, a.UpdatedAt = a.EnrolledAt.UTC(), a.CreatedAt.UTC(), a.UpdatedAt.UTC()
	if err := decodeJSON(health, &a.Health); err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) CreateAgent(ctx context.Context, a *core.Agent) error {
	args, err := agentArgs(a)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertAgent, args...)
	return mapErr(err, "create agent")
}

func (s *Store) GetAgent(ctx context.Context, id string) (*core.Agent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, sqlSelectAgent+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get agent")
	}
	return a, nil
}

func (s *Store) GetAgentByCertFingerprint(ctx context.Context, fingerprint string) (*core.Agent, error) {
	if fingerprint == "" {
		return nil, notFound("get agent by fingerprint: empty fingerprint")
	}
	a, err := scanAgent(s.db.QueryRowContext(ctx, sqlSelectAgent+" WHERE cert_fingerprint = $1", fingerprint))
	if err != nil {
		return nil, mapErr(err, "get agent by fingerprint")
	}
	return a, nil
}

func (s *Store) UpdateAgent(ctx context.Context, a *core.Agent) error {
	args, err := agentArgs(a)
	if err != nil {
		return err
	}
	// Drop created_at (immutable); updated_at and the link columns become
	// $16..$19.
	args = append(args[:15:15], args[16:]...)
	return s.execOne(ctx, "update agent", sqlUpdateAgent, args...)
}

func (s *Store) TouchAgent(ctx context.Context, id string, at time.Time) error {
	return s.execOne(ctx, "touch agent", "UPDATE agents SET last_seen_at = $2 WHERE id = $1", id, ts(at))
}

func (s *Store) ListAgents(ctx context.Context, f core.AgentFilter) ([]core.Agent, error) {
	var w where
	if f.Platform != "" {
		w.add("platform = ?", string(f.Platform))
	}
	if f.Status != "" {
		w.add("status = ?", string(f.Status))
	}
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	if f.PendingLink {
		w.add("link_requested_at IS NOT NULL")
	}
	if f.Search != "" {
		w.add(ciContains("hostname", "serial_number", "id"), ciArgs(f.Search, 3)...)
	}
	q := sqlSelectAgent + w.sql() + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.query(ctx, "list agents", q, w.args...)
	if err != nil {
		return nil, err
	}
	return scanAll(rows, "list agents", scanAgent)
}

func (s *Store) DeleteAgent(ctx context.Context, id string) error {
	return s.execOne(ctx, "delete agent", "DELETE FROM agents WHERE id = $1", id)
}

// --- External source records and sync state ----------------------------------------------

var sourceRecordCols = []string{"source", "source_id", "serial_key", "data"}

// sourceRecordBatch rows per multi-row INSERT (4 parameters each).
const sourceRecordBatch = 200

func (s *Store) ReplaceSourceRecords(ctx context.Context, source core.SourceKind, records []core.SourceRecord) error {
	if !source.External() {
		return invalid("source %q is not an external source", source)
	}
	args := make([]any, 0, 4*len(records))
	seen := make(map[string]bool, len(records))
	for i := range records {
		r := records[i] // shallow copy: only Raw is replaced
		if r.Source != source {
			return invalid("record %q has source %q, want %q", r.SourceID, r.Source, source)
		}
		if seen[r.SourceID] {
			return invalid("duplicate source id %q", r.SourceID)
		}
		seen[r.SourceID] = true
		if len(r.Raw) > maxRawBytes {
			r.Raw = nil
		}
		data, err := jsonText("source record", &r)
		if err != nil {
			return err
		}
		args = append(args, string(source), r.SourceID, core.NormalizeSerial(r.SerialNumber), data)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mapErr(err, "replace source records")
	}
	defer tx.Rollback()
	// Under READ COMMITTED two concurrent replaces would each delete only
	// the committed rows and then insert both snapshots (or hit the primary
	// key). SHARE ROW EXCLUSIVE serializes writers (it conflicts with
	// itself and with the ROW EXCLUSIVE lock of DELETE/INSERT) while plain
	// SELECTs keep reading the last committed snapshot.
	if _, err := tx.ExecContext(ctx, "LOCK TABLE source_records IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return mapErr(err, "replace source records")
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM source_records WHERE source = $1", string(source)); err != nil {
		return mapErr(err, "replace source records")
	}
	for lo := 0; lo < len(records); lo += sourceRecordBatch {
		hi := min(lo+sourceRecordBatch, len(records))
		var q strings.Builder
		q.WriteString("INSERT INTO source_records (" + cols(sourceRecordCols) + ") VALUES ")
		for i := lo; i < hi; i++ {
			if i > lo {
				q.WriteString(", ")
			}
			n := (i-lo)*4 + 1
			fmt.Fprintf(&q, "($%d, $%d, $%d, $%d::text::jsonb)", n, n+1, n+2, n+3)
		}
		if _, err := tx.ExecContext(ctx, q.String(), args[lo*4:hi*4]...); err != nil {
			return mapErr(err, "replace source records")
		}
	}
	return mapErr(tx.Commit(), "replace source records")
}

// CountSourceRecords implements core.SourceRecordCounter.
func (s *Store) CountSourceRecords(ctx context.Context, source core.SourceKind) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM source_records WHERE source = $1", string(source)).Scan(&n)
	return n, mapErr(err, "count source records")
}

func (s *Store) ListSourceRecords(ctx context.Context, source core.SourceKind) ([]core.SourceRecord, error) {
	var w where
	if source != "" {
		w.add("source = ?", string(source))
	}
	rows, err := s.query(ctx, "list source records",
		`SELECT source, source_id, data::text FROM source_records`+w.sql()+
			` ORDER BY source COLLATE "C" ASC, source_id COLLATE "C" ASC`, w.args...)
	if err != nil {
		return nil, err
	}
	out, err := scanAll(rows, "list source records", func(r rowScanner) (*core.SourceRecord, error) {
		var (
			rec     core.SourceRecord
			src, id string
			data    sql.NullString
		)
		if err := r.Scan(&src, &id, &data); err != nil {
			return nil, err
		}
		if err := decodeJSON(data, &rec); err != nil {
			return nil, err
		}
		rec.Source, rec.SourceID = core.SourceKind(src), id
		return &rec, nil
	})
	if out == nil && err == nil {
		out = []core.SourceRecord{}
	}
	return out, err
}

func (s *Store) GetSourceState(ctx context.Context, source core.SourceKind) (*core.SourceState, error) {
	var (
		st     core.SourceState
		src    string
		status sql.NullString
	)
	err := s.db.QueryRowContext(ctx,
		"SELECT source, status::text, connector_state, updated_at FROM source_states WHERE source = $1", string(source)).
		Scan(&src, &status, &st.ConnectorState, &st.UpdatedAt)
	if err != nil {
		return nil, mapErr(err, "get source state")
	}
	st.Source = core.SourceKind(src)
	st.UpdatedAt = st.UpdatedAt.UTC()
	if err := decodeJSON(status, &st.Status); err != nil {
		return nil, mapErr(err, "get source state")
	}
	return &st, nil
}

func (s *Store) PutSourceState(ctx context.Context, st *core.SourceState) error {
	if !st.Source.Valid() {
		return invalid("source %q", st.Source)
	}
	status, err := jsonText("source status", st.Status)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO source_states (source, status, connector_state, updated_at)
VALUES ($1, $2::text::jsonb, $3, $4)
ON CONFLICT (source) DO UPDATE SET status = EXCLUDED.status, connector_state = EXCLUDED.connector_state, updated_at = EXCLUDED.updated_at`,
		string(st.Source), status, nullBytes(st.ConnectorState), ts(st.UpdatedAt))
	return mapErr(err, "put source state")
}

// --- Public feeds ------------------------------------------------------------------------------

func validFeedKind(k core.FeedKind) bool {
	for _, f := range append(append([]core.FeedKind{}, core.FeedKinds...), core.IntelFeedKinds...) {
		if f == k {
			return true
		}
	}
	return false
}

func (s *Store) GetFeedState(ctx context.Context, kind core.FeedKind) (*core.FeedState, error) {
	var (
		st         core.FeedState
		k          string
		fetched    sql.NullTime
		capability sql.NullString
		data       sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `SELECT kind, etag, last_modified, fetched_at, capability::text, data::text, updated_at
FROM feed_states WHERE kind = $1`, string(kind)).
		Scan(&k, &st.ETag, &st.LastModified, &fetched, &capability, &data, &st.UpdatedAt)
	if err != nil {
		return nil, mapErr(err, "get feed state")
	}
	st.Kind = core.FeedKind(k)
	st.FetchedAt = timePtr(fetched)
	st.UpdatedAt = st.UpdatedAt.UTC()
	if err := decodeJSON(capability, &st.Capability); err != nil {
		return nil, mapErr(err, "get feed state")
	}
	if data.Valid {
		st.Data = json.RawMessage(data.String)
	}
	return &st, nil
}

func (s *Store) PutFeedState(ctx context.Context, st *core.FeedState) error {
	if !validFeedKind(st.Kind) {
		return invalid("feed kind %q", st.Kind)
	}
	capability, err := jsonText("feed capability", st.Capability)
	if err != nil {
		return err
	}
	var data any
	if len(st.Data) > 0 {
		d, err := rawJSONText("feed data", st.Data)
		if err != nil {
			return err
		}
		data = d
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO feed_states (kind, etag, last_modified, fetched_at, capability, data, updated_at)
VALUES ($1, $2, $3, $4, $5::text::jsonb, $6::text::jsonb, $7)
ON CONFLICT (kind) DO UPDATE SET etag = EXCLUDED.etag, last_modified = EXCLUDED.last_modified,
fetched_at = EXCLUDED.fetched_at, capability = EXCLUDED.capability, data = EXCLUDED.data, updated_at = EXCLUDED.updated_at`,
		string(st.Kind), st.ETag, st.LastModified, nullTS(st.FetchedAt), capability, data, ts(st.UpdatedAt))
	return mapErr(err, "put feed state")
}

// --- Patch catalog ---------------------------------------------------------------------------------

var catalogCols = []string{
	"id", "identity", "platform", "name", "identifier", "approved_version", "severity", "source",
	"created_at", "updated_at",
}

var (
	sqlInsertCatalog = insertSQL("catalog_entries", catalogCols)
	sqlSelectCatalog = "SELECT " + selectList(catalogCols) + " FROM catalog_entries"
)

func scanCatalogEntry(r rowScanner) (*core.CatalogEntry, error) {
	var (
		e        core.CatalogEntry
		platform string
	)
	if err := r.Scan(&e.ID, &e.Identity, &platform, &e.Name, &e.Identifier, &e.ApprovedVersion, &e.Severity,
		&e.Source, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	e.Platform = core.Platform(platform)
	e.CreatedAt, e.UpdatedAt = e.CreatedAt.UTC(), e.UpdatedAt.UTC()
	return &e, nil
}

func (s *Store) CreateCatalogEntry(ctx context.Context, e *core.CatalogEntry) error {
	_, err := s.db.ExecContext(ctx, sqlInsertCatalog,
		e.ID, e.Identity, string(e.Platform), e.Name, e.Identifier, e.ApprovedVersion, e.Severity, e.Source,
		ts(e.CreatedAt), ts(e.UpdatedAt))
	return mapErr(err, "create catalog entry")
}

func (s *Store) GetCatalogEntry(ctx context.Context, id string) (*core.CatalogEntry, error) {
	e, err := scanCatalogEntry(s.db.QueryRowContext(ctx, sqlSelectCatalog+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get catalog entry")
	}
	return e, nil
}

func (s *Store) GetCatalogEntryByIdentity(ctx context.Context, identity string) (*core.CatalogEntry, error) {
	e, err := scanCatalogEntry(s.db.QueryRowContext(ctx, sqlSelectCatalog+" WHERE identity = $1", identity))
	if err != nil {
		return nil, mapErr(err, "get catalog entry by identity")
	}
	return e, nil
}

func (s *Store) UpdateCatalogEntry(ctx context.Context, e *core.CatalogEntry) error {
	return s.execOne(ctx, "update catalog entry", `UPDATE catalog_entries SET identity = $2, platform = $3, name = $4,
identifier = $5, approved_version = $6, severity = $7, source = $8, updated_at = $9 WHERE id = $1`,
		e.ID, e.Identity, string(e.Platform), e.Name, e.Identifier, e.ApprovedVersion, e.Severity, e.Source, ts(e.UpdatedAt))
}

func (s *Store) DeleteCatalogEntry(ctx context.Context, id string) error {
	return s.execOne(ctx, "delete catalog entry", "DELETE FROM catalog_entries WHERE id = $1", id)
}

// ListCatalogEntries sorts in Go (strings.ToLower, then ID) so the
// case-insensitive order is identical to the memory store whatever the
// database collation.
func (s *Store) ListCatalogEntries(ctx context.Context) ([]core.CatalogEntry, error) {
	rows, err := s.query(ctx, "list catalog entries", sqlSelectCatalog)
	if err != nil {
		return nil, err
	}
	out, err := scanAll(rows, "list catalog entries", scanCatalogEntry)
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	if out == nil {
		out = []core.CatalogEntry{}
	}
	return out, nil
}

// --- Remediation drafts ----------------------------------------------------------------------------------

var remediationCols = []string{
	"id", "device_id", "catalog_id", "software_name", "installed_version", "target_version",
	"type", "status", "execution_mode", "created_by", "created_at",
}

var (
	sqlInsertRemediation = insertSQL("remediations", remediationCols)
	sqlSelectRemediation = "SELECT " + selectList(remediationCols) + " FROM remediations"
)

func scanRemediation(r rowScanner) (*core.Remediation, error) {
	var x core.Remediation
	if err := r.Scan(&x.ID, &x.DeviceID, &x.CatalogID, &x.SoftwareName, &x.InstalledVersion, &x.TargetVersion,
		&x.Type, &x.Status, &x.ExecutionMode, &x.CreatedBy, &x.CreatedAt); err != nil {
		return nil, err
	}
	x.CreatedAt = x.CreatedAt.UTC()
	return &x, nil
}

func (s *Store) CreateRemediation(ctx context.Context, r *core.Remediation) error {
	_, err := s.db.ExecContext(ctx, sqlInsertRemediation,
		r.ID, r.DeviceID, r.CatalogID, r.SoftwareName, r.InstalledVersion, r.TargetVersion,
		r.Type, r.Status, r.ExecutionMode, r.CreatedBy, ts(r.CreatedAt))
	return mapErr(err, "create remediation")
}

func (s *Store) ListRemediations(ctx context.Context, f core.RemediationFilter) ([]core.Remediation, error) {
	var w where
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	q := sqlSelectRemediation + w.sql() + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.query(ctx, "list remediations", q, w.args...)
	if err != nil {
		return nil, err
	}
	return scanAll(rows, "list remediations", scanRemediation)
}

// --- Update plans ---------------------------------------------------------------------------------------------

var updatePlanCols = []string{
	"id", "name", "app", "platform", "target_version", "owner", "notes", "status", "rings",
	"created_at", "updated_at",
}

var (
	sqlInsertUpdatePlan = insertSQL("update_plans", updatePlanCols, "rings")
	sqlSelectUpdatePlan = "SELECT " + selectList(updatePlanCols, "rings") + " FROM update_plans"
)

func scanUpdatePlan(r rowScanner) (*core.UpdatePlan, error) {
	var (
		p     core.UpdatePlan
		rings sql.NullString
	)
	if err := r.Scan(&p.ID, &p.Name, &p.App, &p.Platform, &p.TargetVersion, &p.Owner, &p.Notes, &p.Status, &rings,
		&p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	p.CreatedAt, p.UpdatedAt = p.CreatedAt.UTC(), p.UpdatedAt.UTC()
	if err := decodeJSON(rings, &p.Rings); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) CreateUpdatePlan(ctx context.Context, p *core.UpdatePlan) error {
	rings, err := jsonText("update plan rings", p.Rings)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertUpdatePlan,
		p.ID, p.Name, p.App, p.Platform, p.TargetVersion, p.Owner, p.Notes, p.Status, rings,
		ts(p.CreatedAt), ts(p.UpdatedAt))
	return mapErr(err, "create update plan")
}

func (s *Store) GetUpdatePlan(ctx context.Context, id string) (*core.UpdatePlan, error) {
	p, err := scanUpdatePlan(s.db.QueryRowContext(ctx, sqlSelectUpdatePlan+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get update plan")
	}
	return p, nil
}

func (s *Store) UpdateUpdatePlan(ctx context.Context, p *core.UpdatePlan) error {
	rings, err := jsonText("update plan rings", p.Rings)
	if err != nil {
		return err
	}
	return s.execOne(ctx, "update update plan", `UPDATE update_plans SET name = $2, app = $3, platform = $4,
target_version = $5, owner = $6, notes = $7, status = $8, rings = $9::text::jsonb, updated_at = $10 WHERE id = $1`,
		p.ID, p.Name, p.App, p.Platform, p.TargetVersion, p.Owner, p.Notes, p.Status, rings, ts(p.UpdatedAt))
}

func (s *Store) DeleteUpdatePlan(ctx context.Context, id string) error {
	return s.execOne(ctx, "delete update plan", "DELETE FROM update_plans WHERE id = $1", id)
}

func (s *Store) ListUpdatePlans(ctx context.Context) ([]core.UpdatePlan, error) {
	rows, err := s.query(ctx, "list update plans", sqlSelectUpdatePlan+` ORDER BY created_at ASC, id COLLATE "C" ASC`)
	if err != nil {
		return nil, err
	}
	out, err := scanAll(rows, "list update plans", scanUpdatePlan)
	if out == nil && err == nil {
		out = []core.UpdatePlan{}
	}
	return out, err
}

// --- Agent notifications ---------------------------------------------------------------------------------------

// The columns are authoritative for the fields they hold; data holds the
// full AgentNotification as created (its Status/Action/DeliveredAt/
// AcknowledgedAt are overwritten from the columns on read).
var notificationCols = []string{
	"id", "device_id", "status", "action", "created_at", "delivered_at", "acknowledged_at", "data",
}

var (
	sqlInsertNotification = insertSQL("agent_notifications", notificationCols, "data")
	sqlSelectNotification = "SELECT " + selectList(notificationCols, "data") + " FROM agent_notifications"
)

func scanNotification(r rowScanner) (*core.AgentNotification, error) {
	var (
		n                core.AgentNotification
		id, dev, st, act string
		created          time.Time
		delivered, acked sql.NullTime
		data             sql.NullString
	)
	if err := r.Scan(&id, &dev, &st, &act, &created, &delivered, &acked, &data); err != nil {
		return nil, err
	}
	if err := decodeJSON(data, &n); err != nil {
		return nil, err
	}
	n.ID, n.DeviceID, n.Status, n.Action = id, dev, st, act
	n.CreatedAt = created.UTC()
	n.DeliveredAt, n.AcknowledgedAt = timePtr(delivered), timePtr(acked)
	return &n, nil
}

func (s *Store) CreateNotification(ctx context.Context, n *core.AgentNotification) error {
	data, err := jsonText("notification", n)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, sqlInsertNotification,
		n.ID, n.DeviceID, n.Status, n.Action, ts(n.CreatedAt), nullTS(n.DeliveredAt), nullTS(n.AcknowledgedAt), data)
	return mapErr(err, "create notification")
}

func (s *Store) GetNotification(ctx context.Context, id string) (*core.AgentNotification, error) {
	n, err := scanNotification(s.db.QueryRowContext(ctx, sqlSelectNotification+" WHERE id = $1", id))
	if err != nil {
		return nil, mapErr(err, "get notification")
	}
	return n, nil
}

func (s *Store) UpdateNotification(ctx context.Context, n *core.AgentNotification) error {
	return s.execOne(ctx, "update notification",
		"UPDATE agent_notifications SET status = $2, action = $3, delivered_at = $4, acknowledged_at = $5 WHERE id = $1",
		n.ID, n.Status, n.Action, nullTS(n.DeliveredAt), nullTS(n.AcknowledgedAt))
}

func (s *Store) ListNotifications(ctx context.Context, f core.NotificationFilter) ([]core.AgentNotification, error) {
	var w where
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	if len(f.Statuses) > 0 {
		ph := make([]string, len(f.Statuses))
		args := make([]any, len(f.Statuses))
		for i, st := range f.Statuses {
			ph[i], args[i] = "?", st
		}
		w.add("status IN ("+strings.Join(ph, ", ")+")", args...)
	}
	q := sqlSelectNotification + w.sql() + ` ORDER BY created_at DESC, id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.query(ctx, "list notifications", q, w.args...)
	if err != nil {
		return nil, err
	}
	return scanAll(rows, "list notifications", scanNotification)
}

var notificationActionCols = []string{
	"action_id", "notification_id", "device_id", "agent_id", "platform", "action", "mode", "received_at",
}

var (
	sqlInsertNotificationAction = insertSQL("notification_actions", notificationActionCols)
	sqlSelectNotificationAction = "SELECT " + selectList(notificationActionCols) + " FROM notification_actions"
)

func scanNotificationAction(r rowScanner) (*core.NotificationAction, error) {
	var (
		a        core.NotificationAction
		platform string
	)
	if err := r.Scan(&a.ActionID, &a.NotificationID, &a.DeviceID, &a.AgentID, &platform, &a.Action, &a.Mode,
		&a.ReceivedAt); err != nil {
		return nil, err
	}
	a.Platform = core.Platform(platform)
	a.ReceivedAt = a.ReceivedAt.UTC()
	return &a, nil
}

func (s *Store) AddNotificationAction(ctx context.Context, a *core.NotificationAction) error {
	_, err := s.db.ExecContext(ctx, sqlInsertNotificationAction,
		a.ActionID, a.NotificationID, a.DeviceID, a.AgentID, string(a.Platform), a.Action, a.Mode, ts(a.ReceivedAt))
	return mapErr(err, "add notification action")
}

func (s *Store) GetNotificationAction(ctx context.Context, actionID string) (*core.NotificationAction, error) {
	a, err := scanNotificationAction(s.db.QueryRowContext(ctx, sqlSelectNotificationAction+" WHERE action_id = $1", actionID))
	if err != nil {
		return nil, mapErr(err, "get notification action")
	}
	return a, nil
}

func (s *Store) ListNotificationActions(ctx context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error) {
	var w where
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	if f.NotificationID != "" {
		w.add("notification_id = ?", f.NotificationID)
	}
	q := sqlSelectNotificationAction + w.sql() + ` ORDER BY received_at DESC, action_id COLLATE "C" ASC` + w.page(f.Page)
	rows, err := s.query(ctx, "list notification actions", q, w.args...)
	if err != nil {
		return nil, err
	}
	return scanAll(rows, "list notification actions", scanNotificationAction)
}

// --- Settings ------------------------------------------------------------------------------------------------------

var settingCols = []string{"key", "value", "updated_at"}

func (s *Store) GetSetting(ctx context.Context, key string) ([]byte, error) {
	var v string
	if err := s.db.QueryRowContext(ctx, "SELECT value::text FROM settings WHERE key = $1", key).Scan(&v); err != nil {
		return nil, mapErr(err, "get setting")
	}
	return []byte(v), nil
}

func (s *Store) PutSetting(ctx context.Context, key string, value []byte, at time.Time) error {
	if key == "" {
		return invalid("empty setting key")
	}
	v, err := rawJSONText("setting "+key, value)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2::text::jsonb, $3)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`, key, v, ts(at))
	return mapErr(err, "put setting")
}

// --- Daily metric series ----------------------------------------------------------------------------------------------

var metricPointCols = []string{"series", "day", "value"}

func validDate(d string) bool {
	if len(d) != len("2006-01-02") {
		return false
	}
	_, err := time.Parse("2006-01-02", d)
	return err == nil
}

func (s *Store) PutMetricPoint(ctx context.Context, p core.MetricPoint) error {
	if p.Series == "" {
		return invalid("empty metric series")
	}
	if !validDate(p.Date) {
		return invalid("metric date %q is not YYYY-MM-DD", p.Date)
	}
	v, err := rawJSONText("metric value", p.Value)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO metric_points (series, day, value) VALUES ($1, $2, $3::text::jsonb)
ON CONFLICT (series, day) DO UPDATE SET value = EXCLUDED.value`, p.Series, p.Date, v)
	return mapErr(err, "put metric point")
}

func (s *Store) ListMetricPoints(ctx context.Context, series, since string) ([]core.MetricPoint, error) {
	var w where
	w.add("series = ?", series)
	if since != "" {
		w.add(`day COLLATE "C" >= ?`, since)
	}
	rows, err := s.query(ctx, "list metric points",
		"SELECT series, day, value::text FROM metric_points"+w.sql()+` ORDER BY day COLLATE "C" ASC`, w.args...)
	if err != nil {
		return nil, err
	}
	out, err := scanAll(rows, "list metric points", func(r rowScanner) (*core.MetricPoint, error) {
		var (
			p core.MetricPoint
			v string
		)
		if err := r.Scan(&p.Series, &p.Date, &v); err != nil {
			return nil, err
		}
		p.Value = json.RawMessage(v)
		return &p, nil
	})
	if out == nil && err == nil {
		out = []core.MetricPoint{}
	}
	return out, err
}

func (s *Store) PruneMetricPoints(ctx context.Context, series string, keep int) error {
	if keep < 0 {
		return invalid("prune metric points: keep %d < 0", keep)
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM metric_points WHERE series = $1 AND day NOT IN (
SELECT day FROM metric_points WHERE series = $1 ORDER BY day COLLATE "C" DESC LIMIT $2)`, series, keep)
	return mapErr(err, "prune metric points")
}

func (s *Store) DeleteMetricSeries(ctx context.Context, series string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM metric_points WHERE series = $1", series)
	return mapErr(err, "delete metric series")
}
