-- 0004_patchops_merge.sql: schema for the features merged from PatchOps
-- (docs/merge-patchops.md). Mirrors core.FleetStore (internal/core/store_fleet.go).
--  * devices: status 'unmanaged' (agent-only device) and a serial lookup
--    index (core.NormalizeSerial without the placeholder/length filter,
--    which the store applies in Go before querying). The expression upper-
--    cases with translate() so it does not depend on the database locale;
--    Go's strings.ToUpper also maps two non-ASCII letters to ASCII
--    (U+0131 -> I, U+017F -> S), so serials with non-ASCII characters get
--    a second partial index, are read as candidates and filtered in Go;
--  * Ordinode Agent: enrollment tokens (separate from MDM tokens) and agent
--    registrations (client certificate fingerprint, last heartbeat);
--  * read-only external sources (Intune / Jamf / CrowdStrike) records and
--    sync state; public feed state (SOFA / MSRC / KEV);
--  * patch catalog, simulation-only remediation drafts, update plans;
--  * end-user notifications (simulation) and recorded user actions;
--  * JSON settings (rules, dashboards, policies) and daily metric series.
-- JSONB columns hold the encoding/json form of the indicated core type.
-- Keep the one-column-per-line format (postgres_test.go parses it).

ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_status_check;
ALTER TABLE devices ADD CONSTRAINT devices_status_check
    CHECK (status IN ('pending', 'enrolled', 'unenrolling', 'unenrolled', 'unmanaged'));
CREATE INDEX devices_serial_key_idx ON devices (platform,
    (regexp_replace(translate(serial_number, 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'), '[^A-Z0-9]', '', 'g')));
CREATE INDEX devices_serial_nonascii_idx ON devices (platform) WHERE serial_number ~ '[^\x01-\x7f]';

CREATE TABLE agent_tokens (
    id           TEXT PRIMARY KEY,
    secret_hash  TEXT NOT NULL UNIQUE,
    description  TEXT NOT NULL DEFAULT '',
    platform     TEXT NOT NULL DEFAULT '',
    device_id    TEXT NOT NULL DEFAULT '',          -- no FK: a revoked/expired token outlives its device
    max_uses     INTEGER NOT NULL DEFAULT 0,
    uses         INTEGER NOT NULL DEFAULT 0,
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX agent_tokens_created_idx ON agent_tokens (created_at DESC, id);

CREATE TABLE agents (
    id                  TEXT PRIMARY KEY,
    device_id           TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    platform            TEXT NOT NULL CHECK (platform IN ('macos', 'windows')),
    serial_number       TEXT NOT NULL DEFAULT '',
    hostname            TEXT NOT NULL DEFAULT '',
    agent_version       TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    cert_fingerprint    TEXT NOT NULL DEFAULT '',
    cert_serial         TEXT NOT NULL DEFAULT '',
    cert_not_after      TIMESTAMPTZ,
    enrollment_token_id TEXT NOT NULL DEFAULT '',
    health              JSONB NOT NULL DEFAULT '{}',  -- core.AgentHealth
    enrolled_at         TIMESTAMPTZ NOT NULL,
    last_seen_at        TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX agents_cert_fingerprint_key ON agents (cert_fingerprint) WHERE cert_fingerprint <> '';
CREATE INDEX agents_device_idx ON agents (device_id);
CREATE INDEX agents_created_idx ON agents (created_at DESC, id);

CREATE TABLE source_records (
    source    TEXT NOT NULL CHECK (source IN ('intune', 'jamf', 'crowdstrike')),
    source_id TEXT NOT NULL,
    serial_key TEXT NOT NULL DEFAULT '',          -- core.NormalizeSerial(serial_number)
    data      JSONB NOT NULL,                      -- core.SourceRecord
    PRIMARY KEY (source, source_id)
);
CREATE INDEX source_records_serial_idx ON source_records (serial_key) WHERE serial_key <> '';

CREATE TABLE source_states (
    source          TEXT PRIMARY KEY CHECK (source IN ('mdm', 'agent', 'intune', 'jamf', 'crowdstrike')),
    status          JSONB NOT NULL,                -- core.SourceStatus
    connector_state BYTEA,
    updated_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE feed_states (
    kind          TEXT PRIMARY KEY CHECK (kind IN ('apple', 'microsoft', 'kev')),
    etag          TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    fetched_at    TIMESTAMPTZ,
    capability    JSONB NOT NULL DEFAULT '{}',    -- core.SourceCapability
    data          JSONB,
    updated_at    TIMESTAMPTZ NOT NULL
);

CREATE TABLE catalog_entries (
    id               TEXT PRIMARY KEY,
    identity         TEXT NOT NULL UNIQUE,
    platform         TEXT NOT NULL CHECK (platform IN ('macos', 'windows')),
    name             TEXT NOT NULL,
    identifier       TEXT NOT NULL,
    approved_version TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    source           TEXT NOT NULL DEFAULT 'administrator_baseline',
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL
);

CREATE TABLE remediations (
    id                TEXT PRIMARY KEY,
    device_id         TEXT NOT NULL,               -- core.FleetDevice.ID (no FK; deleted with the device by the store)
    catalog_id        TEXT NOT NULL,
    software_name     TEXT NOT NULL DEFAULT '',
    installed_version TEXT NOT NULL DEFAULT '',
    target_version    TEXT NOT NULL DEFAULT '',
    type              TEXT NOT NULL,
    status            TEXT NOT NULL,
    execution_mode    TEXT NOT NULL CHECK (execution_mode = 'simulation'),
    created_by        TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL
);
CREATE INDEX remediations_device_idx ON remediations (device_id, created_at DESC);

CREATE TABLE update_plans (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    app            TEXT NOT NULL,
    platform       TEXT NOT NULL DEFAULT '',
    target_version TEXT NOT NULL,
    owner          TEXT NOT NULL DEFAULT '',
    notes          TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL CHECK (status IN ('draft', 'active', 'paused', 'done')),
    rings          JSONB NOT NULL,                 -- []core.PlanRing
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX update_plans_name_key ON update_plans (lower(name));

CREATE TABLE agent_notifications (
    id              TEXT PRIMARY KEY,
    device_id       TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'delivered', 'acknowledged')),
    action          TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL,
    delivered_at    TIMESTAMPTZ,
    acknowledged_at TIMESTAMPTZ,
    data            JSONB NOT NULL                 -- full core.AgentNotification
);
CREATE INDEX agent_notifications_device_idx ON agent_notifications (device_id, status, created_at DESC);

CREATE TABLE notification_actions (
    action_id       TEXT PRIMARY KEY,
    notification_id TEXT NOT NULL,
    device_id       TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    agent_id        TEXT NOT NULL DEFAULT '',
    platform        TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL,
    mode            TEXT NOT NULL CHECK (mode = 'simulation'),
    received_at     TIMESTAMPTZ NOT NULL
);
CREATE INDEX notification_actions_device_idx ON notification_actions (device_id, received_at DESC);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE metric_points (
    series TEXT NOT NULL,
    day    TEXT NOT NULL CHECK (day ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'), -- YYYY-MM-DD (server-local calendar day)
    value  JSONB NOT NULL,
    PRIMARY KEY (series, day)
);
