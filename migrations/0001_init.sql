-- 0001_init.sql: initial schema. Mirrors mdm/internal/core types and Store.
-- IDs are application-generated UUID strings (core.NewID) stored as TEXT.
-- All timestamps are TIMESTAMPTZ (UTC). Nullable timestamps map to *time.Time.
-- JSONB columns hold the JSON encoding (encoding/json, core json tags) of
-- the indicated Go type.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE enrollment_tokens (
    id           TEXT PRIMARY KEY,
    secret_hash  TEXT NOT NULL UNIQUE,
    description  TEXT NOT NULL DEFAULT '',
    platform     TEXT NOT NULL DEFAULT '',          -- '' = any
    max_uses     INTEGER NOT NULL DEFAULT 0,        -- 0 = unlimited
    uses         INTEGER NOT NULL DEFAULT 0,
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE devices (
    id                  TEXT PRIMARY KEY,
    platform            TEXT NOT NULL CHECK (platform IN ('macos', 'windows')),
    status              TEXT NOT NULL CHECK (status IN ('pending', 'enrolled', 'unenrolled')),
    identifier          TEXT NOT NULL,
    serial_number       TEXT NOT NULL DEFAULT '',
    device_name         TEXT NOT NULL DEFAULT '',
    model               TEXT NOT NULL DEFAULT '',
    os_version          TEXT NOT NULL DEFAULT '',
    enrollment_token_id TEXT NOT NULL DEFAULT '',  -- no FK: tokens are informational
    cert_fingerprint    TEXT NOT NULL DEFAULT '',

    -- core.AppleDeviceState (meaningful iff platform = 'macos')
    apple_udid                   TEXT NOT NULL DEFAULT '',
    apple_enrollment_id          TEXT NOT NULL DEFAULT '',
    apple_topic                  TEXT NOT NULL DEFAULT '',
    apple_product_name           TEXT NOT NULL DEFAULT '',
    apple_build_version          TEXT NOT NULL DEFAULT '',
    apple_token                  BYTEA,
    apple_push_magic             TEXT NOT NULL DEFAULT '',
    apple_unlock_token           BYTEA,
    apple_awaiting_configuration BOOLEAN NOT NULL DEFAULT FALSE,
    apple_token_updated_at       TIMESTAMPTZ,

    -- core.WindowsDeviceState (meaningful iff platform = 'windows')
    windows_hw_dev_id       TEXT NOT NULL DEFAULT '',
    windows_enrollment_type TEXT NOT NULL DEFAULT '',
    windows_device_type     TEXT NOT NULL DEFAULT '',
    windows_os_edition      TEXT NOT NULL DEFAULT '',
    windows_enrolled_user   TEXT NOT NULL DEFAULT '',

    enrolled_at  TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL
);
-- Windows identifiers compare case-insensitively; Apple UDIDs are uppercase
-- hex/UUIDs anyway, so a lower() unique index is correct for both.
CREATE UNIQUE INDEX devices_platform_identifier_key ON devices (platform, lower(identifier));
CREATE UNIQUE INDEX devices_cert_fingerprint_key ON devices (cert_fingerprint) WHERE cert_fingerprint <> '';
CREATE INDEX devices_created_at_idx ON devices (created_at DESC, id);

CREATE TABLE enrollments (
    id                  TEXT PRIMARY KEY,
    device_id           TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    platform            TEXT NOT NULL,
    enrollment_token_id TEXT NOT NULL DEFAULT '',
    cert_fingerprint    TEXT NOT NULL DEFAULT '',
    started_at          TIMESTAMPTZ NOT NULL,
    ended_at            TIMESTAMPTZ,
    end_reason          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX enrollments_device_idx ON enrollments (device_id, started_at DESC);

CREATE TABLE certificates (
    serial              TEXT PRIMARY KEY,           -- core.SerialString
    fingerprint         TEXT NOT NULL UNIQUE,       -- core.CertFingerprint
    template            TEXT NOT NULL,
    subject             TEXT NOT NULL DEFAULT '',
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    enrollment_token_id TEXT NOT NULL DEFAULT '',
    device_id           TEXT NOT NULL DEFAULT '',   -- no FK: kept after device deletion
    der                 BYTEA NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX certificates_device_idx ON certificates (device_id, created_at DESC);

CREATE TABLE commands (
    id              TEXT PRIMARY KEY,
    seq             BIGSERIAL NOT NULL UNIQUE,      -- core.Command.Seq
    device_id       TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    platform        TEXT NOT NULL,
    type            TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'sent', 'acknowledged', 'error', 'notnow', 'canceled')),
    profile_id      TEXT NOT NULL DEFAULT '',       -- no FK: profile may be deleted
    apple_payload   BYTEA,
    windows_ops     JSONB,                          -- []core.WindowsOp
    result          BYTEA,
    windows_results JSONB,                          -- []core.WindowsOpResult
    error_message   TEXT NOT NULL DEFAULT '',
    attempts        INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL,
    sent_at         TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ
);
CREATE INDEX commands_device_status_seq_idx ON commands (device_id, status, seq);
CREATE INDEX commands_seq_desc_idx ON commands (seq DESC);

CREATE TABLE profiles (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    platform      TEXT NOT NULL CHECK (platform IN ('macos', 'windows')),
    identifier    TEXT NOT NULL DEFAULT '',
    mobileconfig  BYTEA,
    windows_items JSONB,                            -- []core.ProfileItem
    version       INTEGER NOT NULL DEFAULT 1,
    created_at    TIMESTAMPTZ NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL,
    UNIQUE (platform, name)
);

CREATE TABLE assignments (
    profile_id        TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
    device_id         TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    status            TEXT NOT NULL CHECK (status IN ('pending', 'installed', 'failed')),
    installed_version INTEGER NOT NULL DEFAULT 0,
    last_command_id   TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (profile_id, device_id)
);
CREATE INDEX assignments_device_idx ON assignments (device_id);

CREATE TABLE inventory_snapshots (
    id           TEXT PRIMARY KEY,
    device_id    TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    command_id   TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    collected_at TIMESTAMPTZ NOT NULL,
    data         JSONB NOT NULL                     -- full core.InventorySnapshot JSON
);
CREATE INDEX inventory_device_collected_idx ON inventory_snapshots (device_id, collected_at DESC, id);

CREATE TABLE audit_events (
    id          TEXT PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL,               -- core.AuditEvent.Time
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id   TEXT NOT NULL DEFAULT '',
    details     JSONB                               -- map[string]string
);
CREATE INDEX audit_events_at_idx ON audit_events (at DESC, id);
CREATE INDEX audit_events_target_idx ON audit_events (target_type, target_id, at DESC);

CREATE TABLE api_tokens (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    token_hash   TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL
);
