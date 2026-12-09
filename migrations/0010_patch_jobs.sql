-- Third-party app patching through the Ordinode Agent
-- (internal/apppatch, docs/plans/app-patching.md). One row per app update
-- on one device; the full core.PatchJob is in data. device_id is NULL for
-- jobs handed to Jamf / Intune for a computer that is not an Ordinode device.
CREATE TABLE patch_jobs (
    id         TEXT PRIMARY KEY,
    device_id  TEXT REFERENCES devices (id) ON DELETE CASCADE,
    agent_id   TEXT NOT NULL DEFAULT '',
    app_id     TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('queued', 'running', 'deferred', 'submitted', 'succeeded', 'failed', 'canceled', 'expired')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    data       JSONB NOT NULL
);
CREATE INDEX patch_jobs_device_idx ON patch_jobs (device_id, status, created_at DESC);
CREATE INDEX patch_jobs_app_idx ON patch_jobs (app_id, created_at DESC);
CREATE INDEX patch_jobs_agent_idx ON patch_jobs (agent_id, status);
