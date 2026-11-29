-- 0002_unenrolling_reenroll.sql
--  * device status 'unenrolling' (admin unenroll waits for the device to
--    acknowledge the Unenroll command or for a timeout);
--  * one-shot admin approval for re-enrolling an enrolled device
--    (core.Device.ReenrollAllowedUntil);
--  * macOS identifiers are unique case-SENSITIVELY (exact, like the lookup);
--    Windows identifiers stay case-insensitive;
--  * index for CommandFilter.ProfileID.

ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_status_check;
ALTER TABLE devices ADD CONSTRAINT devices_status_check
    CHECK (status IN ('pending', 'enrolled', 'unenrolling', 'unenrolled'));

ALTER TABLE devices ADD COLUMN reenroll_allowed_until TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN unenroll_requested_at TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN unenroll_reason TEXT NOT NULL DEFAULT '';

DROP INDEX IF EXISTS devices_platform_identifier_key;
CREATE UNIQUE INDEX devices_macos_identifier_key ON devices (identifier) WHERE platform = 'macos';
CREATE UNIQUE INDEX devices_windows_identifier_key ON devices (lower(identifier)) WHERE platform = 'windows';
CREATE INDEX devices_status_idx ON devices (status) WHERE status = 'unenrolling';

CREATE INDEX commands_device_profile_idx ON commands (device_id, profile_id, seq) WHERE profile_id <> '';
