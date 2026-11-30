-- 0005_agent_links_c_lower.sql
--  * pending agent-to-device links move from the settings document
--    'agent.pending_links' onto the agents row (core.Agent.PendingLink):
--    a link is pending iff link_requested_at IS NOT NULL. Rows of the old
--    document are copied for agents that still exist, then the document
--    is deleted;
--  * case-insensitive unique indexes no longer depend on the database
--    locale. lower() follows the column collation, so on an ICU tr-TR
--    database lower('I') is 'ı' and "I"/"i" were distinct. The indexes are
--    rebuilt on lower(x COLLATE "C"), which folds ASCII A-Z only, whatever
--    the locale (the store queries use the same expressions). Same idea as
--    the serial index of 0004.
--    Note: if a tr-TR database already holds two rows that only differ by
--    ASCII I/i case (impossible on other locales), CREATE UNIQUE INDEX
--    fails and the migration rolls back; rename one of them and restart.

ALTER TABLE agents ADD COLUMN link_candidate_device_id TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN link_claimed_serial TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN link_requested_at TIMESTAMPTZ;
CREATE INDEX agents_pending_link_idx ON agents (link_requested_at) WHERE link_requested_at IS NOT NULL;

UPDATE agents a
   SET link_candidate_device_id = COALESCE(l.value ->> 'candidate_device_id', ''),
       link_claimed_serial      = COALESCE(l.value ->> 'claimed_serial', ''),
       link_requested_at        = COALESCE((l.value ->> 'created_at')::timestamptz, a.created_at)
  FROM settings s, jsonb_each(s.value) AS l
 WHERE s.key = 'agent.pending_links'
   AND jsonb_typeof(s.value) = 'object'
   AND a.id = l.key
   AND a.status = 'active';
DELETE FROM settings WHERE key = 'agent.pending_links';

DROP INDEX IF EXISTS devices_windows_identifier_key;
CREATE UNIQUE INDEX devices_windows_identifier_key ON devices (lower(identifier COLLATE "C")) WHERE platform = 'windows';

DROP INDEX IF EXISTS users_username_key;
CREATE UNIQUE INDEX users_username_key ON users (lower(username COLLATE "C"));

DROP INDEX IF EXISTS update_plans_name_key;
CREATE UNIQUE INDEX update_plans_name_key ON update_plans (lower(name COLLATE "C"));
