-- Threat-intel feeds (internal/intel): NIST NVD app CVEs and FIRST EPSS.
ALTER TABLE feed_states DROP CONSTRAINT IF EXISTS feed_states_kind_check;
ALTER TABLE feed_states ADD CONSTRAINT feed_states_kind_check CHECK (kind IN ('apple', 'microsoft', 'kev', 'nvd', 'epss'));
