-- Agent tokens can let agents be matched to Jamf / Intune / CrowdStrike
-- devices by the serial number they report (fleet rollouts).
ALTER TABLE agent_tokens ADD COLUMN IF NOT EXISTS trust_serial boolean NOT NULL DEFAULT false;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS trust_serial boolean NOT NULL DEFAULT false;
