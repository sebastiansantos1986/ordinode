-- Read-only API tokens act as viewers (reporting tools such as Power BI).
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS read_only BOOLEAN NOT NULL DEFAULT false;
