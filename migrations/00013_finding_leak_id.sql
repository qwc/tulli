-- +goose Up
-- Leak ID (spec §6.6): a keyed hash of the secret, so one secret in many
-- commits and refs is one leak. Never the secret itself.
ALTER TABLE findings ADD COLUMN leak_id TEXT;
CREATE INDEX idx_findings_repo_leak ON findings(repo_id, leak_id) WHERE leak_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS idx_findings_repo_leak;
ALTER TABLE findings DROP COLUMN IF EXISTS leak_id;
