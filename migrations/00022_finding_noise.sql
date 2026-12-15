-- +goose Up
-- Why a secret finding got its severity (spec §6.6, #57): NULL = no rule
-- applied (HIGH), 'placeholder:<word>' (LOW) or 'path:<class>' (MEDIUM).
-- Decided at scan time, so a rule change never releases a quarantine.
ALTER TABLE findings ADD COLUMN noise TEXT;

-- +goose Down
ALTER TABLE findings DROP COLUMN noise;
