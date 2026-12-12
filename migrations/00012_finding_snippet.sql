-- +goose Up
-- Masked snippet around a secret finding (spec §6.6): built at scan time with
-- the secret replaced; the secret itself is never stored.
ALTER TABLE findings ADD COLUMN snippet TEXT;

-- +goose Down
ALTER TABLE findings DROP COLUMN IF EXISTS snippet;
