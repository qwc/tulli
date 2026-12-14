-- +goose Up
-- Runtime settings (spec §5.3): the value an admin stored wins over the env
-- value. One row per registry key; unknown keys are refused in code. Never a
-- secret.
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,
    value       JSONB NOT NULL,
    updated_by  TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- +goose Down
DROP TABLE IF EXISTS settings;
