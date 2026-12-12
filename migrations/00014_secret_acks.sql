-- +goose Up
-- Acknowledged secrets (spec §6.6, triage): "confirmed, a real secret". Takes
-- the finding out of the triage queue; changes no verdict. key = 'leak:<id>'
-- or a finding fingerprint, like overrides.fingerprint.
CREATE TABLE secret_acks (
    id         BIGSERIAL PRIMARY KEY,
    repo_id    BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    reason     TEXT NOT NULL,
    actor      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (repo_id, key)
);

-- +goose Down
DROP TABLE IF EXISTS secret_acks;
