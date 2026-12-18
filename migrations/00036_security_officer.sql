-- +goose Up
-- Security officer (spec §5.9): a person who may look up fetch records with
-- fetch_records = investigate, independent of the role. People only.
ALTER TABLE users ADD COLUMN security_officer BOOLEAN NOT NULL DEFAULT false
    CHECK (NOT security_officer OR kind = 'human');

-- +goose Down
ALTER TABLE users DROP COLUMN security_officer;
