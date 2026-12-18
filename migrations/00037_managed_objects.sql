-- +goose Up
-- Objects a tool such as Terraform manages (spec §5.10): read-only in the UI
-- until an admin releases them. One table for every kind: the object tables
-- stay as they are, ids are never reused, and a reset setting or a deleted
-- object takes its row with it.
CREATE TABLE managed_objects (
    kind       TEXT NOT NULL,
    object_key TEXT NOT NULL,          -- the id, or a setting's key
    managed_by TEXT NOT NULL CHECK (managed_by <> ''),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, object_key)
);

-- +goose Down
DROP TABLE managed_objects;
