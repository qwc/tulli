-- +goose Up
-- Deleting a person leaves a tombstone (spec §5.8): the row stays, because
-- past decisions and events name it, but the account is gone for every
-- lookup. Its email is cleared on delete, so the address is free again.
ALTER TABLE users ADD COLUMN deleted_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE users DROP COLUMN deleted_at;
