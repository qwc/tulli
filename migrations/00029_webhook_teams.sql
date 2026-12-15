-- +goose Up
-- Webhook team filter (spec §5.7, PR 4): with teams set, quarantine and
-- triage.pending events go out only for repos one of those teams owns.
ALTER TABLE webhooks ADD COLUMN teams BIGINT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE webhooks DROP COLUMN teams;
