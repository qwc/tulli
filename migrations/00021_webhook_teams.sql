-- +goose Up
-- Microsoft Teams as a webhook format (spec §5.2): an Adaptive Card posted to
-- a Teams Workflows URL. That URL carries its own signature, so it is the
-- secret: it lives behind secret_ref, and url stays empty.
ALTER TABLE webhooks DROP CONSTRAINT webhooks_format_check;
ALTER TABLE webhooks ADD CONSTRAINT webhooks_format_check
    CHECK (format IN ('json', 'matrix', 'ntfy', 'teams'));

-- +goose Down
DELETE FROM webhooks WHERE format = 'teams';
ALTER TABLE webhooks DROP CONSTRAINT webhooks_format_check;
ALTER TABLE webhooks ADD CONSTRAINT webhooks_format_check
    CHECK (format IN ('json', 'matrix', 'ntfy'));
