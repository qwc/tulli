-- +goose Up
-- When the "robot token expires soon" notice went out (spec §5.6).
ALTER TABLE tokens ADD COLUMN expiry_notice_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE tokens DROP COLUMN expiry_notice_at;
