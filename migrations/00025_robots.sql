-- +goose Up
-- Robot users (spec §5.6, #2).
ALTER TABLE users ADD COLUMN description TEXT NOT NULL DEFAULT '';
-- Rotation: the token that replaced this one (the old one lives on until its
-- shortened expiry), and the lifetime a token was created with.
ALTER TABLE tokens ADD COLUMN rotated_to BIGINT REFERENCES tokens(id) ON DELETE SET NULL;
ALTER TABLE tokens ADD COLUMN lifetime_days INT CHECK (lifetime_days > 0);

-- +goose Down
ALTER TABLE tokens DROP COLUMN lifetime_days;
ALTER TABLE tokens DROP COLUMN rotated_to;
ALTER TABLE users DROP COLUMN description;
