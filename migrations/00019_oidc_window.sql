-- +goose Up
-- The OIDC sign-in window (spec §5.4): an account whose last sign-in through
-- its provider is older than the provider's max_signin_age is disabled with
-- reason 'stale' (its next sign-in enables it again); each identity remembers
-- when the "your access ends soon" mail went out.
ALTER TABLE users DROP CONSTRAINT users_disabled_reason_check;
ALTER TABLE users ADD CONSTRAINT users_disabled_reason_check
    CHECK (disabled_reason IN ('directory', 'admin', 'stale'));

ALTER TABLE user_identities ADD COLUMN window_notice_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE user_identities DROP COLUMN IF EXISTS window_notice_at;
UPDATE users SET disabled_reason = 'admin' WHERE disabled_reason = 'stale';
ALTER TABLE users DROP CONSTRAINT users_disabled_reason_check;
ALTER TABLE users ADD CONSTRAINT users_disabled_reason_check
    CHECK (disabled_reason IN ('directory', 'admin'));
