-- +goose Up
-- Disabled accounts (LDAP sync, admin offboarding). A disabled user keeps
-- their rows (audit trail, tokens, keys) but nothing of theirs authenticates:
-- no sign-in, no session, no token, no SSH key. 'directory' = the LDAP sync
-- found them gone, disabled or outside the allowed group (undone when they
-- reappear); 'admin' = by hand (only an admin undoes it).
ALTER TABLE users ADD COLUMN disabled_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN disabled_reason TEXT
    CHECK (disabled_reason IN ('directory', 'admin'));

-- +goose Down
ALTER TABLE users DROP COLUMN disabled_reason;
ALTER TABLE users DROP COLUMN disabled_at;
