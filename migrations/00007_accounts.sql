-- +goose Up
-- Accounts & credentials (docs/prototype-spec-v2.md §5.1). People sign in to the
-- web UI with email + password (later LDAP/OIDC); tokens and SSH keys are for
-- git and the API only. users.id stays the key: email is the sign-in name.
--
-- name becomes the optional display name (robots: their name). Its global
-- uniqueness goes (two people may share a name); robot names stay unique.
ALTER TABLE users DROP CONSTRAINT users_name_key;
CREATE UNIQUE INDEX users_robot_name_key ON users (name) WHERE kind = 'robot';

ALTER TABLE users ADD COLUMN email TEXT;                   -- humans; NULL for robots
CREATE UNIQUE INDEX users_email_key ON users (lower(email));
ALTER TABLE users ADD COLUMN password_hash TEXT;           -- argon2id PHC string; NULL = none
ALTER TABLE users ADD COLUMN session_epoch BIGINT NOT NULL DEFAULT 0;  -- bump = sign out everywhere
ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local'
    CHECK (auth_source IN ('local', 'ldap'));

-- One-time set-password links (first password and resets). Stored hashed;
-- issuing a new link for a user deletes that user's unused ones.
CREATE TABLE account_links (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX account_links_user ON account_links (user_id);

-- +goose Down
DROP TABLE account_links;
ALTER TABLE users DROP COLUMN auth_source;
ALTER TABLE users DROP COLUMN session_epoch;
ALTER TABLE users DROP COLUMN password_hash;
DROP INDEX users_email_key;
ALTER TABLE users DROP COLUMN email;
DROP INDEX users_robot_name_key;
ALTER TABLE users ADD CONSTRAINT users_name_key UNIQUE (name);
