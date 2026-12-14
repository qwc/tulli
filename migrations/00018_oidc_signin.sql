-- +goose Up
-- OIDC sign-in (spec §5.4): accounts created or linked through a provider
-- have auth_source 'oidc'; each identity remembers its last successful IdP
-- sign-in (the offboarding window); an admin can mark a local account for
-- conversion to SSO through one provider.
ALTER TABLE users DROP CONSTRAINT users_auth_source_check;
ALTER TABLE users ADD CONSTRAINT users_auth_source_check CHECK (auth_source IN ('local', 'ldap', 'oidc'));

ALTER TABLE user_identities ADD COLUMN last_login_at TIMESTAMPTZ;

CREATE TABLE sso_link_marks (
    user_id      BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    provider_id  BIGINT NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    created_by   BIGINT REFERENCES users(id) ON DELETE SET NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- +goose Down
DROP TABLE IF EXISTS sso_link_marks;
ALTER TABLE user_identities DROP COLUMN IF EXISTS last_login_at;
UPDATE users SET auth_source = 'local' WHERE auth_source = 'oidc';
ALTER TABLE users DROP CONSTRAINT users_auth_source_check;
ALTER TABLE users ADD CONSTRAINT users_auth_source_check CHECK (auth_source IN ('local', 'ldap'));
