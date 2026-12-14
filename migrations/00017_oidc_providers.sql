-- +goose Up
-- OIDC / GitHub sign-in providers (spec §5.4). The client secret is never
-- stored, only referenced (secret_ref). Accounts link through
-- user_identities with provider = 'oidc:' || slug, so slug never changes.
CREATE TABLE oidc_providers (
    id                     BIGSERIAL PRIMARY KEY,
    slug                   TEXT NOT NULL UNIQUE,
    name                   TEXT NOT NULL,
    type                   TEXT NOT NULL CHECK (type IN ('oidc', 'entra', 'google', 'github')),
    issuer                 TEXT NOT NULL,
    tenant_id              TEXT NOT NULL DEFAULT '',
    client_id              TEXT NOT NULL,
    secret_ref             TEXT NOT NULL,
    scopes                 TEXT[] NOT NULL DEFAULT '{}',
    groups_claim           TEXT NOT NULL DEFAULT '',
    allowed                TEXT[] NOT NULL DEFAULT '{}',
    role_map               JSONB NOT NULL DEFAULT '{}',
    trusted_email_domains  TEXT[] NOT NULL DEFAULT '{}',
    require_mfa            BOOLEAN NOT NULL DEFAULT FALSE,
    max_signin_age_s       BIGINT NOT NULL DEFAULT 2592000 CHECK (max_signin_age_s >= 0),
    enabled                BOOLEAN NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- +goose Down
DROP TABLE IF EXISTS oidc_providers;
