-- +goose Up
-- External identities (docs/prototype-spec-v2.md §5.1): a directory account
-- (LDAP now, OIDC later) maps to a tulli user by the provider's stable subject
-- (AD objectGUID, OpenLDAP entryUUID), never by email, which can change.
CREATE TABLE user_identities (
    provider    TEXT NOT NULL,                 -- 'ldap'
    subject     TEXT NOT NULL,                 -- stable id from the provider
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, subject)
);
CREATE INDEX user_identities_user ON user_identities (user_id);

-- +goose Down
DROP TABLE user_identities;
