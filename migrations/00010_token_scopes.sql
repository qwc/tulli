-- +goose Up
-- Scoped tokens (docs/prototype-spec-v2.md §5.1). A token is a machine
-- credential: named per machine, limited to scopes, optionally expiring,
-- revocable by its owner. git = fetch; api:read = read the API; api = the API
-- with the user's full role. Existing tokens keep what they could do (git+api).
ALTER TABLE tokens ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN scopes TEXT[] NOT NULL DEFAULT '{git,api}'
    CHECK (scopes <@ ARRAY['git', 'api:read', 'api']::TEXT[] AND cardinality(scopes) > 0);
ALTER TABLE tokens ADD COLUMN last_used_at TIMESTAMPTZ;
ALTER TABLE tokens ADD COLUMN expires_at TIMESTAMPTZ;
ALTER TABLE tokens ADD COLUMN revoked_at TIMESTAMPTZ;
CREATE INDEX tokens_user ON tokens (user_id);

-- +goose Down
DROP INDEX tokens_user;
ALTER TABLE tokens DROP COLUMN revoked_at;
ALTER TABLE tokens DROP COLUMN expires_at;
ALTER TABLE tokens DROP COLUMN last_used_at;
ALTER TABLE tokens DROP COLUMN scopes;
ALTER TABLE tokens DROP COLUMN name;
