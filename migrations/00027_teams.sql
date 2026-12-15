-- +goose Up
-- Per-repo scopes (spec §5.7, #3): teams and repo rules.
CREATE TABLE teams (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- source: 'manual' (added by an admin); later 'ldap' and 'oidc:<slug>'
-- (synced, replaced per source).
CREATE TABLE team_members (
    team_id  BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source   TEXT NOT NULL DEFAULT 'manual',
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, user_id, source)
);
CREATE INDEX team_members_user ON team_members (user_id);

CREATE TABLE repo_rules (
    id         BIGSERIAL PRIMARY KEY,
    team_id    BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    pattern    TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('reviewer', 'watcher')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, pattern)
);

-- +goose Down
DROP TABLE repo_rules;
DROP TABLE team_members;
DROP TABLE teams;
