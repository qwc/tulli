-- +goose Up
-- What each fetch took (spec §5.9, #4): one row per repo + fetcher + ref +
-- commit, first/last/count updated on each fetch. The fetcher is the user,
-- or the source IP when anonymous. Personal data: kept for fetch_retention
-- after the last fetch; a user's rows go with the user.
CREATE TABLE fetched_commits (
    id          BIGSERIAL PRIMARY KEY,
    repo_id     BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    user_id     BIGINT REFERENCES users(id) ON DELETE CASCADE,
    source_ip   INET,
    fetcher     TEXT NOT NULL,                  -- 'u:<user id>' or 'ip:<address>'
    ref         TEXT NOT NULL DEFAULT '',       -- '' = the object was asked for itself
    commit_sha  TEXT NOT NULL,
    first_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    count       BIGINT NOT NULL DEFAULT 1,
    CHECK ((user_id IS NULL) <> (source_ip IS NULL)),
    UNIQUE (repo_id, fetcher, ref, commit_sha)
);
CREATE INDEX idx_fetched_commits_repo_commit ON fetched_commits(repo_id, commit_sha);
CREATE INDEX idx_fetched_commits_last ON fetched_commits(last_at);

-- +goose Down
DROP TABLE IF EXISTS fetched_commits;
