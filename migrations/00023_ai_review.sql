-- +goose Up
-- AI pre-review of secret findings (spec §6.8, #55).

-- The secret's shape (length, character classes, entropy; JSON), computed
-- at scan time while the secret is in memory. NULL = scanned before this.
ALTER TABLE findings ADD COLUMN shape TEXT;

CREATE TABLE ai_reviewers (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    provider     TEXT NOT NULL CHECK (provider IN ('anthropic','openai')),
    model        TEXT NOT NULL,
    base_url     TEXT NOT NULL DEFAULT '',
    secret_ref   TEXT NOT NULL DEFAULT '',
    prompt       TEXT NOT NULL DEFAULT '',
    daily_budget INTEGER NOT NULL DEFAULT 200 CHECK (daily_budget > 0),
    enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- At most one reviewer is enabled.
CREATE UNIQUE INDEX ai_reviewers_one_enabled ON ai_reviewers ((TRUE)) WHERE enabled;

-- The latest review per finding group (a leak or a fingerprint).
CREATE TABLE ai_reviews (
    id              BIGSERIAL PRIMARY KEY,
    repo_id         BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    key             TEXT NOT NULL,
    reviewer_id     BIGINT REFERENCES ai_reviewers(id) ON DELETE SET NULL,
    reviewer        TEXT NOT NULL DEFAULT '',
    prompt_version  TEXT NOT NULL DEFAULT '',
    state           TEXT NOT NULL CHECK (state IN ('pending','done','failed')),
    suggestion      TEXT CHECK (suggestion IN ('likely_false_positive','likely_real','needs_human')),
    confidence      REAL,
    rationale       TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    queued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ,
    UNIQUE (repo_id, key)
);
CREATE INDEX ai_reviews_due ON ai_reviews (next_attempt_at) WHERE state = 'pending';

-- Every finished review, for the daily budget (a group reviewed again
-- counts again). Pruned after two days.
CREATE TABLE ai_review_runs (
    reviewer_id BIGINT NOT NULL REFERENCES ai_reviewers(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX ai_review_runs_at ON ai_review_runs (reviewer_id, at);

-- +goose Down
DROP TABLE ai_review_runs;
DROP TABLE ai_reviews;
DROP TABLE ai_reviewers;
ALTER TABLE findings DROP COLUMN shape;
