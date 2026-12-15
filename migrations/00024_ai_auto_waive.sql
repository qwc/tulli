-- +goose Up
-- AI auto-waive rules (spec §6.8 stage 2b, #55): opt-in, off by default.

CREATE TABLE ai_waive_rules (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    rule_ids       TEXT[] NOT NULL CHECK (cardinality(rule_ids) > 0),
    path_classes   TEXT[] NOT NULL CHECK (cardinality(path_classes) > 0),
    min_confidence DOUBLE PRECISION NOT NULL DEFAULT 0.95 CHECK (min_confidence >= 0.8 AND min_confidence <= 1),
    daily_limit    INTEGER NOT NULL DEFAULT 20 CHECK (daily_limit > 0),
    enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- One row per finding group the AI waived: the daily limit and the record
-- of what it did. The overrides themselves are ordinary rows in overrides.
CREATE TABLE ai_auto_waivers (
    id             BIGSERIAL PRIMARY KEY,
    rule_id        BIGINT REFERENCES ai_waive_rules(id) ON DELETE SET NULL,
    rule_name      TEXT NOT NULL,
    repo_id        BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    key            TEXT NOT NULL,
    refs           TEXT[] NOT NULL,
    reviewer       TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL,
    rationale      TEXT NOT NULL,
    at             TIMESTAMPTZ NOT NULL
);
CREATE INDEX ai_auto_waivers_rule_at ON ai_auto_waivers (rule_id, at);
CREATE INDEX ai_auto_waivers_repo ON ai_auto_waivers (repo_id, id);

-- An override the AI wrote points at its record; a human waiving the same
-- scope again takes it over (the link is cleared). Display names are free
-- text, so the actor alone does not tell an AI waiver.
ALTER TABLE overrides ADD COLUMN auto_waiver_id BIGINT REFERENCES ai_auto_waivers(id) ON DELETE SET NULL;

-- Keys whose waiver was deleted: the AI never waives them again.
CREATE TABLE ai_waive_blocks (
    repo_id    BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (repo_id, key)
);

-- +goose Down
ALTER TABLE overrides DROP COLUMN auto_waiver_id;
DROP TABLE ai_waive_blocks;
DROP TABLE ai_auto_waivers;
DROP TABLE ai_waive_rules;
