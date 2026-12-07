-- +goose Up
-- Staged refresh, cooldown & promotion (docs/prototype-spec-v2.md §8.9; #12, #22,
-- #26). A refresh fetches upstream into the hidden refs/tulli/incoming/ namespace;
-- every difference to the served refs becomes a ref_updates row. The row is both
-- the promotion queue (STAGED → PROMOTED after the cooldown and clean scans) and
-- the audit trail of what upstream did.
CREATE TABLE ref_updates (
    id            BIGSERIAL PRIMARY KEY,
    repo_id       BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref           TEXT NOT NULL,                -- served name, e.g. refs/tags/v1.2.3
    old_sha       TEXT,                         -- NULL = new ref
    new_sha       TEXT,                         -- NULL = deleted upstream
    kind          TEXT NOT NULL CHECK (kind IN ('CREATE','FAST_FORWARD','FORCE','TAG_MOVE','DELETE')),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    scan_state    TEXT NOT NULL DEFAULT 'PENDING' CHECK (scan_state IN ('PENDING','CLEAN','FINDINGS')),
    state         TEXT NOT NULL DEFAULT 'STAGED'
                  CHECK (state IN ('STAGED','HELD','PROMOTED','SUPERSEDED','REJECTED')),
    -- "Promote now" (§8.9 scheduling): an admin skips the cooldown for this one
    -- update. Scans must still be clean.
    promote_now   BOOLEAN NOT NULL DEFAULT FALSE,
    decided_by    BIGINT REFERENCES users(id) ON DELETE SET NULL,  -- NULL = automatic
    decided_at    TIMESTAMPTZ,
    reason        TEXT
);
-- At most one open (STAGED/HELD) update per ref: a newer one supersedes it.
CREATE UNIQUE INDEX idx_ref_updates_open ON ref_updates(repo_id, ref) WHERE state IN ('STAGED','HELD');
CREATE INDEX idx_ref_updates_repo ON ref_updates(repo_id, id DESC);

-- Refresh scheduling. repos.last_synced (unused until now) records the last
-- successful refresh. refresh_requested_at is the "update now" intent (#22),
-- written by the web API and cleared by the refresher. refresh_cooldown_s
-- overrides the global cooldown for one repo (NULL = default, 0 = promote as
-- soon as scanned).
ALTER TABLE repos ADD COLUMN refresh_requested_at TIMESTAMPTZ;
ALTER TABLE repos ADD COLUMN refresh_cooldown_s   INTEGER CHECK (refresh_cooldown_s >= 0);
-- "Last pulled" per repo, for the refresh age-out (§8.3: repos nobody fetched in
-- 90 days are not refreshed).
CREATE INDEX idx_access_repo_time ON access_events(repo_id, ts DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_access_repo_time;
ALTER TABLE repos DROP COLUMN refresh_cooldown_s;
ALTER TABLE repos DROP COLUMN refresh_requested_at;
DROP TABLE ref_updates;
