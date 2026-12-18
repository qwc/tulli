-- +goose Up
-- Whose package a CVE is in (spec §8.10): the mirrored project itself (own),
-- a dependency it names (direct), one pulled in by those (indirect), or one
-- the lockfile cannot place (unknown). NULL = scanned before §8.10; the
-- backfill rescans such repos once, and a finished deep scan settles what it
-- did not find again to unknown.
ALTER TABLE components ADD COLUMN scope TEXT
    CHECK (scope IN ('own', 'direct', 'indirect', 'unknown'));

-- +goose Down
ALTER TABLE components DROP COLUMN scope;
