-- +goose Up
-- What the last own-CVE check of a repo looked at (spec §8.10): per checked
-- ref (the default branch and the latest release tags) and root manifest,
-- the package identity checked, or why none was. Replaced per run. A repo
-- without rows was never checked; a ref with no manifest has one row with
-- manifest '' and a note.
CREATE TABLE own_cve_checks (
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    pos          INT    NOT NULL,            -- display order: default branch, then tags newest first
    ref          TEXT   NOT NULL,
    tip_sha      TEXT   NOT NULL DEFAULT '',
    manifest     TEXT   NOT NULL DEFAULT '',
    purl         TEXT   NOT NULL DEFAULT '', -- '' = not checked (see note)
    version_from TEXT   NOT NULL DEFAULT '' CHECK (version_from IN ('', 'manifest', 'tag')),
    note         TEXT   NOT NULL DEFAULT '',
    checked_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (repo_id, ref, manifest)
);

-- +goose Down
DROP TABLE own_cve_checks;
