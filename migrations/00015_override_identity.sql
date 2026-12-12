-- +goose Up
-- Waivers become addressable objects (spec §6.6, #50): one row per repo, scope
-- (ref, NULL = repo-wide) and key. Merge existing duplicates, keeping the newest
-- (its reason and actor), then enforce it.
DELETE FROM overrides o USING overrides n
 WHERE o.repo_id = n.repo_id
   AND COALESCE(o.ref, '') = COALESCE(n.ref, '')
   AND o.fingerprint = n.fingerprint
   AND (o.created_at, o.id) < (n.created_at, n.id);
CREATE UNIQUE INDEX overrides_scope_key ON overrides (repo_id, (COALESCE(ref, '')), fingerprint);

-- +goose Down
DROP INDEX IF EXISTS overrides_scope_key;
