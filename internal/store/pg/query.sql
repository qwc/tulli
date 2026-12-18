-- name: UpsertRepo :one
INSERT INTO repos (upstream_url, mirror_path)
VALUES ($1, $2)
ON CONFLICT (upstream_url) DO UPDATE SET mirror_path = EXCLUDED.mirror_path
RETURNING id;

-- name: InsertAccessEvent :exec
INSERT INTO access_events (repo_id, user_id, source_ip, http_status, bytes)
VALUES ($1, sqlc.narg('user_id'), sqlc.narg('source_ip')::inet, $2, $3);

-- name: DeleteAccessEventsBefore :execrows
-- The retention sweep (spec §5.9): access events older than fetch_retention.
DELETE FROM access_events WHERE ts < $1;

-- name: UpsertFetchedCommits :exec
-- One fetch's commits (spec §5.9): new rows, or last_at/count of known ones.
INSERT INTO fetched_commits (repo_id, user_id, source_ip, fetcher, ref, commit_sha)
SELECT sqlc.arg('repo_id'), sqlc.narg('user_id'), sqlc.narg('source_ip')::inet, sqlc.arg('fetcher'),
       unnest(sqlc.arg('refs')::text[]), unnest(sqlc.arg('commits')::text[])
ON CONFLICT (repo_id, fetcher, ref, commit_sha)
DO UPDATE SET last_at = NOW(), count = fetched_commits.count + 1;

-- name: DeleteFetchedCommitsBefore :execrows
-- The retention sweep (spec §5.9): rows not fetched since.
DELETE FROM fetched_commits WHERE last_at < $1;

-- name: DeleteUserFetchedCommits :exec
-- A deleted person's fetch records go with them (spec §5.9); users are
-- tombstoned, so ON DELETE CASCADE does not fire.
DELETE FROM fetched_commits WHERE user_id = $1;

-- name: FetchedCommitsForRepo :many
SELECT id, repo_id, user_id, source_ip, ref, commit_sha, first_at, last_at, count
FROM fetched_commits WHERE repo_id = $1 ORDER BY id;

-- name: LookupFetchedCommits :many
-- A lookup by repo and/or person (spec §5.9): never without a filter.
SELECT id, repo_id, user_id, source_ip, ref, commit_sha, first_at, last_at, count
FROM fetched_commits
WHERE (sqlc.narg('repo_id')::bigint IS NULL OR repo_id = sqlc.narg('repo_id'))
  AND (sqlc.narg('user_id')::bigint IS NULL OR user_id = sqlc.narg('user_id'))
ORDER BY id;

-- name: ListRepos :many
-- Tombstoned repos (#24, removal requested) are hidden from the list immediately.
SELECT id, upstream_url, mirror_path FROM repos WHERE deleted_at IS NULL ORDER BY id;

-- name: RepoByID :one
SELECT id, upstream_url, mirror_path FROM repos WHERE id = $1;

-- name: LookupRepo :one
-- Hot-path pre-ensure lookup (#24): resolve a repo by URL and its tombstone
-- timestamp, so the gate can go inert (block, do not re-mirror) during removal.
SELECT id, deleted_at FROM repos WHERE upstream_url = $1;

-- name: MarkRepoDeleted :exec
-- Record removal intent (#24). The reconciler prunes + hard-deletes on its sweep.
UPDATE repos SET deleted_at = NOW() WHERE id = $1;

-- name: DeletedRepos :many
-- Tombstoned repos awaiting prune by the reconciler (#24).
SELECT id, upstream_url, mirror_path FROM repos WHERE deleted_at IS NOT NULL ORDER BY id;

-- name: DeleteRepo :exec
-- Finalize removal (#24): hard-delete the row; FK cascade drops all children.
DELETE FROM repos WHERE id = $1;

-- Stage 6a: identity & access (auth.Store).

-- name: InsertUser :one
INSERT INTO users (name, role, kind) VALUES ($1, $2, $3) RETURNING id;

-- name: InsertSSHKey :exec
INSERT INTO ssh_keys (user_id, fingerprint, pubkey) VALUES ($1, $2, $3);

-- name: InsertToken :exec
INSERT INTO tokens (user_id, token_hash) VALUES ($1, $2);

-- name: UserByFingerprint :one
SELECT u.id, u.name, u.email, u.role, u.kind
FROM ssh_keys k JOIN users u ON u.id = k.user_id
WHERE k.fingerprint = $1 AND u.disabled_at IS NULL;

-- name: UserByTokenHash :one
-- Only live tokens: not revoked, not expired, owner not disabled.
SELECT u.id, u.name, u.email, u.role, u.kind, t.id AS token_id, t.scopes
FROM tokens t JOIN users u ON u.id = t.user_id
WHERE t.token_hash = $1 AND u.disabled_at IS NULL
  AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > NOW());

-- name: UserByID :one
SELECT id, name, email, role, kind FROM users WHERE id = $1 AND deleted_at IS NULL;

-- name: ListUsers :many
SELECT id, name, email, role, kind FROM users WHERE deleted_at IS NULL ORDER BY id;

-- Accounts (§5.1).

-- name: InsertAccount :one
INSERT INTO users (name, email, role, kind, auth_source, description)
VALUES ($1, sqlc.narg('email'), $2, $3, $4, $5) RETURNING id;

-- name: AccountByEmail :one
SELECT id, name, email, role, kind, password_hash, session_epoch, auth_source, disabled_reason, security_officer
FROM users WHERE lower(email) = lower($1) AND deleted_at IS NULL;

-- name: AccountByID :one
SELECT id, name, email, role, kind, password_hash, session_epoch, auth_source, disabled_reason, security_officer
FROM users WHERE id = $1 AND deleted_at IS NULL;

-- name: TombstoneUser :execrows
-- Deleting a person (spec §5.8): the row stays for history, everything that
-- signs in goes. Also disabled, so a credential missed below would still be
-- refused.
UPDATE users SET deleted_at = $2, email = NULL, password_hash = NULL,
    session_epoch = session_epoch + 1,
    disabled_at = COALESCE(disabled_at, $2), disabled_reason = COALESCE(disabled_reason, 'admin'),
    security_officer = false
WHERE id = $1 AND kind = 'human' AND deleted_at IS NULL;

-- name: SetSecurityOfficer :execrows
UPDATE users SET security_officer = $2 WHERE id = $1 AND kind = 'human' AND deleted_at IS NULL;

-- name: DeleteUserTokens :exec
DELETE FROM tokens WHERE user_id = $1;

-- name: DeleteUserSSHKeys :exec
DELETE FROM ssh_keys WHERE user_id = $1;

-- name: DeleteUserWebSessions :exec
DELETE FROM web_sessions WHERE user_id = $1;

-- name: DeleteUserRecoveryCodes :exec
DELETE FROM totp_recovery_codes WHERE user_id = $1;

-- name: DeleteUserTOTPRow :exec
DELETE FROM user_totp WHERE user_id = $1;

-- name: DeleteUserIdentities :exec
DELETE FROM user_identities WHERE user_id = $1;

-- name: DeleteUserTeamMemberships :exec
DELETE FROM team_members WHERE user_id = $1;

-- name: DeleteUserSSOMark :exec
DELETE FROM sso_link_marks WHERE user_id = $1;

-- name: DeleteUserAccountLinks :exec
DELETE FROM account_links WHERE user_id = $1;

-- name: SetPasswordHash :exec
-- A new password signs the user out everywhere else.
UPDATE users SET password_hash = $2, session_epoch = session_epoch + 1 WHERE id = $1;

-- name: BumpSessionEpoch :exec
UPDATE users SET session_epoch = session_epoch + 1 WHERE id = $1;

-- name: UpdateUserProfile :exec
UPDATE users SET name = $2, email = sqlc.narg('email'), role = $3 WHERE id = $1;

-- name: DeleteUnusedAccountLinks :exec
DELETE FROM account_links WHERE user_id = $1 AND used_at IS NULL;

-- name: InsertAccountLink :exec
INSERT INTO account_links (user_id, token_hash, expires_at, created_by)
VALUES ($1, $2, $3, sqlc.narg('created_by'));

-- name: AccountLinkUser :one
SELECT user_id FROM account_links
WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2;

-- name: ConsumeAccountLink :one
UPDATE account_links SET used_at = $2
WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2
RETURNING user_id;

-- name: InsertScan :one
INSERT INTO scans (repo_id, scanner, scope_kind, scope_expr, status, finished_at)
VALUES ($1, $2, $3, sqlc.narg('scope_expr'), 'COMPLETE', NOW())
RETURNING id;

-- name: InsertTreeScan :one
-- A deep-lane (TREE) scan of a ref tip: records ref + tip_sha (spec §8.5).
INSERT INTO scans (repo_id, scanner, scope_kind, ref, tip_sha, status, finished_at)
VALUES ($1, $2, 'TREE', sqlc.narg('ref'), $3, 'COMPLETE', NOW())
RETURNING id;

-- name: ReposMissingFullScan :many
-- Live repos the fast lane never fully scanned (#37): no COMPLETE whole-history
-- RANGE scan (scope_expr NULL) by this scanner. A refresh scan of staging refs
-- has a scope_expr and does not count. The first scan is enqueued only once, in
-- memory, so a restart before it finishes would otherwise leave the repo
-- served unscanned.
SELECT r.id, r.upstream_url, r.mirror_path FROM repos r
WHERE r.deleted_at IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM scans s
    WHERE s.repo_id = r.id AND s.scanner = $1 AND s.scope_kind = 'RANGE'
      AND s.scope_expr IS NULL AND s.status = 'COMPLETE')
ORDER BY r.id;

-- name: LatestTreeScanTips :many
-- The tip of each live repo's newest COMPLETE tree scan by this scanner (#37).
SELECT DISTINCT ON (s.repo_id) s.repo_id, COALESCE(s.tip_sha, '')::text AS tip_sha
FROM scans s JOIN repos r ON r.id = s.repo_id
WHERE r.deleted_at IS NULL AND s.scanner = $1 AND s.scope_kind = 'TREE' AND s.status = 'COMPLETE'
ORDER BY s.repo_id, s.id DESC;

-- name: UpsertVulnerability :one
-- Advisory, keyed on OSV identity (source, source_id); idempotent (spec §8.6).
INSERT INTO vulnerabilities (source, source_id, aliases, kind, cvss_vector, severity, summary)
VALUES ($1, $2, $3, $4, sqlc.narg('cvss_vector'), sqlc.narg('severity'), sqlc.narg('summary'))
ON CONFLICT (source, source_id) DO UPDATE
  SET cvss_vector = EXCLUDED.cvss_vector, severity = EXCLUDED.severity, summary = EXCLUDED.summary
RETURNING id;

-- name: UpsertComponent :one
-- SBOM entry for a tip, keyed (repo, tip, purl); immutable per tip (spec §8.5).
-- A rescan sets the scope (§8.10), which classifies rows from before it.
INSERT INTO components (repo_id, ref, tip_sha, purl, scan_id, scope)
VALUES ($1, sqlc.narg('ref'), $2, $3, $4, $5)
ON CONFLICT (repo_id, tip_sha, purl) DO UPDATE SET scan_id = EXCLUDED.scan_id, scope = EXCLUDED.scope
RETURNING id;

-- name: SettleComponentScopes :exec
-- After a deep scan, components it did not classify are unknown (§8.10), so
-- the backfill asks for one rescan per repo only.
UPDATE components SET scope = 'unknown' WHERE repo_id = $1 AND scope IS NULL;

-- name: ReposWithUnscopedComponents :many
-- Live repos with components from before §8.10 (scope NULL): owed one deep scan.
SELECT DISTINCT c.repo_id
FROM components c JOIN repos r ON r.id = c.repo_id
WHERE r.deleted_at IS NULL AND c.scope IS NULL
ORDER BY c.repo_id;

-- name: UpsertVulnMatch :one
-- The component⋈vuln join, keyed (component, vuln); refreshes last_seen.
INSERT INTO vuln_matches (component_id, vuln_id, scan_id, scanner, tool_severity, fixed_version)
VALUES ($1, $2, $3, $4, sqlc.narg('tool_severity'), sqlc.narg('fixed_version'))
ON CONFLICT (component_id, vuln_id) DO UPDATE
  SET last_seen = NOW(), scan_id = EXCLUDED.scan_id, fixed_version = EXCLUDED.fixed_version
RETURNING id;

-- name: OpenTriageIfAbsent :execrows
-- Open a PENDING triage item for a match, once. The NOT EXISTS keeps re-scans
-- from piling up duplicate rows for the same match.
INSERT INTO triage (repo_id, ref, match_id, status)
SELECT $1, sqlc.narg('ref'), $2, 'PENDING'
WHERE NOT EXISTS (SELECT 1 FROM triage WHERE match_id = $2);

-- name: VulnMatchesForRepo :many
-- Read model for the repo detail page: every CVE match with its package, advisory
-- and current triage status/id (spec §8.5, §6d). Newest first.
SELECT COALESCE(tr.id, 0) AS triage_id, c.ref, c.purl, v.source, v.source_id, v.severity, v.summary,
       m.tool_severity, m.fixed_version, COALESCE(tr.status, 'PENDING') AS triage_status,
       COALESCE(c.scope, 'unknown')::text AS scope, m.scanner
FROM vuln_matches m
JOIN components c ON c.id = m.component_id
JOIN vulnerabilities v ON v.id = m.vuln_id
LEFT JOIN triage tr ON tr.match_id = m.id
WHERE c.repo_id = $1
ORDER BY m.last_seen DESC;

-- name: ListPendingTriage :many
-- The triage queue (spec §6d): every PENDING CVE match with enough context to
-- decide and to block.
SELECT tr.id AS triage_id, tr.repo_id, r.mirror_path, tr.ref, c.purl, v.source_id, v.severity,
       COALESCE(c.scope, 'unknown')::text AS scope
FROM triage tr
JOIN vuln_matches m ON m.id = tr.match_id
JOIN components c ON c.id = m.component_id
JOIN vulnerabilities v ON v.id = m.vuln_id
JOIN repos r ON r.id = tr.repo_id
WHERE tr.status = 'PENDING'
ORDER BY tr.id DESC;

-- name: TriageByID :one
-- Authoritative block target for a triage decision (spec §6d).
SELECT tr.repo_id, tr.ref, v.source_id
FROM triage tr
JOIN vuln_matches m ON m.id = tr.match_id
JOIN vulnerabilities v ON v.id = m.vuln_id
WHERE tr.id = $1;

-- name: SetTriageStatus :exec
UPDATE triage SET status = $2, reviewer = $3, note = sqlc.narg('note'), decided_at = NOW()
WHERE id = $1;

-- name: RecipientsForRepo :many
-- Who to notify: the distinct authenticated users who pulled this repo (spec §6d,
-- repo-precise — ref-level pull attribution needs upload-pack want-parsing).
SELECT DISTINCT a.user_id, u.name, u.email
FROM access_events a JOIN users u ON u.id = a.user_id
WHERE a.repo_id = $1 AND a.user_id IS NOT NULL AND u.deleted_at IS NULL;

-- name: NotificationPending :one
-- Whether the newest QUARANTINED verdict for (repo, ref) still waits for its
-- notification: checked before the recipients are worked out (§5.9), which
-- costs git calls.
SELECT EXISTS (
  SELECT 1 FROM (
    SELECT id FROM verdicts
    WHERE repo_id = sqlc.arg('repo_id') AND ref IS NOT DISTINCT FROM sqlc.narg('ref') AND decision = 'QUARANTINED'
    ORDER BY decided_at DESC LIMIT 1
  ) lv
  WHERE NOT EXISTS (SELECT 1 FROM notifications n WHERE n.verdict_id = lv.id)
)::boolean AS pending;

-- name: RecordNotificationForLatestVerdict :one
-- Idempotently record a notification against the latest verdict for (repo, ref):
-- inserts only if no notification exists for that verdict yet, so the reconciler
-- sweep never re-notifies (spec §6d). Returns the new row id (0 rows = already
-- notified).
INSERT INTO notifications (verdict_id, recipients, payload_path)
SELECT lv.id, sqlc.arg('recipients')::bigint[], sqlc.arg('payload_path')
FROM (
  SELECT id FROM verdicts
  WHERE repo_id = sqlc.arg('repo_id') AND ref IS NOT DISTINCT FROM sqlc.narg('ref') AND decision = 'QUARANTINED'
  ORDER BY decided_at DESC LIMIT 1
) lv
WHERE NOT EXISTS (SELECT 1 FROM notifications n WHERE n.verdict_id = lv.id)
RETURNING id;

-- name: InsertFinding :exec
INSERT INTO findings
    (scan_id, repo_id, ref, scanner, severity, rule_id, file_path, line_number, commit_sha, fingerprint, description, snippet, leak_id, noise, shape)
VALUES ($1, $2, $3, $4, $5, sqlc.narg('rule_id'), sqlc.narg('file_path'),
        sqlc.narg('line_number'), sqlc.narg('commit_sha'), sqlc.narg('fingerprint'), sqlc.narg('description'),
        sqlc.narg('snippet'), sqlc.narg('leak_id'), sqlc.narg('noise'), sqlc.narg('shape'));

-- name: DeleteScannerFindings :exec
DELETE FROM findings WHERE repo_id = $1 AND scanner = $2;

-- name: FindingsForRef :many
SELECT scanner, severity, rule_id, file_path, line_number, commit_sha, fingerprint, description, snippet, leak_id, noise, shape
FROM findings WHERE repo_id = $1 AND ref = $2;

-- name: AffectedRefs :many
SELECT DISTINCT ref FROM findings WHERE repo_id = $1 AND ref IS NOT NULL;

-- name: OverriddenFingerprints :many
-- Overrides apply repo-wide (ref IS NULL) or to a specific ref (spec §6.7 scope).
SELECT fingerprint FROM overrides WHERE repo_id = $1 AND (ref IS NULL OR ref = $2);

-- name: OverridesForRepo :many
-- Every recorded waiver for a repo (all refs), with reason + actor, so the UI
-- can annotate findings as waived (#21).
SELECT id, repo_id, ref, fingerprint, reason, actor, created_at, auto_waiver_id FROM overrides WHERE repo_id = $1 ORDER BY id;

-- name: UpsertOverride :one
-- One waiver per repo, scope and key (migration 00015): posting again updates
-- the reason in place and keeps the ID.
INSERT INTO overrides (repo_id, ref, fingerprint, reason, actor)
VALUES ($1, sqlc.narg('ref'), $2, $3, $4)
ON CONFLICT (repo_id, (COALESCE(ref, '')), fingerprint)
DO UPDATE SET reason = EXCLUDED.reason, actor = EXCLUDED.actor, created_at = NOW(), auto_waiver_id = NULL
RETURNING id, repo_id, ref, fingerprint, reason, actor, created_at, auto_waiver_id;

-- name: OverrideByID :one
SELECT id, repo_id, ref, fingerprint, reason, actor, created_at, auto_waiver_id FROM overrides WHERE repo_id = $1 AND id = $2;

-- name: InsertManualBlock :exec
INSERT INTO manual_blocks (repo_id, ref, active, reason, actor)
VALUES ($1, sqlc.narg('ref'), $2, $3, $4);

-- name: ActiveManualBlock :one
-- Latest human block/lift for a (repo, ref); IS NOT DISTINCT FROM matches
-- NULL=NULL so a repo-wide ($2 = NULL) lookup finds the repo-wide row.
SELECT active, reason FROM manual_blocks
WHERE repo_id = $1 AND ref IS NOT DISTINCT FROM sqlc.narg('ref')
ORDER BY created_at DESC LIMIT 1;

-- name: ManualBlockRefs :many
-- Every ref (incl. NULL/repo-wide) that has any manual-block row, so recompute
-- revisits a just-lifted ref to clear its stale verdict.
SELECT DISTINCT ref FROM manual_blocks WHERE repo_id = $1;

-- name: InsertVerdict :exec
INSERT INTO verdicts (repo_id, ref, decision, reason)
VALUES ($1, sqlc.narg('ref'), $2, sqlc.narg('reason'));

-- name: CurrentDecision :one
-- The latest decision for a (repo, ref); IS NOT DISTINCT FROM matches NULL=NULL
-- so a repo-wide ($2 = NULL) lookup finds the repo-wide row.
SELECT decision FROM verdicts
WHERE repo_id = $1 AND ref IS NOT DISTINCT FROM sqlc.narg('ref')
ORDER BY decided_at DESC LIMIT 1;

-- CurrentQuarantines returns the current (most-recent-per-ref) verdicts for a
-- repo that are QUARANTINED — the enforcement inputs for the gate (spec §6.3).
-- A NULL ref is a repo-wide quarantine. The DISTINCT ON picks the latest verdict
-- per ref *before* filtering on decision, so a newer CLEAN correctly clears an
-- older QUARANTINED.
-- name: CurrentQuarantines :many
SELECT ref, reason FROM (
    SELECT DISTINCT ON (repo_id, ref) ref, decision, reason
    FROM verdicts
    WHERE repo_id = $1
    ORDER BY repo_id, ref, decided_at DESC
) cur
WHERE decision = 'QUARANTINED';

-- Staged refresh, cooldown & promotion (spec §8.9; #12, #22, #26).

-- name: RefreshCandidates :many
-- Every live repo with what the refresher needs to decide whether it is due.
SELECT r.id, r.upstream_url, r.mirror_path, r.first_seen, r.last_synced,
       r.refresh_requested_at, r.refresh_cooldown_s,
       (SELECT MAX(a.ts) FROM access_events a WHERE a.repo_id = r.id)::timestamptz AS last_pulled
FROM repos r WHERE r.deleted_at IS NULL ORDER BY r.id;

-- name: MarkRefreshed :exec
-- Record a successful refresh that started at $2. An "update now" request made
-- after the refresh started survives, so it is not silently swallowed.
UPDATE repos SET last_synced = sqlc.arg('started_at'),
    refresh_requested_at = CASE WHEN refresh_requested_at <= sqlc.arg('started_at') THEN NULL
                                ELSE refresh_requested_at END
WHERE id = sqlc.arg('id');

-- name: RequestRefresh :execrows
-- "Update now" (#22): record the intent; the refresher picks it up.
UPDATE repos SET refresh_requested_at = sqlc.arg('at') WHERE id = sqlc.arg('id') AND deleted_at IS NULL;

-- name: SetRepoCooldown :execrows
UPDATE repos SET refresh_cooldown_s = sqlc.narg('seconds') WHERE id = sqlc.arg('id');

-- name: OpenRefUpdateForRef :one
SELECT * FROM ref_updates
WHERE repo_id = $1 AND ref = $2 AND state IN ('STAGED','HELD')
FOR UPDATE;

-- name: LatestClosedRefUpdate :one
SELECT * FROM ref_updates
WHERE repo_id = $1 AND ref = $2 AND state NOT IN ('STAGED','HELD')
ORDER BY id DESC LIMIT 1;

-- name: SupersedeRefUpdate :exec
UPDATE ref_updates SET state = 'SUPERSEDED', decided_at = NOW() WHERE id = $1;

-- name: InsertRefUpdate :one
INSERT INTO ref_updates (repo_id, ref, old_sha, new_sha, kind, scan_state, state, first_seen_at)
VALUES ($1, $2, sqlc.narg('old_sha'), sqlc.narg('new_sha'), $3, $4, $5, sqlc.arg('first_seen_at'))
RETURNING id;

-- name: SupersedeOpenRefUpdatesExcept :execrows
-- Upstream went back to what is served: close open updates for every ref that no
-- longer differs.
UPDATE ref_updates SET state = 'SUPERSEDED', decided_at = NOW()
WHERE repo_id = sqlc.arg('repo_id') AND state IN ('STAGED','HELD')
  AND NOT (ref = ANY(sqlc.arg('keep')::text[]));

-- name: OpenRefUpdates :many
SELECT * FROM ref_updates WHERE repo_id = $1 AND state IN ('STAGED','HELD') ORDER BY ref;

-- name: SetRefUpdateScanState :exec
UPDATE ref_updates SET scan_state = $2 WHERE id = $1;

-- name: ResolveRefUpdate :execrows
-- Close an open update (PROMOTED / REJECTED / SUPERSEDED). An automatic decision
-- (NULL actor/reason) keeps an earlier human's actor and reason, e.g. the
-- reviewer who accepted a held tag move.
UPDATE ref_updates SET state = sqlc.arg('state'), decided_at = NOW(),
    decided_by = COALESCE(sqlc.narg('decided_by'), decided_by),
    reason = COALESCE(sqlc.narg('reason'), reason)
WHERE id = sqlc.arg('id') AND state IN ('STAGED','HELD');

-- name: ApproveRefUpdate :execrows
-- A human releases an open update: a HELD one goes back to STAGED, and
-- promote_now additionally skips the cooldown. Scans must still be clean.
UPDATE ref_updates SET state = 'STAGED', promote_now = promote_now OR sqlc.arg('promote_now'),
    decided_by = sqlc.narg('decided_by'), decided_at = NOW(), reason = sqlc.narg('reason')
WHERE id = sqlc.arg('id') AND state IN ('STAGED','HELD');

-- name: RefUpdateByID :one
SELECT * FROM ref_updates WHERE id = $1;

-- name: ListRefUpdates :many
SELECT * FROM ref_updates WHERE repo_id = $1 ORDER BY id DESC LIMIT $2;

-- name: RepoRefreshInfo :one
SELECT r.id, r.upstream_url, r.mirror_path, r.first_seen, r.last_synced,
       r.refresh_requested_at, r.refresh_cooldown_s,
       (SELECT MAX(a.ts) FROM access_events a WHERE a.repo_id = r.id)::timestamptz AS last_pulled
FROM repos r WHERE r.id = $1 AND r.deleted_at IS NULL;

-- name: ListHeldRefUpdates :many
-- Held updates (moved tags, §8.9 rule 3) across all live repos, for triage.
SELECT u.* FROM ref_updates u JOIN repos r ON r.id = u.repo_id
WHERE u.state = 'HELD' AND r.deleted_at IS NULL ORDER BY u.id;

-- External identities (§5.1).

-- name: UserByExternalID :one
SELECT user_id FROM user_identities WHERE provider = $1 AND subject = $2;

-- name: LinkExternalID :exec
INSERT INTO user_identities (provider, subject, user_id) VALUES ($1, $2, $3);

-- name: SetAuthSource :exec
UPDATE users SET auth_source = $2 WHERE id = $1;

-- name: DisableUser :exec
-- Disabling also ends every session.
UPDATE users SET disabled_at = $2, disabled_reason = $3, session_epoch = session_epoch + 1 WHERE id = $1;

-- name: EnableUser :exec
UPDATE users SET disabled_at = NULL, disabled_reason = NULL WHERE id = $1;

-- name: ListExternalUsers :many
SELECT user_id, subject, last_login_at, window_notice_at FROM user_identities WHERE provider = $1 ORDER BY user_id;

-- Scoped tokens (§5.1).

-- name: CreateToken :one
INSERT INTO tokens (user_id, token_hash, name, scopes, expires_at, lifetime_days)
VALUES ($1, $2, $3, $4, sqlc.narg('expires_at'), sqlc.narg('lifetime_days')) RETURNING id;

-- name: ListTokens :many
SELECT id, name, scopes, added_at, last_used_at, expires_at, revoked_at, lifetime_days, rotated_to
FROM tokens WHERE user_id = $1 ORDER BY id;

-- name: RevokeToken :execrows
UPDATE tokens SET revoked_at = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL;

-- name: TouchToken :exec
UPDATE tokens SET last_used_at = $2 WHERE id = $1;

-- name: CountLiveCredentials :one
SELECT
  (SELECT count(*) FROM tokens t WHERE t.user_id = $1 AND t.revoked_at IS NULL
     AND (t.expires_at IS NULL OR t.expires_at > NOW()))
  + (SELECT count(*) FROM ssh_keys k WHERE k.user_id = $1) AS n;

-- ── Robots (spec §5.6) ──

-- name: ListRobots :many
SELECT u.id, u.name, u.description, u.role, u.disabled_reason, u.created_at,
  (SELECT max(t.last_used_at) FROM tokens t WHERE t.user_id = u.id)::timestamptz AS last_used_at,
  (SELECT count(*) FROM tokens t WHERE t.user_id = u.id AND t.revoked_at IS NULL
     AND (t.expires_at IS NULL OR t.expires_at > NOW())) AS live_tokens,
  (SELECT count(*) FROM ssh_keys k WHERE k.user_id = u.id) AS keys
FROM users u WHERE u.kind = 'robot' ORDER BY u.id;

-- name: RobotByID :one
SELECT u.id, u.name, u.description, u.role, u.disabled_reason, u.created_at,
  (SELECT max(t.last_used_at) FROM tokens t WHERE t.user_id = u.id)::timestamptz AS last_used_at,
  (SELECT count(*) FROM tokens t WHERE t.user_id = u.id AND t.revoked_at IS NULL
     AND (t.expires_at IS NULL OR t.expires_at > NOW())) AS live_tokens,
  (SELECT count(*) FROM ssh_keys k WHERE k.user_id = u.id) AS keys
FROM users u WHERE u.id = $1 AND u.kind = 'robot';

-- name: UpdateRobot :execrows
UPDATE users SET name = $2, description = $3, role = $4 WHERE id = $1 AND kind = 'robot';

-- name: DeleteRobot :execrows
DELETE FROM users WHERE id = $1 AND kind = 'robot';

-- name: ListSSHKeys :many
SELECT id, fingerprint, pubkey, added_at FROM ssh_keys WHERE user_id = $1 ORDER BY id;

-- name: DeleteSSHKey :execrows
DELETE FROM ssh_keys WHERE id = $1 AND user_id = $2;

-- name: LockRotatableToken :one
-- The token to rotate: the user's, live, not rotated yet.
SELECT id, name, scopes, expires_at FROM tokens
WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND rotated_to IS NULL
  AND (expires_at IS NULL OR expires_at > NOW())
FOR UPDATE;

-- name: MarkTokenRotated :exec
UPDATE tokens SET rotated_to = $2, expires_at = $3 WHERE id = $1;

-- name: ExpiringRobotTokens :many
-- Live robot tokens expiring before $2 that got no notice yet: not revoked,
-- not rotated, owner not disabled.
SELECT t.id, t.name, t.expires_at, u.id AS robot_id, u.name AS robot
FROM tokens t JOIN users u ON u.id = t.user_id
WHERE u.kind = 'robot' AND u.disabled_at IS NULL
  AND t.revoked_at IS NULL AND t.rotated_to IS NULL AND t.expiry_notice_at IS NULL
  AND t.expires_at IS NOT NULL AND t.expires_at > $1 AND t.expires_at <= $2
ORDER BY t.expires_at, t.id;

-- name: MarkTokenExpiryNotice :exec
UPDATE tokens SET expiry_notice_at = $2 WHERE id = $1;

-- ── Teams and repo rules (spec §5.7) ──

-- name: ListTeams :many
SELECT id, name, description, created_at, updated_at, ldap_groups, oidc_groups FROM teams ORDER BY id;

-- name: TeamByID :one
SELECT id, name, description, created_at, updated_at, ldap_groups, oidc_groups FROM teams WHERE id = $1;

-- name: InsertTeam :one
INSERT INTO teams (name, description, ldap_groups, oidc_groups) VALUES ($1, $2, $3, $4)
RETURNING id, name, description, created_at, updated_at, ldap_groups, oidc_groups;

-- name: UpdateTeam :one
UPDATE teams SET name = $2, description = $3, ldap_groups = $4, oidc_groups = $5, updated_at = NOW() WHERE id = $1
RETURNING id, name, description, created_at, updated_at, ldap_groups, oidc_groups;

-- name: DeleteTeam :execrows
DELETE FROM teams WHERE id = $1;

-- name: ListTeamMembers :many
SELECT team_id, user_id, source FROM team_members ORDER BY team_id, user_id, source;

-- name: TeamMembersOf :many
SELECT user_id, source FROM team_members WHERE team_id = $1 ORDER BY user_id, source;

-- name: DeleteTeamMembersBySource :exec
DELETE FROM team_members WHERE team_id = $1 AND source = $2;

-- name: InsertTeamMember :exec
INSERT INTO team_members (team_id, user_id, source) VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING;

-- name: DeleteTeamMember :exec
DELETE FROM team_members WHERE team_id = $1 AND user_id = $2 AND source = $3;

-- name: InsertSyncedMember :execrows
INSERT INTO team_members (team_id, user_id, source)
SELECT t.id, u.id, sqlc.arg(source)::text FROM teams t, users u
WHERE t.id = sqlc.arg(team_id) AND u.id = sqlc.arg(user_id)
ON CONFLICT DO NOTHING;

-- name: UserMembershipsBySource :many
SELECT team_id FROM team_members WHERE user_id = $1 AND source = $2 ORDER BY team_id;

-- name: TeamsOfUser :many
SELECT DISTINCT team_id FROM team_members WHERE user_id = $1 ORDER BY team_id;

-- name: ListRepoRules :many
SELECT id, team_id, pattern, role, created_at, updated_at FROM repo_rules ORDER BY id;

-- name: RepoRuleByID :one
SELECT id, team_id, pattern, role, created_at, updated_at FROM repo_rules WHERE id = $1;

-- name: InsertRepoRule :one
INSERT INTO repo_rules (team_id, pattern, role) VALUES ($1, $2, $3)
RETURNING id, team_id, pattern, role, created_at, updated_at;

-- name: UpdateRepoRule :one
UPDATE repo_rules SET team_id = $2, pattern = $3, role = $4, updated_at = NOW() WHERE id = $1
RETURNING id, team_id, pattern, role, created_at, updated_at;

-- name: DeleteRepoRule :execrows
DELETE FROM repo_rules WHERE id = $1;

-- ── Webhooks (spec §5.2) ──

-- name: ListWebhooks :many
SELECT * FROM webhooks ORDER BY id;

-- name: WebhookByID :one
SELECT * FROM webhooks WHERE id = $1;

-- name: InsertWebhook :one
INSERT INTO webhooks (name, format, url, target, events, secret_ref, enabled, teams)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: UpdateWebhook :one
UPDATE webhooks
SET name = $2, format = $3, url = $4, target = $5, events = $6, secret_ref = $7,
    enabled = $8, teams = $9, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: CancelPendingDeliveries :exec
-- A disabled webhook gets no more deliveries; the test event is exempt, so a
-- webhook can be tried out before it is switched on.
UPDATE webhook_deliveries SET state = 'cancelled', last_error = 'the webhook was disabled'
WHERE webhook_id = $1 AND state = 'pending' AND event_type <> 'test';

-- name: DeleteWebhook :execrows
DELETE FROM webhooks WHERE id = $1;

-- name: EnqueueDeliveries :execrows
-- One pending delivery per enabled webhook subscribed to the event type, or,
-- with only_id > 0, for that webhook alone. Re-enqueueing is a no-op. For an
-- event about a repo (repo_scoped), a webhook with a teams filter gets it only
-- if one of the repo's owner teams is in the filter (spec §5.7).
INSERT INTO webhook_deliveries (webhook_id, event_id, event_type, payload, next_attempt_at, created_at)
SELECT w.id, sqlc.arg(event_id)::uuid, sqlc.arg(event_type)::text, sqlc.arg(payload)::jsonb,
       sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz
FROM webhooks w
WHERE (sqlc.arg(only_id)::bigint > 0 AND w.id = sqlc.arg(only_id)::bigint)
   OR (sqlc.arg(only_id)::bigint = 0 AND w.enabled AND sqlc.arg(event_type)::text = ANY (w.events)
       AND (NOT sqlc.arg(repo_scoped)::boolean OR cardinality(w.teams) = 0
            OR w.teams && sqlc.arg(owner_teams)::bigint[]))
ON CONFLICT (webhook_id, event_id) DO NOTHING;

-- name: ClaimDueDeliveries :many
-- Lease due rows: push next_attempt_at past now so neither a concurrent
-- worker nor this one after a crash picks them up before the lease ends.
UPDATE webhook_deliveries d SET next_attempt_at = sqlc.arg(lease_until)::timestamptz
WHERE d.id IN (
    SELECT id FROM webhook_deliveries
    WHERE state = 'pending' AND next_attempt_at <= sqlc.arg(now)::timestamptz
    ORDER BY next_attempt_at, id
    LIMIT sqlc.arg(lim)::int
    FOR UPDATE SKIP LOCKED)
RETURNING d.*;

-- name: FinishAttempt :exec
UPDATE webhook_deliveries
SET state = sqlc.arg(state)::text, attempts = attempts + 1,
    next_attempt_at = COALESCE(sqlc.narg(next_attempt_at)::timestamptz, next_attempt_at),
    last_status = sqlc.narg(last_status)::int, last_error = sqlc.narg(last_error)::text,
    delivered_at = CASE WHEN sqlc.arg(state)::text = 'delivered' THEN sqlc.arg(at)::timestamptz ELSE delivered_at END
WHERE id = sqlc.arg(id)::bigint;

-- name: ListDeliveries :many
SELECT * FROM webhook_deliveries WHERE webhook_id = $1 ORDER BY id DESC LIMIT $2;

-- name: Redeliver :execrows
UPDATE webhook_deliveries
SET state = 'pending', next_attempt_at = sqlc.arg(now)::timestamptz, created_at = sqlc.arg(now)::timestamptz,
    last_error = NULL, delivered_at = NULL
WHERE id = sqlc.arg(id)::bigint AND webhook_id = sqlc.arg(webhook_id)::bigint;

-- name: PruneDeliveries :execrows
DELETE FROM webhook_deliveries WHERE state <> 'pending' AND created_at < $1;

-- name: UpsertAck :one
INSERT INTO secret_acks (repo_id, key, reason, actor)
VALUES ($1, $2, $3, $4)
ON CONFLICT (repo_id, key) DO UPDATE SET reason = EXCLUDED.reason, actor = EXCLUDED.actor, created_at = NOW()
RETURNING id, repo_id, key, reason, actor, created_at;

-- name: ListAcks :many
SELECT id, repo_id, key, reason, actor, created_at FROM secret_acks WHERE repo_id = $1 ORDER BY id;

-- name: AckByID :one
SELECT id, repo_id, key, reason, actor, created_at FROM secret_acks WHERE repo_id = $1 AND id = $2;

-- name: DeleteAck :execrows
DELETE FROM secret_acks WHERE repo_id = $1 AND id = $2;

-- Runtime settings (spec §5.3).

-- name: ListSettings :many
SELECT key, value, updated_by, updated_at FROM settings ORDER BY key;

-- name: PutSetting :one
INSERT INTO settings (key, value, updated_by, updated_at)
VALUES ($1, $2, $3, NOW())
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()
RETURNING key, value, updated_by, updated_at;

-- name: DeleteSetting :execrows
DELETE FROM settings WHERE key = $1;

-- OIDC providers (spec §5.4).

-- name: ListOIDCProviders :many
SELECT * FROM oidc_providers ORDER BY id;

-- name: OIDCProviderByID :one
SELECT * FROM oidc_providers WHERE id = $1;

-- name: OIDCProviderBySlug :one
SELECT * FROM oidc_providers WHERE slug = $1;

-- name: CreateOIDCProvider :one
INSERT INTO oidc_providers (slug, name, type, issuer, tenant_id, client_id, secret_ref, scopes, groups_claim,
    allowed, role_map, trusted_email_domains, require_mfa, max_signin_age_s, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
RETURNING *;

-- name: UpdateOIDCProvider :one
UPDATE oidc_providers SET name = $2, issuer = $3, tenant_id = $4, client_id = $5, secret_ref = $6, scopes = $7,
    groups_claim = $8, allowed = $9, role_map = $10, trusted_email_domains = $11, require_mfa = $12,
    max_signin_age_s = $13, enabled = $14, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: DeleteUnusedOIDCProvider :execrows
DELETE FROM oidc_providers p
WHERE p.id = $1
  AND NOT EXISTS (SELECT 1 FROM user_identities i WHERE i.provider = 'oidc:' || p.slug);

-- OIDC sign-in (spec §5.4).

-- name: TouchExternalLogin :exec
UPDATE user_identities SET last_login_at = $3 WHERE provider = $1 AND subject = $2;

-- name: PutSSOMark :exec
INSERT INTO sso_link_marks (user_id, provider_id, created_by, expires_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (user_id) DO UPDATE SET provider_id = EXCLUDED.provider_id, created_by = EXCLUDED.created_by,
    expires_at = EXCLUDED.expires_at, created_at = NOW();

-- name: SSOMarkByUser :one
SELECT user_id, provider_id, created_by, expires_at FROM sso_link_marks WHERE user_id = $1;

-- name: DeleteSSOMark :execrows
DELETE FROM sso_link_marks WHERE user_id = $1;

-- The OIDC sign-in window (spec §5.4).

-- name: IdentitiesOfUser :many
SELECT provider, subject, last_login_at, window_notice_at FROM user_identities WHERE user_id = $1 ORDER BY provider;

-- name: MarkWindowNotice :exec
UPDATE user_identities SET window_notice_at = $3 WHERE provider = $1 AND subject = $2;

-- name: StaleUserByTokenHash :one
-- A live token whose owner the window disabled: the fetch gets an explanation
-- instead of a generic authentication failure.
SELECT u.id FROM tokens t JOIN users u ON u.id = t.user_id
WHERE t.token_hash = $1 AND u.disabled_reason = 'stale'
  AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > NOW());

-- name: StaleUserByFingerprint :one
SELECT u.id FROM ssh_keys k JOIN users u ON u.id = k.user_id
WHERE k.fingerprint = $1 AND u.disabled_reason = 'stale';

-- TOTP (spec §5.5) ------------------------------------------------------------

-- name: TOTPByUser :one
SELECT secret_enc, enabled_at, last_step FROM user_totp WHERE user_id = $1;

-- name: UpsertTOTP :exec
INSERT INTO user_totp (user_id, secret_enc, enabled_at, last_step)
VALUES ($1, $2, $3, $4)
ON CONFLICT (user_id) DO UPDATE
    SET secret_enc = EXCLUDED.secret_enc, enabled_at = EXCLUDED.enabled_at, last_step = EXCLUDED.last_step;

-- name: UseTOTPStep :execrows
UPDATE user_totp SET last_step = $2 WHERE user_id = $1 AND last_step < $2;

-- name: DeleteTOTP :execrows
DELETE FROM user_totp WHERE user_id = $1;

-- name: DeleteRecoveryCodes :exec
DELETE FROM totp_recovery_codes WHERE user_id = $1;

-- name: InsertRecoveryCode :exec
INSERT INTO totp_recovery_codes (user_id, code_hash) VALUES ($1, $2);

-- name: UseRecoveryCode :execrows
-- Codes are 80 random bits, so a hash is unique per user. Under concurrent
-- use the second UPDATE re-checks used_at after the first commits: one wins.
UPDATE totp_recovery_codes SET used_at = $3
WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL;

-- name: RecoveryCodesLeft :one
SELECT count(*) FROM totp_recovery_codes WHERE user_id = $1 AND used_at IS NULL;

-- AI pre-review (spec §6.8, #55).

-- name: ListAIReviewers :many
SELECT * FROM ai_reviewers ORDER BY id;

-- name: AIReviewerByID :one
SELECT * FROM ai_reviewers WHERE id = $1;

-- name: EnabledAIReviewer :one
SELECT * FROM ai_reviewers WHERE enabled LIMIT 1;

-- name: InsertAIReviewer :one
INSERT INTO ai_reviewers (name, provider, model, base_url, secret_ref, prompt, daily_budget, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: UpdateAIReviewer :one
UPDATE ai_reviewers SET name = $2, provider = $3, model = $4, base_url = $5, secret_ref = $6,
    prompt = $7, daily_budget = $8, enabled = $9, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: DeleteAIReviewer :execrows
DELETE FROM ai_reviewers WHERE id = $1;

-- name: InsertAIReview :execrows
INSERT INTO ai_reviews (repo_id, key, state, next_attempt_at, created_at, queued_at)
VALUES ($1, $2, 'pending', sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz, sqlc.arg(now)::timestamptz)
ON CONFLICT (repo_id, key) DO NOTHING;

-- name: RequeueAIReview :exec
-- A fresh review: pending again and due now; the last result stays until
-- the new one replaces it.
UPDATE ai_reviews SET state = 'pending', attempts = 0, last_error = NULL,
    next_attempt_at = sqlc.arg(now)::timestamptz, queued_at = sqlc.arg(now)::timestamptz
WHERE repo_id = $1 AND key = $2;

-- name: ClaimDueAIReviews :many
UPDATE ai_reviews r SET next_attempt_at = sqlc.arg(lease_until)::timestamptz
WHERE r.id IN (
    SELECT id FROM ai_reviews
    WHERE state = 'pending' AND next_attempt_at <= sqlc.arg(now)::timestamptz
    ORDER BY next_attempt_at, id
    LIMIT sqlc.arg(lim)::int
    FOR UPDATE SKIP LOCKED)
RETURNING r.*;

-- name: FinishAIReviewPending :exec
UPDATE ai_reviews SET attempts = attempts + 1, last_error = sqlc.narg(last_error),
    next_attempt_at = sqlc.arg(next_attempt_at)::timestamptz
WHERE id = $1;

-- name: FinishAIReviewDone :exec
UPDATE ai_reviews SET state = 'done', attempts = attempts + 1, last_error = NULL,
    reviewer_id = sqlc.narg(reviewer_id), reviewer = $2, prompt_version = $3,
    suggestion = $4, confidence = $5, rationale = $6, finished_at = sqlc.arg(at)::timestamptz
WHERE id = $1;

-- name: FinishAIReviewFailed :exec
-- A failure keeps the last suggestion, if any.
UPDATE ai_reviews SET state = 'failed', attempts = attempts + 1, last_error = sqlc.narg(last_error),
    reviewer_id = CASE WHEN sqlc.arg(reviewer)::text = '' THEN reviewer_id ELSE sqlc.narg(reviewer_id) END,
    reviewer = CASE WHEN sqlc.arg(reviewer)::text = '' THEN reviewer ELSE sqlc.arg(reviewer)::text END,
    prompt_version = CASE WHEN sqlc.arg(reviewer)::text = '' THEN prompt_version ELSE sqlc.arg(prompt_version)::text END,
    finished_at = sqlc.arg(at)::timestamptz
WHERE id = $1;

-- name: InsertAIReviewRun :exec
INSERT INTO ai_review_runs (reviewer_id, at) VALUES ($1, $2);

-- name: PruneAIReviewRuns :exec
DELETE FROM ai_review_runs WHERE at < $1;

-- name: CountAIReviewRuns :one
SELECT COUNT(*)::int FROM ai_review_runs WHERE reviewer_id = $1 AND at > $2;

-- name: ListAIReviews :many
SELECT * FROM ai_reviews WHERE repo_id = $1 ORDER BY id;

-- AI auto-waive rules (spec §6.8 stage 2b).

-- name: ListAIWaiveRules :many
SELECT * FROM ai_waive_rules ORDER BY id;

-- name: AIWaiveRuleByID :one
SELECT * FROM ai_waive_rules WHERE id = $1;

-- name: CreateAIWaiveRule :one
INSERT INTO ai_waive_rules (name, rule_ids, path_classes, min_confidence, daily_limit, enabled)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: UpdateAIWaiveRule :one
UPDATE ai_waive_rules SET name = $2, rule_ids = $3, path_classes = $4, min_confidence = $5,
    daily_limit = $6, enabled = $7, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: DeleteAIWaiveRule :execrows
DELETE FROM ai_waive_rules WHERE id = $1;

-- name: CountAIAutoWaivers :one
SELECT COUNT(*)::int FROM ai_auto_waivers WHERE rule_id = $1 AND at > $2;

-- name: ListAIAutoWaivers :many
SELECT * FROM ai_auto_waivers WHERE (sqlc.arg(repo_id)::bigint = 0 OR repo_id = sqlc.arg(repo_id)::bigint)
ORDER BY id DESC LIMIT sqlc.arg(lim)::int;

-- name: InsertAIAutoWaiver :one
INSERT INTO ai_auto_waivers (rule_id, rule_name, repo_id, key, refs, reviewer, prompt_version, confidence, rationale, at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING *;

-- name: AIWaiveBlocked :one
SELECT EXISTS (SELECT 1 FROM ai_waive_blocks WHERE repo_id = $1 AND key = $2);

-- name: InsertAIWaiveBlock :exec
INSERT INTO ai_waive_blocks (repo_id, key) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: InsertOverrideIfAbsent :one
-- An automatic waiver never replaces an existing one (no row = there was one).
INSERT INTO overrides (repo_id, ref, fingerprint, reason, actor, auto_waiver_id)
VALUES ($1, sqlc.narg('ref'), $2, $3, $4, $5)
ON CONFLICT (repo_id, (COALESCE(ref, '')), fingerprint) DO NOTHING
RETURNING id, repo_id, ref, fingerprint, reason, actor, created_at, auto_waiver_id;

-- name: DeleteOverrideReturning :one
DELETE FROM overrides WHERE repo_id = $1 AND id = $2 RETURNING fingerprint;

-- Browser sessions (spec §5.1, #7).

-- name: CreateWebSession :one
INSERT INTO web_sessions (user_id, token_hash, epoch, ip, user_agent, created_at, last_seen_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $6, $7)
RETURNING id;

-- name: DeleteExpiredWebSessions :exec
DELETE FROM web_sessions WHERE expires_at <= $1;

-- name: DeleteStaleWebSessions :exec
DELETE FROM web_sessions s USING users u
WHERE s.user_id = u.id AND s.user_id = $1 AND s.epoch <> u.session_epoch;

-- name: WebSessionByHash :one
SELECT id, user_id, epoch, ip, user_agent, created_at, last_seen_at, expires_at
FROM web_sessions WHERE token_hash = $1 AND expires_at > $2;

-- name: TouchWebSession :exec
UPDATE web_sessions SET last_seen_at = $2 WHERE id = $1;

-- name: ListWebSessions :many
SELECT s.id, s.user_id, s.epoch, s.ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at
FROM web_sessions s JOIN users u ON u.id = s.user_id
WHERE s.user_id = $1 AND s.expires_at > $2 AND s.epoch = u.session_epoch
ORDER BY s.created_at DESC, s.id DESC;

-- name: DeleteWebSessionByHash :exec
DELETE FROM web_sessions WHERE token_hash = $1;

-- name: DeleteWebSession :execrows
DELETE FROM web_sessions WHERE id = $1 AND user_id = $2;

-- name: DeleteWebSessions :execrows
DELETE FROM web_sessions WHERE user_id = $1;

-- name: DeleteOwnCVEChecks :exec
-- Own-CVE checks (spec §8.10) are replaced per run.
DELETE FROM own_cve_checks WHERE repo_id = $1;

-- name: InsertOwnCVECheck :exec
INSERT INTO own_cve_checks (repo_id, pos, ref, tip_sha, manifest, purl, version_from, note, checked_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: OwnCVEChecks :many
SELECT ref, tip_sha, manifest, purl, version_from, note, checked_at
FROM own_cve_checks WHERE repo_id = $1
ORDER BY pos, manifest;

-- name: ReposWithoutOwnCheck :many
-- Live repos never checked for own CVEs (§8.10): owed one check.
SELECT r.id FROM repos r
WHERE r.deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM own_cve_checks o WHERE o.repo_id = r.id)
ORDER BY r.id;

-- Managed objects (spec §5.10).

-- name: ManagedBy :one
SELECT managed_by FROM managed_objects WHERE kind = $1 AND object_key = $2;

-- name: ManagedOfKind :many
SELECT object_key, managed_by FROM managed_objects WHERE kind = $1;

-- name: SetManagedBy :exec
INSERT INTO managed_objects (kind, object_key, managed_by) VALUES ($1, $2, $3)
ON CONFLICT (kind, object_key) DO UPDATE SET managed_by = EXCLUDED.managed_by, updated_at = now();

-- name: ClearManagedBy :execrows
DELETE FROM managed_objects WHERE kind = $1 AND object_key = $2;
