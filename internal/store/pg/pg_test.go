package pg

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// startPG boots a real embedded Postgres for integration testing. Skipped in
// -short; skipped (not failed) if the binary can't be fetched/started.
func startPG(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping postgres integration test in -short")
	}
	// embedded-postgres caches its download under $HOME; point it at a writable dir.
	t.Setenv("HOME", "/tmp/epghome")
	const port = 54330
	db := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
		Port(port).
		RuntimePath(t.TempDir()).
		DataPath(t.TempDir()))
	if err := db.Start(); err != nil {
		t.Skipf("embedded postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = db.Stop() })
	return fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres?sslmode=disable", port)
}

func TestPG_MigrateUpsertAndAudit(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()

	s, err := Open(ctx, dsn) // also runs migrations
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// UpsertRepo is idempotent on upstream_url.
	id1, err := s.UpsertRepo(ctx, "https://github.com/o/r", "/m/r.git")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.UpsertRepo(ctx, "https://github.com/o/r", "/m/r.git")
	if err != nil || id1 != id2 {
		t.Fatalf("upsert not idempotent: %d vs %d (err %v)", id1, id2, err)
	}
	id3, err := s.UpsertRepo(ctx, "https://github.com/o/other", "/m/other.git")
	if err != nil || id3 == id1 {
		t.Fatalf("distinct upstream must get a new id: %d (err %v)", id3, err)
	}

	// InsertAccessEvent persists the fetch, including the INET source_ip.
	if err := s.InsertAccessEvent(ctx, core.Access{RepoID: id1, SourceIP: "1.2.3.4", Status: 200, Bytes: 123}); err != nil {
		t.Fatal(err)
	}

	var (
		ip     netip.Addr
		bytes  int64
		status int32
	)
	err = s.pool.QueryRow(ctx,
		`SELECT source_ip, bytes, http_status FROM access_events WHERE repo_id=$1`, id1).
		Scan(&ip, &bytes, &status)
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "1.2.3.4" || bytes != 123 || status != 200 {
		t.Fatalf("access row = ip:%s bytes:%d status:%d", ip, bytes, status)
	}
}

func TestPG_ResolveVerdict(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, err := s.UpsertRepo(ctx, "https://github.com/o/verdicts", "/m/v.git")
	if err != nil {
		t.Fatal(err)
	}

	// No verdicts yet → clean.
	if v, err := s.ResolveVerdict(ctx, id); err != nil || v.RepoBlocked || len(v.HiddenRefs) != 0 {
		t.Fatalf("empty verdict = %+v (err %v), want clean", v, err)
	}

	insertVerdict := func(ref, decision, reason string) {
		t.Helper()
		var refArg any
		if ref != "" {
			refArg = ref
		}
		if _, err := s.pool.Exec(ctx,
			`INSERT INTO verdicts (repo_id, ref, decision, reason) VALUES ($1,$2,$3,$4)`,
			id, refArg, decision, reason); err != nil {
			t.Fatal(err)
		}
	}

	// Ref-level quarantine on evil; a newer CLEAN must clear an older QUARANTINED
	// on good (most-recent-per-ref wins, spec §6.3).
	insertVerdict("refs/heads/evil", "QUARANTINED", "secret")
	insertVerdict("refs/heads/good", "QUARANTINED", "oops")
	insertVerdict("refs/heads/good", "CLEAN", "rescanned")

	v, err := s.ResolveVerdict(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if v.RepoBlocked {
		t.Errorf("no repo-wide row yet, RepoBlocked should be false: %+v", v)
	}
	if len(v.HiddenRefs) != 1 || v.HiddenRefs[0] != "refs/heads/evil" {
		t.Fatalf("hidden refs = %v, want just refs/heads/evil (good was re-cleaned)", v.HiddenRefs)
	}

	// A repo-wide QUARANTINED (NULL ref) blocks the whole repo, reason surfaced.
	insertVerdict("", "QUARANTINED", "toxic repo")
	v, err = s.ResolveVerdict(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !v.RepoBlocked || v.Reason != "toxic repo" {
		t.Fatalf("verdict = %+v, want RepoBlocked with reason 'toxic repo'", v)
	}
}

// Exercise the stage-4 scan/recompute path against real Postgres: migration
// 00002, the nullable-column pointer wrappers, and the override→CLEAN recompute.
func TestPG_ScanFindingsAndRecompute(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, err := s.UpsertRepo(ctx, "https://github.com/o/scan", "/m/scan.git")
	if err != nil {
		t.Fatal(err)
	}
	if repos, err := s.ListRepos(ctx); err != nil || len(repos) == 0 {
		t.Fatalf("ListRepos = %v, %v", repos, err)
	}

	scanID, err := s.InsertScan(ctx, id, "gitleaks", "RANGE", "--all")
	if err != nil {
		t.Fatal(err)
	}
	fnd := verdict.Finding{
		Scanner: "gitleaks", Severity: verdict.SeverityHigh, RuleID: "aws",
		FilePath: "cfg.yml", Line: 3, Commit: "c0ffee", Fingerprint: "fp1", Description: "AWS key",
		Snippet: ">3  key: AKIA•••••••• (masked)", LeakID: "0123456789abcdef0123456789abcdef",
	}
	if err := s.InsertFinding(ctx, scanID, id, "refs/heads/evil", fnd); err != nil {
		t.Fatal(err)
	}

	// Read-back round-trips the nullable columns.
	got, err := s.FindingsForRef(ctx, id, "refs/heads/evil")
	if err != nil || len(got) != 1 || got[0].Fingerprint != "fp1" || got[0].Line != 3 || got[0].Commit != "c0ffee" ||
		got[0].Snippet != fnd.Snippet || got[0].LeakID != fnd.LeakID || got[0].Description != "AWS key" {
		t.Fatalf("FindingsForRef = %+v, %v", got, err)
	}
	if refs, err := s.AffectedRefs(ctx, id); err != nil || len(refs) != 1 || refs[0] != "refs/heads/evil" {
		t.Fatalf("AffectedRefs = %v, %v", refs, err)
	}

	// Recompute → QUARANTINED, and it shows up as a hidden ref.
	if err := verdict.RecomputeRepo(ctx, s, id); err != nil {
		t.Fatal(err)
	}
	if d, err := s.CurrentDecision(ctx, id, "refs/heads/evil"); err != nil || d != verdict.DecisionQuarantined {
		t.Fatalf("decision = %q, %v, want QUARANTINED", d, err)
	}
	v, _ := s.ResolveVerdict(ctx, id)
	if len(v.HiddenRefs) != 1 || v.HiddenRefs[0] != "refs/heads/evil" {
		t.Fatalf("hidden refs = %v, want evil", v.HiddenRefs)
	}

	// Override the fingerprint → recompute → CLEAN (spec §12 step 4).
	if err := s.InsertOverride(ctx, id, "refs/heads/evil", "fp1", "false positive", "itsec"); err != nil {
		t.Fatal(err)
	}
	if err := verdict.RecomputeRepo(ctx, s, id); err != nil {
		t.Fatal(err)
	}
	if d, err := s.CurrentDecision(ctx, id, "refs/heads/evil"); err != nil || d != verdict.DecisionClean {
		t.Fatalf("after override decision = %q, %v, want CLEAN", d, err)
	}

	// The waiver carries its reason + actor for the UI (#21).
	ovs, err := s.OverridesForRepo(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(ovs) != 1 || ovs[0].Fingerprint != "fp1" || ovs[0].Ref != "refs/heads/evil" ||
		ovs[0].Reason != "false positive" || ovs[0].Actor != "itsec" {
		t.Fatalf("OverridesForRepo = %+v, want fp1/evil/false positive/itsec", ovs)
	}
}

// TestPG_RepoRemovalTombstone exercises the #24 removal arc on real Postgres
// (migration 00005 applied): mark → LookupRepo reports tombstoned → ListRepos
// hides it while DeletedRepos surfaces it → DeleteRepo hard-deletes with FK
// cascade → LookupRepo no longer finds it.
func TestPG_RepoRemovalTombstone(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, err := s.UpsertRepo(ctx, "https://h/o/gone", "/m/gone.git")
	if err != nil {
		t.Fatal(err)
	}
	// A child row proves the FK cascade removes dependents on DeleteRepo.
	scanID, err := s.InsertScan(ctx, id, "gitleaks", "RANGE", "--all")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertFinding(ctx, scanID, id, "refs/heads/x",
		verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Fingerprint: "fp"}); err != nil {
		t.Fatal(err)
	}

	// Live: LookupRepo finds it, not tombstoned.
	if gotID, deleted, found, err := s.LookupRepo(ctx, "https://h/o/gone"); err != nil || !found || deleted || gotID != id {
		t.Fatalf("LookupRepo(live) = %d,%v,%v,%v", gotID, deleted, found, err)
	}

	// Mark removed → tombstoned, hidden from the list, queued for prune.
	if err := s.MarkRepoDeleted(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, deleted, _, _ := s.LookupRepo(ctx, "https://h/o/gone"); !deleted {
		t.Fatal("LookupRepo should report tombstoned after mark")
	}
	if repos, _ := s.ListRepos(ctx); len(repos) != 0 {
		t.Fatalf("ListRepos = %v, want tombstoned repo hidden", repos)
	}
	dels, err := s.DeletedRepos(ctx)
	if err != nil || len(dels) != 1 || dels[0].ID != id {
		t.Fatalf("DeletedRepos = %v, %v, want [%d]", dels, err, id)
	}

	// Finalize: hard-delete cascades to the finding, and LookupRepo misses.
	if err := s.DeleteRepo(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := s.LookupRepo(ctx, "https://h/o/gone"); found {
		t.Fatal("LookupRepo should miss after DeleteRepo")
	}
	if fs, err := s.FindingsForRef(ctx, id, "refs/heads/x"); err != nil || len(fs) != 0 {
		t.Fatalf("findings after cascade = %v, %v, want none", fs, err)
	}
}

// TestPG_AuthLookups exercises stage-6a identity on real Postgres: a user with a
// role/kind, an SSH key, and a token all round-trip through the auth.Store
// lookups (migration 00004 applied), and unknown credentials do not resolve.
func TestPG_AuthLookups(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	uid, err := s.InsertUser(ctx, "ci-bot", auth.RoleReviewer, auth.KindRobot)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertSSHKey(ctx, uid, "SHA256:abc", "ssh-ed25519 AAAAC3Nz..."); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertToken(ctx, uid, auth.HashToken("raw-token")); err != nil {
		t.Fatal(err)
	}

	id, ok, err := s.UserByFingerprint(ctx, "SHA256:abc")
	if err != nil || !ok {
		t.Fatalf("UserByFingerprint ok=%v err=%v", ok, err)
	}
	if id.UserID != uid || id.Login != "ci-bot" || id.Role != auth.RoleReviewer || id.Kind != auth.KindRobot {
		t.Fatalf("identity = %+v, want the robot reviewer just inserted", id)
	}

	id2, ok, err := s.UserByTokenHash(ctx, auth.HashToken("raw-token"))
	if err != nil || !ok || id2.UserID != uid {
		t.Fatalf("UserByTokenHash = %+v ok=%v err=%v", id2, ok, err)
	}

	// UserByID re-resolves the session principal (revocation path).
	id3, ok, err := s.UserByID(ctx, uid)
	if err != nil || !ok || id3.UserID != uid || id3.Role != auth.RoleReviewer {
		t.Fatalf("UserByID = %+v ok=%v err=%v", id3, ok, err)
	}
	if _, ok, _ := s.UserByID(ctx, 999999); ok {
		t.Error("unknown user id must not resolve")
	}

	// ListUsers backs the admin view.
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 1 || users[0].UserID != uid {
		t.Fatalf("ListUsers = %+v err=%v, want the single seeded user", users, err)
	}

	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:missing"); ok {
		t.Error("unknown fingerprint must not resolve")
	}
	if _, ok, _ := s.UserByTokenHash(ctx, auth.HashToken("wrong")); ok {
		t.Error("unknown token must not resolve")
	}
}

// TestPG_DeepLaneVulnMatches exercises the 6c deep-lane writes on real Postgres:
// upsert an advisory + component + match, open triage, and read the join model.
// Re-running must be idempotent (no duplicate rows) — the on-conflict upserts.
func TestPG_DeepLaneVulnMatches(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	repoID, err := s.UpsertRepo(ctx, "https://github.com/o/app", "/m/app.git")
	if err != nil {
		t.Fatal(err)
	}

	write := func() bool {
		scanID, err := s.InsertTreeScan(ctx, repoID, "trivy", "refs/heads/main", "abc123")
		if err != nil {
			t.Fatal(err)
		}
		vulnID, err := s.UpsertVulnerability(ctx, "nvd", "CVE-2023-1111", nil, "CVE", "HIGH", "CVSS:3.1/AV:N", "SSRF")
		if err != nil {
			t.Fatal(err)
		}
		compID, err := s.UpsertComponent(ctx, repoID, "refs/heads/main", "abc123", "pkg:pypi/requests@2.19.0", "direct", scanID)
		if err != nil {
			t.Fatal(err)
		}
		matchID, err := s.UpsertVulnMatch(ctx, compID, vulnID, scanID, "trivy", "CRITICAL", "2.20.0")
		if err != nil {
			t.Fatal(err)
		}
		opened, err := s.OpenTriage(ctx, repoID, "refs/heads/main", matchID)
		if err != nil {
			t.Fatal(err)
		}
		return opened
	}
	if !write() {
		t.Error("first pass opened no triage item")
	}
	if write() { // second pass must not duplicate
		t.Error("second pass opened a triage item again")
	}

	matches, err := s.VulnMatchesForRepo(ctx, repoID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("got %d matches, want 1 (idempotent upserts)", len(matches))
	}
	m := matches[0]
	if m.SourceID != "CVE-2023-1111" || m.PURL != "pkg:pypi/requests@2.19.0" ||
		m.Severity != "HIGH" || m.FixedVersion != "2.20.0" || m.TriageStatus != "PENDING" {
		t.Fatalf("match = %+v", m)
	}
}

// TestPG_TriageAndNotify exercises the 6d triage + notify store paths on real
// Postgres: open a triage item and decide it; resolve recipients from the audit
// trail; and record a quarantine notification once (idempotent per verdict).
func TestPG_TriageAndNotify(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	repoID, _ := s.UpsertRepo(ctx, "https://github.com/o/app", "/m/app.git")
	uid, _ := s.InsertUser(ctx, "alice", auth.RoleViewer, auth.KindHuman)
	if err := s.InsertAccessEvent(ctx, core.Access{RepoID: repoID, UserID: uid, Status: 200}); err != nil {
		t.Fatal(err)
	}

	// Build a triage item (as the deep worker would).
	scanID, _ := s.InsertTreeScan(ctx, repoID, "trivy", "refs/heads/main", "tip1")
	vulnID, _ := s.UpsertVulnerability(ctx, "nvd", "CVE-2023-1111", nil, "CVE", "HIGH", "", "SSRF")
	compID, _ := s.UpsertComponent(ctx, repoID, "refs/heads/main", "tip1", "pkg:pypi/requests@2.19.0", "direct", scanID)
	matchID, _ := s.UpsertVulnMatch(ctx, compID, vulnID, scanID, "trivy", "CRITICAL", "2.20.0")
	if _, err := s.OpenTriage(ctx, repoID, "refs/heads/main", matchID); err != nil {
		t.Fatal(err)
	}

	items, err := s.ListPendingTriage(ctx)
	if err != nil || len(items) != 1 || items[0].SourceID != "CVE-2023-1111" {
		t.Fatalf("ListPendingTriage = %+v err=%v", items, err)
	}
	tid := items[0].TriageID
	tRepo, tRef, tSource, ok, err := s.TriageByID(ctx, tid)
	if err != nil || !ok || tRepo != repoID || tRef != "refs/heads/main" || tSource != "CVE-2023-1111" {
		t.Fatalf("TriageByID = (%d,%q,%q,%v,%v)", tRepo, tRef, tSource, ok, err)
	}
	if err := s.SetTriageStatus(ctx, tid, "QUARANTINED", "rev", "exploitable"); err != nil {
		t.Fatal(err)
	}
	if items, _ := s.ListPendingTriage(ctx); len(items) != 0 {
		t.Fatalf("decided item still pending: %+v", items)
	}

	// Recipients from the audit trail.
	rcs, err := s.RecipientsForRepo(ctx, repoID)
	if err != nil || len(rcs) != 1 || rcs[0].Login != "alice" {
		t.Fatalf("RecipientsForRepo = %+v err=%v", rcs, err)
	}

	// Notify once per quarantined verdict (idempotent).
	if err := s.InsertVerdict(ctx, repoID, "refs/heads/main", "QUARANTINED", "secret"); err != nil {
		t.Fatal(err)
	}
	first, err := s.RecordNotificationForLatestVerdict(ctx, repoID, "refs/heads/main", []int64{uid}, "log:x")
	if err != nil || !first {
		t.Fatalf("first record = %v, %v; want true", first, err)
	}
	second, err := s.RecordNotificationForLatestVerdict(ctx, repoID, "refs/heads/main", []int64{uid}, "log:x")
	if err != nil || second {
		t.Fatalf("second record = %v, %v; want false (idempotent)", second, err)
	}
}

// TestPG_ManualBlockSurvivesRecompute exercises verdict-provenance (Option B) on
// real Postgres: a human block with NO backing finding must survive repeated
// recompute sweeps (the latent clobber), enforce as a repo-wide block, and lift
// cleanly. Also covers a ref-level manual block hiding exactly that ref.
func TestPG_ManualBlockSurvivesRecompute(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, err := s.UpsertRepo(ctx, "https://github.com/o/toxic", "/m/toxic.git")
	if err != nil {
		t.Fatal(err)
	}

	// Repo-wide human block (no finding backs it).
	if err := s.InsertManualBlock(ctx, id, "", true, "toxic — do not use", "itsec"); err != nil {
		t.Fatal(err)
	}
	if active, reason, err := s.ActiveManualBlock(ctx, id, ""); err != nil || !active || reason != "toxic — do not use" {
		t.Fatalf("ActiveManualBlock = %v/%q/%v", active, reason, err)
	}

	// Two recompute sweeps — the second is the one that used to clobber to CLEAN.
	for i := 0; i < 2; i++ {
		if err := verdict.RecomputeRepo(ctx, s, id); err != nil {
			t.Fatal(err)
		}
	}
	if d, err := s.CurrentDecision(ctx, id, ""); err != nil || d != verdict.DecisionQuarantined {
		t.Fatalf("repo-wide decision = %q, %v after sweeps, want QUARANTINED", d, err)
	}
	v, _ := s.ResolveVerdict(ctx, id)
	if !v.RepoBlocked || v.Reason != "toxic — do not use" {
		t.Fatalf("ResolveVerdict = %+v, want RepoBlocked with the human reason", v)
	}

	// Human lifts the block → recompute clears it.
	if err := s.InsertManualBlock(ctx, id, "", false, "cleared", "itsec"); err != nil {
		t.Fatal(err)
	}
	if err := verdict.RecomputeRepo(ctx, s, id); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.CurrentDecision(ctx, id, ""); d != verdict.DecisionClean {
		t.Fatalf("after lift, repo-wide decision = %q, want CLEAN", d)
	}
	if v, _ := s.ResolveVerdict(ctx, id); v.RepoBlocked {
		t.Fatalf("after lift, ResolveVerdict still RepoBlocked: %+v", v)
	}

	// A ref-level manual block hides exactly that ref.
	if err := s.InsertManualBlock(ctx, id, "refs/heads/suspect", true, "possible malware", "itsec"); err != nil {
		t.Fatal(err)
	}
	if err := verdict.RecomputeRepo(ctx, s, id); err != nil {
		t.Fatal(err)
	}
	v, _ = s.ResolveVerdict(ctx, id)
	if v.RepoBlocked || len(v.HiddenRefs) != 1 || v.HiddenRefs[0] != "refs/heads/suspect" {
		t.Fatalf("ResolveVerdict = %+v, want only refs/heads/suspect hidden", v)
	}
}

// Component scopes on real Postgres (§8.10): a scan stores them, the read
// models return them, rows from before §8.10 read as unknown and mark their
// repo as owed a rescan until a scan settles them.
func TestPG_ComponentScopes(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	repoID, _ := s.UpsertRepo(ctx, "https://github.com/o/app", "/m/app.git")
	scanID, _ := s.InsertTreeScan(ctx, repoID, "trivy", "refs/heads/main", "tip1")
	add := func(tip, purl, scope, cve string) {
		t.Helper()
		vulnID, _ := s.UpsertVulnerability(ctx, "nvd", cve, nil, "CVE", "HIGH", "", "x")
		compID, err := s.UpsertComponent(ctx, repoID, "refs/heads/main", tip, purl, scope, scanID)
		if err != nil {
			t.Fatal(err)
		}
		matchID, _ := s.UpsertVulnMatch(ctx, compID, vulnID, scanID, "trivy", "HIGH", "")
		if _, err := s.OpenTriage(ctx, repoID, "refs/heads/main", matchID); err != nil {
			t.Fatal(err)
		}
	}
	add("tip1", "pkg:npm/a@1", "indirect", "CVE-A")
	add("tip0", "pkg:npm/old@1", "", "CVE-OLD") // as scanned before §8.10

	scopes := func() map[string]string {
		ms, err := s.VulnMatchesForRepo(ctx, repoID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, m := range ms {
			out[m.SourceID] = m.Scope
		}
		items, _ := s.ListPendingTriage(ctx)
		for _, it := range items {
			if it.Scope != out[it.SourceID] {
				t.Errorf("triage item %s scope = %q, match says %q", it.SourceID, it.Scope, out[it.SourceID])
			}
		}
		return out
	}
	if got := scopes(); got["CVE-A"] != "indirect" || got["CVE-OLD"] != "unknown" {
		t.Fatalf("scopes = %v, want indirect and unknown", got)
	}
	if owed, err := s.ReposWithUnscopedComponents(ctx); err != nil || len(owed) != 1 || owed[0] != repoID {
		t.Fatalf("unscoped = %v, %v; want the repo", owed, err)
	}
	// A rescan of the same tip re-classifies its row.
	add("tip1", "pkg:npm/a@1", "direct", "CVE-A")
	if err := s.SettleComponentScopes(ctx, repoID); err != nil {
		t.Fatal(err)
	}
	if got := scopes(); got["CVE-A"] != "direct" || got["CVE-OLD"] != "unknown" {
		t.Fatalf("after rescan scopes = %v", got)
	}
	if owed, _ := s.ReposWithUnscopedComponents(ctx); len(owed) != 0 {
		t.Fatalf("still owed after settling: %v", owed)
	}
}

// Own-CVE checks on real Postgres (§8.10): replaced per run, kept in order,
// and a repo counts as checked once it has any.
func TestPG_OwnCVEChecks(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	a, _ := s.UpsertRepo(ctx, "https://github.com/o/a", "/m/a.git")
	b, _ := s.UpsertRepo(ctx, "https://github.com/o/b", "/m/b.git")
	if never, err := s.ReposWithoutOwnCheck(ctx); err != nil || len(never) != 2 {
		t.Fatalf("never checked = %v, %v; want both", never, err)
	}
	first := []core.OwnCheck{
		{Ref: "refs/heads/main", Tip: "t0", Manifest: "go.mod", Note: "no version"},
		{Ref: "refs/tags/v1.1.0", Tip: "t2", Manifest: "go.mod", PURL: "pkg:golang/x@v1.1.0", VersionFrom: "tag"},
		{Ref: "refs/tags/v1.0.0", Tip: "t1", Manifest: "go.mod", PURL: "pkg:golang/x@v1.0.0", VersionFrom: "tag"},
	}
	if err := s.ReplaceOwnCVEChecks(ctx, a, first); err != nil {
		t.Fatal(err)
	}
	got, err := s.OwnCVEChecks(ctx, a)
	if err != nil || len(got) != 3 || got[1].Ref != "refs/tags/v1.1.0" || got[1].PURL != "pkg:golang/x@v1.1.0" ||
		got[2].Tip != "t1" || got[0].Note != "no version" || got[0].CheckedAt.IsZero() {
		t.Fatalf("checks = %+v, %v", got, err)
	}
	if err := s.ReplaceOwnCVEChecks(ctx, a, first[:1]); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.OwnCVEChecks(ctx, a); len(got) != 1 {
		t.Fatalf("after replace: %+v", got)
	}
	if never, _ := s.ReposWithoutOwnCheck(ctx); len(never) != 1 || never[0] != b {
		t.Fatalf("never checked = %v, want only %d", never, b)
	}
}

// The retention sweep's delete on real Postgres (spec §5.9).
func TestPG_DeleteAccessEventsBefore(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	repo, _ := s.UpsertRepo(ctx, "https://github.com/o/r", "/m/r.git")
	for range 3 {
		if err := s.InsertAccessEvent(ctx, core.Access{RepoID: repo, SourceIP: "192.0.2.1", Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.DeleteAccessEventsBefore(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("deleted %d fresh events, %v", n, err)
	}
	if n, err := s.DeleteAccessEventsBefore(ctx, time.Now().Add(time.Hour)); err != nil || n != 3 {
		t.Fatalf("deleted %d, %v; want 3", n, err)
	}
}

// fetched_commits on real Postgres (spec §5.9): one upsert per fetch, by user
// or by IP, counted on repeat; the retention delete; a user's rows go with
// the user.
func TestPG_FetchedCommits(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	repo, _ := s.UpsertRepo(ctx, "https://github.com/o/r", "/m/r.git")
	uid, err := s.CreateUser(ctx, auth.NewUser{Name: "Pat", Email: "pat@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	items := []core.FetchedItem{{Ref: "refs/heads/main", Commit: "c1"}, {Ref: "refs/tags/v1", Commit: "c0"}, {Commit: "c9"}}
	for _, f := range []core.Fetch{
		{RepoID: repo, UserID: uid, Items: items},
		{RepoID: repo, UserID: uid, Items: items[:1]},
		{RepoID: repo, SourceIP: "192.0.2.7", Items: items[:1]},
	} {
		if err := s.RecordFetch(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.FetchedCommitsForRepo(ctx, repo)
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if r := rows[0]; r.UserID != uid || r.Ref != "refs/heads/main" || r.Count != 2 || r.LastAt.Before(r.FirstAt) {
		t.Errorf("main by pat = %+v", r)
	}
	if r := rows[2]; r.Ref != "" || r.Commit != "c9" || r.Count != 1 {
		t.Errorf("unreferenced object = %+v", r)
	}
	if r := rows[3]; r.UserID != 0 || r.SourceIP != "192.0.2.7" {
		t.Errorf("anonymous = %+v", r)
	}

	if n, err := s.DeleteFetchedCommitsBefore(ctx, time.Now().Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("deleted %d fresh rows, %v", n, err)
	}

	// Lookup (spec §5.9) by person, by repo, by both.
	if got, err := s.LookupFetches(ctx, core.FetchQuery{UserID: uid}); err != nil || len(got) != 3 || got[0].RepoID != repo || got[0].ID == 0 {
		t.Errorf("by person = %+v, %v", got, err)
	}
	if got, _ := s.LookupFetches(ctx, core.FetchQuery{RepoID: repo}); len(got) != 4 {
		t.Errorf("by repo = %+v", got)
	}
	if got, _ := s.LookupFetches(ctx, core.FetchQuery{RepoID: repo + 1, UserID: uid}); len(got) != 0 {
		t.Errorf("other repo = %+v", got)
	}

	// Security officer flag: people only; a deleted person loses it.
	if ok, err := s.SetSecurityOfficer(ctx, uid, true); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if a, _, _ := s.AccountByID(ctx, uid); !a.SecurityOfficer {
		t.Error("flag not stored")
	}
	bot, _ := s.CreateUser(ctx, auth.NewUser{Name: "bot", Role: auth.RoleViewer, Kind: auth.KindRobot})
	if ok, _ := s.SetSecurityOfficer(ctx, bot, true); ok {
		t.Error("a robot became security officer")
	}
	if ok, err := s.DeleteUser(ctx, uid, time.Now()); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if rows, _ := s.FetchedCommitsForRepo(ctx, repo); len(rows) != 1 {
		t.Errorf("after the user is gone: %+v", rows)
	}
	if n, err := s.DeleteFetchedCommitsBefore(ctx, time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("deleted %d, %v; want 1", n, err)
	}
}
