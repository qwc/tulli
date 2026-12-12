package mirror

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/scan"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

func TestRefresher_Due(t *testing.T) {
	r := NewRefresher(nil, nil, nil, nil, RefreshConfig{Interval: 24 * time.Hour, AgeOut: 90 * 24 * time.Hour}, discardLogger())
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	maxJitter := r.cfg.Interval / 10
	cases := []struct {
		name string
		c    core.RefreshCandidate
		want bool
	}{
		{"fresh clone is not due", core.RefreshCandidate{FirstSeen: now.Add(-time.Hour)}, false},
		{"clone a day+jitter ago is due", core.RefreshCandidate{FirstSeen: now.Add(-day - maxJitter)}, true},
		{"refreshed recently", core.RefreshCandidate{FirstSeen: now.Add(-10 * day), LastPulled: now.Add(-day), LastRefreshed: now.Add(-time.Hour)}, false},
		{"refreshed a day+jitter ago", core.RefreshCandidate{FirstSeen: now.Add(-10 * day), LastPulled: now.Add(-day), LastRefreshed: now.Add(-day - maxJitter)}, true},
		{"update now beats the interval", core.RefreshCandidate{FirstSeen: now.Add(-time.Hour), LastRefreshed: now, RefreshRequested: now}, true},
		{"nobody pulled for 91 days", core.RefreshCandidate{FirstSeen: now.Add(-200 * day), LastPulled: now.Add(-91 * day), LastRefreshed: now.Add(-2 * day)}, false},
		{"update now beats the age-out", core.RefreshCandidate{FirstSeen: now.Add(-200 * day), LastPulled: now.Add(-91 * day), RefreshRequested: now}, true},
	}
	for _, tc := range cases {
		if got := r.Due(tc.c, now); got != tc.want {
			t.Errorf("%s: Due = %v, want %v", tc.name, got, tc.want)
		}
	}

	// A failed refresh backs off, even for an explicit request.
	c := core.RefreshCandidate{RepoInfo: core.RepoInfo{ID: 7}, RefreshRequested: now}
	r.recordFailure(7, now)
	if r.Due(c, now.Add(time.Minute)) {
		t.Error("due one minute after a failure; want backoff")
	}
	if !r.Due(c, now.Add(6*time.Minute)) {
		t.Error("not due after the first backoff step")
	}
	r.recordFailure(7, now)
	if r.Due(c, now.Add(6*time.Minute)) {
		t.Error("second failure must back off longer")
	}
	r.clearFailure(7)
	if !r.Due(c, now) {
		t.Error("success must clear the backoff")
	}
}

func TestEligible(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	cooldown := 72 * time.Hour
	base := core.RefUpdate{Ref: "refs/heads/main", NewSHA: "x", State: core.UpdateStaged, ScanState: core.ScanClean,
		FirstSeenAt: now.Add(-73 * time.Hour)}
	blocked := core.Verdict{HiddenRefs: []string{git.IncomingRef("refs/heads/main")}}
	with := func(f func(*core.RefUpdate)) core.RefUpdate { u := base; f(&u); return u }
	cases := []struct {
		name string
		u    core.RefUpdate
		v    core.Verdict
		want bool
	}{
		{"cooled down and clean", base, core.Verdict{}, true},
		{"still cooling down", with(func(u *core.RefUpdate) { u.FirstSeenAt = now.Add(-time.Hour) }), core.Verdict{}, false},
		{"promote now skips the cooldown", with(func(u *core.RefUpdate) { u.FirstSeenAt = now; u.PromoteNow = true }), core.Verdict{}, true},
		{"scan pending", with(func(u *core.RefUpdate) { u.ScanState = core.ScanPending }), core.Verdict{}, false},
		{"promote now still needs the scan", with(func(u *core.RefUpdate) { u.ScanState = core.ScanPending; u.PromoteNow = true }), core.Verdict{}, false},
		{"unwaived finding on staging ref", base, blocked, false},
		{"promote now never beats a finding", with(func(u *core.RefUpdate) { u.PromoteNow = true }), blocked, false},
		{"held tag move", with(func(u *core.RefUpdate) { u.State = core.UpdateHeld }), core.Verdict{}, false},
		{"served ref quarantined is not our business", base, core.Verdict{HiddenRefs: []string{"refs/heads/main"}}, true},
	}
	for _, tc := range cases {
		if got := Eligible(tc.u, tc.v, cooldown, now); got != tc.want {
			t.Errorf("%s: Eligible = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// --- end-to-end over real git: refresh → scan → cooldown → promote ---

// secretScanner reports a HIGH finding for every commit in its set that the
// scanned range would reach — a stand-in for gitleaks that the test controls.
type secretScanner struct {
	mu      sync.Mutex
	secrets map[string]string // commit -> fingerprint
	ranges  []string
}

func (s *secretScanner) Name() string                { return "gitleaks" }
func (s *secretScanner) Descriptor() scan.Descriptor { return scan.Descriptor{Lane: scan.Fast} }
func (s *secretScanner) Scan(ctx context.Context, scope scan.ScanScope) (scan.ScanResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ranges = append(s.ranges, scope.Range)
	// Resolve the range like gitleaks would (git log <range>).
	out, err := exec.CommandContext(ctx, "git", append([]string{"--git-dir", scope.RepoPath, "rev-list"},
		strings.Fields(scope.Range)...)...).Output()
	if err != nil {
		return scan.ScanResult{}, err
	}
	var res scan.ScanResult
	for _, c := range strings.Fields(string(out)) {
		if fp, ok := s.secrets[c]; ok {
			res.Findings = append(res.Findings, verdict.Finding{
				Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: c, Fingerprint: fp, RuleID: "test",
			})
		}
	}
	return res, nil
}

type refreshEnv struct {
	t        *testing.T
	ctx      context.Context
	upstream string
	mirror   string
	st       *store.Mem
	repo     int64
	r        *Refresher
	scanner  *secretScanner
	deep     *countEnqueuer
	now      time.Time
}

type countEnqueuer struct {
	mu sync.Mutex
	n  int
}

func (c *countEnqueuer) Enqueue(core.ScanRequest) { c.mu.Lock(); c.n++; c.mu.Unlock() }

func newRefreshEnv(t *testing.T) *refreshEnv {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	base := t.TempDir()
	e := &refreshEnv{t: t, ctx: context.Background(), upstream: filepath.Join(base, "up"),
		mirror: filepath.Join(base, "m.git"), st: store.NewMem(),
		scanner: &secretScanner{secrets: map[string]string{}}, deep: &countEnqueuer{},
		now: time.Now()}
	if err := os.MkdirAll(e.upstream, 0o755); err != nil {
		t.Fatal(err)
	}
	e.git("init", "-q", "-b", "main", ".")
	e.commit("one")
	e.git("tag", "v1")
	if out, err := exec.Command("git", "clone", "-q", "--bare", e.upstream, e.mirror).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	var err error
	if e.repo, err = e.st.UpsertRepo(e.ctx, e.upstream, e.mirror); err != nil {
		t.Fatal(err)
	}

	rec := NewReconciler(e.st, discardLogger())
	worker := scan.NewWorker(e.scanner, e.st, git.RefsContaining, rec, discardLogger())
	ctx, cancel := context.WithCancel(e.ctx)
	t.Cleanup(cancel)
	go worker.Run(ctx)

	e.r = NewRefresher(e.st, worker, e.deep, rec, RefreshConfig{Cooldown: 72 * time.Hour}, discardLogger())
	e.r.now = func() time.Time { return e.now }
	return e
}

func (e *refreshEnv) git(args ...string) string {
	e.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = e.upstream
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (e *refreshEnv) commit(name string) string {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.upstream, name+".txt"), []byte(name), 0o644); err != nil {
		e.t.Fatal(err)
	}
	e.git("add", "-A")
	e.git("commit", "-q", "-m", name)
	return e.git("rev-parse", "HEAD")
}

func (e *refreshEnv) served(ref string) string {
	e.t.Helper()
	out, err := exec.Command("git", "--git-dir", e.mirror, "for-each-ref", "--format=%(objectname)", ref).Output()
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// refresh forces a refresh now ("update now") and waits for the scan worker.
func (e *refreshEnv) refresh() {
	e.t.Helper()
	if _, err := e.st.RequestRefresh(e.ctx, e.repo, e.now); err != nil {
		e.t.Fatal(err)
	}
	e.r.Sweep(e.ctx)
	deadline := time.Now().Add(10 * time.Second)
	for {
		open, err := e.st.OpenRefUpdates(e.ctx, e.repo)
		if err != nil {
			e.t.Fatal(err)
		}
		pending := false
		for _, u := range open {
			pending = pending || u.ScanState == core.ScanPending
		}
		if !pending {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("scan did not finish: %+v", open)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (e *refreshEnv) open(ref string) core.RefUpdate {
	e.t.Helper()
	open, err := e.st.OpenRefUpdates(e.ctx, e.repo)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, u := range open {
		if u.Ref == ref {
			return u
		}
	}
	e.t.Fatalf("no open update for %s in %+v", ref, open)
	return core.RefUpdate{}
}

func (e *refreshEnv) noOpen() {
	e.t.Helper()
	if open, _ := e.st.OpenRefUpdates(e.ctx, e.repo); len(open) != 0 {
		e.t.Fatalf("open updates left: %+v", open)
	}
}

func TestRefresher_CooldownThenPromote(t *testing.T) {
	e := newRefreshEnv(t)
	oldMain := e.served("refs/heads/main")
	two := e.commit("two")

	e.refresh()
	u := e.open("refs/heads/main")
	if u.Kind != core.RefFastForward || u.ScanState != core.ScanClean || u.State != core.UpdateStaged {
		t.Fatalf("update = %+v", u)
	}
	if e.served("refs/heads/main") != oldMain {
		t.Fatal("a refresh must not move the served ref")
	}
	// Only the new commits were scanned.
	if got := e.scanner.ranges; len(got) != 1 || !strings.Contains(got[0], git.IncomingRef("refs/heads/main")) ||
		!strings.Contains(got[0], "--not --branches --tags") {
		t.Fatalf("scan ranges = %q", got)
	}

	// Inside the cooldown nothing is promoted, however often the sweep runs.
	e.now = e.now.Add(71 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/main") != oldMain {
		t.Fatal("promoted before the cooldown elapsed")
	}

	e.now = e.now.Add(2 * time.Hour)
	e.r.Sweep(e.ctx)
	if got := e.served("refs/heads/main"); got != two {
		t.Fatalf("served main = %s, want promoted %s", got, two)
	}
	e.noOpen()
	if e.deep.n != 1 {
		t.Fatalf("deep scans after a branch promotion = %d, want 1", e.deep.n)
	}
}

// A newer upstream change restarts the clock: an attacker can't push early to
// "age" a payload.
func TestRefresher_NewerChangeRestartsCooldown(t *testing.T) {
	e := newRefreshEnv(t)
	oldMain := e.served("refs/heads/main")
	e.commit("two")
	e.refresh()

	e.now = e.now.Add(48 * time.Hour)
	three := e.commit("three")
	e.refresh()

	e.now = e.now.Add(48 * time.Hour) // 96h after "two", 48h after "three"
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/main") != oldMain {
		t.Fatal("promoted the newer change before its own cooldown")
	}
	e.now = e.now.Add(25 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/main") != three {
		t.Fatal("newer change not promoted after its cooldown")
	}
}

// §8.9 rule 2: a HIGH finding in the new commits holds the update back; a
// waiver (override on the staging ref) makes it eligible again.
func TestRefresher_FindingBlocksUntilWaived(t *testing.T) {
	e := newRefreshEnv(t)
	oldMain := e.served("refs/heads/main")
	evil := e.commit("evil")
	e.scanner.secrets[evil] = "fp-evil"

	e.refresh()
	u := e.open("refs/heads/main")
	if u.ScanState != core.ScanFindings {
		t.Fatalf("scan state = %s, want FINDINGS", u.ScanState)
	}

	e.now = e.now.Add(100 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/main") != oldMain {
		t.Fatal("an update with a HIGH finding was promoted")
	}
	// Clients keep the last good tip, and the staged ref stays hidden.
	out, err := exec.Command("git", "ls-remote", e.mirror).CombinedOutput()
	if err != nil {
		t.Fatalf("ls-remote: %v\n%s", err, out)
	}
	if strings.Contains(string(out), evil) {
		t.Fatalf("the evil commit is advertised:\n%s", out)
	}

	// The reviewer waives the finding; the reconciler sweep recomputes.
	if err := e.st.InsertOverride(e.ctx, e.repo, git.IncomingRef("refs/heads/main"), "fp-evil", "test key, revoked", "reviewer"); err != nil {
		t.Fatal(err)
	}
	if err := verdict.RecomputeRepo(e.ctx, e.st, e.repo); err != nil {
		t.Fatal(err)
	}
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/main") != evil {
		t.Fatal("waived update not promoted")
	}
}

// §8.9 rule 3: a moved tag is held for a human, never auto-promoted.
type heldRecorder struct{ held []core.RefUpdate }

func (h *heldRecorder) TriageHeld(_ context.Context, u core.RefUpdate) error {
	h.held = append(h.held, u)
	return nil
}

func TestRefresher_MovedTagHeldUntilApproved(t *testing.T) {
	e := newRefreshEnv(t)
	told := &heldRecorder{}
	e.r.WithHeldNotifier(told)
	oldTag := e.served("refs/tags/v1")
	two := e.commit("two")
	e.git("tag", "-f", "v1", two)

	e.refresh()
	u := e.open("refs/tags/v1")
	if u.Kind != core.RefTagMove || u.State != core.UpdateHeld {
		t.Fatalf("tag update = %+v, want HELD TAG_MOVE", u)
	}
	// Reviewers hear about the held tag once (triage.pending, §5.2), and not
	// about the branch update that flows on its own.
	if len(told.held) != 1 || told.held[0].ID != u.ID {
		t.Fatalf("held notifications = %+v, want the tag update only", told.held)
	}
	e.refresh()
	if len(told.held) != 1 {
		t.Errorf("a second refresh notified again: %d", len(told.held))
	}
	e.now = e.now.Add(1000 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/tags/v1") != oldTag {
		t.Fatal("a moved tag was promoted without a human")
	}
	if e.served("refs/heads/main") != two {
		t.Fatal("the branch update next to it should still flow")
	}

	if ok, err := e.st.ApproveRefUpdate(e.ctx, u.ID, false, 0, "maintainer re-tagged, confirmed"); err != nil || !ok {
		t.Fatalf("approve: %v %v", ok, err)
	}
	e.r.Sweep(e.ctx)
	if e.served("refs/tags/v1") != two {
		t.Fatal("approved tag move not promoted")
	}
}

// Rule 4: new refs and deletions take the same path; promote-now skips the
// cooldown but nothing else.
func TestRefresher_CreateDeleteAndPromoteNow(t *testing.T) {
	e := newRefreshEnv(t)
	e.git("branch", "feature")
	e.refresh()
	e.now = e.now.Add(73 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/feature") == "" {
		t.Fatal("new branch not promoted after the cooldown")
	}

	e.git("branch", "-D", "feature")
	e.git("tag", "v2")
	e.refresh()
	del, tag := e.open("refs/heads/feature"), e.open("refs/tags/v2")
	if del.Kind != core.RefDelete || tag.Kind != core.RefCreate {
		t.Fatalf("kinds = %s / %s", del.Kind, tag.Kind)
	}
	if e.served("refs/tags/v2") != "" {
		t.Fatal("a new tag is visible before promotion")
	}
	if ok, err := e.st.ApproveRefUpdate(e.ctx, tag.ID, true, 0, "release needed today"); err != nil || !ok {
		t.Fatalf("promote now: %v %v", ok, err)
	}
	e.r.Sweep(e.ctx)
	if e.served("refs/tags/v2") == "" {
		t.Fatal("promote-now did not skip the cooldown")
	}
	if e.served("refs/heads/feature") == "" {
		t.Fatal("the deletion should still wait for its cooldown")
	}
	e.now = e.now.Add(73 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/feature") != "" {
		t.Fatal("deletion not promoted after the cooldown")
	}
	e.noOpen()
}

// Upstream going back to what is served closes the open update.
func TestRefresher_RevertedUpstreamSupersedes(t *testing.T) {
	e := newRefreshEnv(t)
	oldMain := e.served("refs/heads/main")
	e.commit("two")
	e.refresh()
	u := e.open("refs/heads/main")

	e.git("reset", "-q", "--hard", oldMain)
	e.refresh()
	e.noOpen()
	got, _, _ := e.st.RefUpdateByID(e.ctx, u.ID)
	if got.State != core.UpdateSuperseded {
		t.Fatalf("state = %s, want SUPERSEDED", got.State)
	}
}

// A repo-wide block stops promotion entirely.
func TestRefresher_RepoBlockStopsPromotion(t *testing.T) {
	e := newRefreshEnv(t)
	oldMain := e.served("refs/heads/main")
	e.commit("two")
	e.refresh()
	e.st.SetVerdict(e.repo, "", "QUARANTINED", "manual block")
	e.now = e.now.Add(100 * time.Hour)
	e.r.Sweep(e.ctx)
	if e.served("refs/heads/main") != oldMain {
		t.Fatal("promoted into a blocked repo")
	}
}
