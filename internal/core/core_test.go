package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/settings"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fakeMirror struct {
	dir       string
	created   bool
	err       error
	calls     int32
	hidden    []string // last refs passed to SetHiddenRefs
	hideCalls int32
	hideErr   error
}

func (f *fakeMirror) EnsurePresent(_ context.Context, _ git.RepoRef) (string, bool, error) {
	atomic.AddInt32(&f.calls, 1)
	return f.dir, f.created, f.err
}
func (f *fakeMirror) UpstreamURL(ref git.RepoRef) string { return "https://" + ref.String() }
func (f *fakeMirror) SetHiddenRefs(_ context.Context, _ string, refs []string) error {
	atomic.AddInt32(&f.hideCalls, 1)
	f.hidden = refs
	return f.hideErr
}

type fakeStore struct {
	repoID   int64
	upErr    error
	upserts  int
	upstream string
	events   []Access
	insErr   error
	verdict  Verdict
	verdErr  error

	// #24 tombstone: when tombstoned, LookupRepo reports the repo as removal-pending.
	tombstoned bool
	lookErr    error
	lookups    int
}

func (f *fakeStore) UpsertRepo(_ context.Context, upstreamURL, _ string) (int64, error) {
	f.upserts++
	f.upstream = upstreamURL
	return f.repoID, f.upErr
}
func (f *fakeStore) InsertAccessEvent(_ context.Context, a Access) error {
	f.events = append(f.events, a)
	return f.insErr
}
func (f *fakeStore) ResolveVerdict(_ context.Context, _ int64) (Verdict, error) {
	return f.verdict, f.verdErr
}
func (f *fakeStore) LookupRepo(_ context.Context, _ string) (int64, bool, bool, error) {
	f.lookups++
	if f.lookErr != nil {
		return 0, false, false, f.lookErr
	}
	if f.tombstoned {
		return f.repoID, true, true, nil
	}
	return 0, false, false, nil // not found = normal lazy-mirror path
}

type fakeEnqueuer struct{ reqs []ScanRequest }

func (f *fakeEnqueuer) Enqueue(r ScanRequest) { f.reqs = append(f.reqs, r) }

func TestAdmit_UploadPackAllowedAndRecordsRepo(t *testing.T) {
	fm := &fakeMirror{dir: "/mirrors/github.com/o/r.git"}
	fs := &fakeStore{repoID: 7}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "github.com", Path: "o/r"}, git.VerbUploadPack, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if !adm.Allowed || adm.RepoPath != fm.dir || adm.RepoID != 7 {
		t.Fatalf("admission = %+v", adm)
	}
	if fm.calls != 1 {
		t.Errorf("EnsurePresent calls = %d, want 1", fm.calls)
	}
	if fs.upserts != 1 || fs.upstream != "https://github.com/o/r" {
		t.Errorf("repo upsert = %d, upstream %q", fs.upserts, fs.upstream)
	}
}

// TestAdmit_TombstonedRepoBlockedBeforeEnsure is the #24 guard: a repo with a
// pending removal must be blocked at the gate BEFORE EnsurePresent, so tulli
// neither serves the about-to-be-deleted content nor re-mirrors it.
func TestAdmit_TombstonedRepoBlockedBeforeEnsure(t *testing.T) {
	fm := &fakeMirror{dir: "/mirrors/github.com/o/r.git"}
	fs := &fakeStore{repoID: 9, tombstoned: true}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "github.com", Path: "o/r"}, git.VerbUploadPack, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if adm.Allowed {
		t.Fatal("a tombstoned repo must be blocked")
	}
	if !strings.Contains(adm.BlockMsg, "being removed") {
		t.Errorf("block msg = %q, want it to mention removal", adm.BlockMsg)
	}
	if adm.RepoID != 9 {
		t.Errorf("RepoID = %d, want 9 (for audit)", adm.RepoID)
	}
	if fm.calls != 0 {
		t.Errorf("EnsurePresent calls = %d, want 0 — must not re-mirror a repo being removed", fm.calls)
	}
	if fs.upserts != 0 {
		t.Errorf("upserts = %d, want 0 — a tombstoned repo must not be re-upserted", fs.upserts)
	}
}

// TestAdmit_LookupErrorFailsOpen: a tombstone-lookup error must not take down the
// fetch (availability), it proceeds to ensure+serve like the other gate failures.
func TestAdmit_LookupErrorFailsOpen(t *testing.T) {
	fm := &fakeMirror{dir: "/mirrors/h/o/r.git"}
	fs := &fakeStore{repoID: 3, lookErr: errors.New("db down")}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbUploadPack, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if !adm.Allowed || fm.calls != 1 {
		t.Fatalf("lookup error should fail open and serve; adm=%+v calls=%d", adm, fm.calls)
	}
}

func TestAdmit_ReceivePackRefused(t *testing.T) {
	fm := &fakeMirror{dir: "unused"}
	fs := &fakeStore{}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbReceivePack, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if adm.Allowed {
		t.Fatal("receive-pack (push) must be refused — read-only proxy")
	}
	if fm.calls != 0 || fs.upserts != 0 {
		t.Errorf("a refused push must touch neither mirror (%d) nor store (%d)", fm.calls, fs.upserts)
	}
	if !strings.Contains(adm.BlockMsg, "read-only") {
		t.Errorf("BlockMsg = %q, want it to mention read-only", adm.BlockMsg)
	}
}

func TestAdmit_MirrorErrorPropagates(t *testing.T) {
	g := New(&fakeMirror{err: errors.New("upstream gone")}, &fakeStore{}, nil, discardLogger())
	if _, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous); err == nil {
		t.Fatal("want mirror error propagated")
	}
}

// A store failure must not fail the fetch — we serve without an audit id.
func TestAdmit_StoreErrorStillServes(t *testing.T) {
	fm := &fakeMirror{dir: "/m/x.git"}
	fs := &fakeStore{upErr: errors.New("db down")}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
	if err != nil {
		t.Fatalf("store error must not fail admit: %v", err)
	}
	if !adm.Allowed || adm.RepoPath != fm.dir {
		t.Fatalf("should still serve: %+v", adm)
	}
	if adm.RepoID != 0 {
		t.Errorf("RepoID = %d, want 0 when the store failed", adm.RepoID)
	}
}

func TestAdmit_RepoWideQuarantineBlocks(t *testing.T) {
	fm := &fakeMirror{dir: "/m/x.git"}
	fs := &fakeStore{repoID: 7, verdict: Verdict{RepoBlocked: true, Reason: "3 HIGH secrets (gitleaks)"}}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if adm.Allowed {
		t.Fatal("repo-wide QUARANTINED must block")
	}
	if !strings.Contains(adm.BlockMsg, "QUARANTINED") || !strings.Contains(adm.BlockMsg, "3 HIGH secrets") {
		t.Errorf("BlockMsg = %q, want it to mention QUARANTINED and the reason", adm.BlockMsg)
	}
	if adm.RepoID != 7 {
		t.Errorf("RepoID = %d, want 7 (block still attributed for audit)", adm.RepoID)
	}
	if fm.hideCalls != 0 {
		t.Errorf("a repo-wide block should not touch hideRefs (got %d calls)", fm.hideCalls)
	}
}

func TestAdmit_RefLevelQuarantineHidesAndServes(t *testing.T) {
	fm := &fakeMirror{dir: "/m/x.git"}
	fs := &fakeStore{repoID: 7, verdict: Verdict{HiddenRefs: []string{"refs/heads/evil", "refs/tags/bad"}}}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if !adm.Allowed || adm.RepoPath != fm.dir {
		t.Fatalf("ref-level quarantine should still serve the repo: %+v", adm)
	}
	if fm.hideCalls != 1 {
		t.Fatalf("SetHiddenRefs calls = %d, want 1", fm.hideCalls)
	}
	if len(fm.hidden) != 2 || fm.hidden[0] != "refs/heads/evil" || fm.hidden[1] != "refs/tags/bad" {
		t.Errorf("hidden refs = %v, want the two quarantined refs", fm.hidden)
	}
}

// If we cannot hide a known-bad ref, serving would leak it — fail closed.
func TestAdmit_HideRefsFailureFailsClosed(t *testing.T) {
	fm := &fakeMirror{dir: "/m/x.git", hideErr: errors.New("git config broke")}
	fs := &fakeStore{repoID: 7, verdict: Verdict{HiddenRefs: []string{"refs/heads/evil"}}}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if adm.Allowed {
		t.Fatal("a hideRefs reconcile failure must block, not leak the ref")
	}
}

// A transient verdict-query failure fails open (availability) — logged, serves.
func TestAdmit_VerdictErrorFailsOpen(t *testing.T) {
	fm := &fakeMirror{dir: "/m/x.git"}
	fs := &fakeStore{repoID: 7, verdErr: errors.New("db hiccup")}
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
	if err != nil {
		t.Fatalf("verdict error must not fail admit: %v", err)
	}
	if !adm.Allowed {
		t.Fatal("verdict-query failure should fail open (serve), not block")
	}
}

func TestAdmit_CleanServesWithoutHiding(t *testing.T) {
	fm := &fakeMirror{dir: "/m/x.git"}
	fs := &fakeStore{repoID: 7} // zero-value Verdict = clean
	g := New(fm, fs, nil, discardLogger())

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if !adm.Allowed {
		t.Fatal("a clean repo must serve")
	}
	if fm.hideCalls != 0 {
		t.Errorf("clean repo should not reconcile hideRefs (got %d)", fm.hideCalls)
	}
}

// Fail-open-once: a freshly-created mirror owes exactly one async scan; a
// warm-cache hit (created == false) owes none. Admit only hands the scan back —
// it must not enqueue before the fetch is served (FinishAudit does that).
func TestAdmit_OwesScanOnlyOnCreate(t *testing.T) {
	admit := func(t *testing.T, created bool, fs *fakeStore) (Admission, *fakeEnqueuer) {
		t.Helper()
		enq := &fakeEnqueuer{}
		g := New(&fakeMirror{dir: "/m/x.git", created: created}, fs, enq, discardLogger())
		adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Anonymous)
		if err != nil {
			t.Fatal(err)
		}
		if len(enq.reqs) != 0 {
			t.Fatalf("Admit must not enqueue before serving; got %+v", enq.reqs)
		}
		return adm, enq
	}
	t.Run("created", func(t *testing.T) {
		adm, _ := admit(t, true, &fakeStore{repoID: 7})
		if adm.Scan == nil || adm.Scan.RepoID != 7 || adm.Scan.RepoPath != "/m/x.git" {
			t.Fatalf("Scan = %+v, want a scan of repo 7", adm.Scan)
		}
	})
	t.Run("cache hit", func(t *testing.T) {
		if adm, _ := admit(t, false, &fakeStore{repoID: 7}); adm.Scan != nil {
			t.Fatalf("cache hit must not owe a scan; got %+v", adm.Scan)
		}
	})
	t.Run("quarantined repo owes no scan", func(t *testing.T) {
		if adm, _ := admit(t, true, &fakeStore{repoID: 7, verdict: Verdict{RepoBlocked: true}}); adm.Scan != nil {
			t.Fatalf("a blocked repo should not owe a fetch-triggered scan; got %+v", adm.Scan)
		}
	})
}

// The owed scan is enqueued by FinishAudit, i.e. only after the fetch was served.
func TestFinishAudit_EnqueuesOwedScan(t *testing.T) {
	enq := &fakeEnqueuer{}
	g := New(&fakeMirror{}, &fakeStore{}, enq, discardLogger())
	g.FinishAudit(context.Background(), Access{RepoID: 7, Status: 200})
	if len(enq.reqs) != 0 {
		t.Fatalf("no owed scan, nothing to enqueue; got %+v", enq.reqs)
	}
	g.FinishAudit(context.Background(), Access{RepoID: 7, Status: 200, Scan: &ScanRequest{RepoID: 7, RepoPath: "/m/x.git"}})
	if len(enq.reqs) != 1 || enq.reqs[0].RepoID != 7 {
		t.Fatalf("enqueued = %+v, want one scan of repo 7", enq.reqs)
	}
}

func TestFinishAudit_RecordsEvent(t *testing.T) {
	fs := &fakeStore{}
	g := New(&fakeMirror{}, fs, nil, discardLogger())
	g.FinishAudit(context.Background(), Access{RepoID: 7, SourceIP: "1.2.3.4", Status: 200, Bytes: 42})
	if len(fs.events) != 1 || fs.events[0].RepoID != 7 || fs.events[0].Bytes != 42 {
		t.Fatalf("events = %+v", fs.events)
	}
}

func TestFinishAudit_SkipsWhenNoRepoID(t *testing.T) {
	fs := &fakeStore{}
	g := New(&fakeMirror{}, fs, nil, discardLogger())
	g.FinishAudit(context.Background(), Access{RepoID: 0, Status: 200})
	if len(fs.events) != 0 {
		t.Fatalf("no event should be recorded without a repo id; got %+v", fs.events)
	}
}

// The resolved principal is stamped onto every admission (allow or block) so the
// audit trail attributes the fetch to a user (stage 6a).
func TestAdmit_StampsIdentity(t *testing.T) {
	g := New(&fakeMirror{dir: "/m/x.git"}, &fakeStore{repoID: 7}, nil, discardLogger())
	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs,
		auth.Identity{UserID: 42, Login: "ci-bot", Role: auth.RoleViewer, Kind: auth.KindRobot})
	if err != nil {
		t.Fatal(err)
	}
	if adm.UserID != 42 {
		t.Errorf("served admission UserID = %d, want 42", adm.UserID)
	}

	// Even a blocked admission carries the principal.
	gb := New(&fakeMirror{dir: "/m/x.git"}, &fakeStore{repoID: 7, verdict: Verdict{RepoBlocked: true}}, nil, discardLogger())
	badm, err := gb.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbInfoRefs, auth.Identity{UserID: 9})
	if err != nil {
		t.Fatal(err)
	}
	if badm.Allowed || badm.UserID != 9 {
		t.Errorf("blocked admission = %+v, want !Allowed with UserID 9", badm)
	}
}

// An upstream host outside the allowlist is refused before the gate looks up
// the store or clones anything; listed hosts proceed as usual.
func TestAdmit_UpstreamHostAllowlist(t *testing.T) {
	allow := settings.Static{Hosts: []string{"github.com"}}

	fm := &fakeMirror{dir: "/mirrors/x.git"}
	fs := &fakeStore{repoID: 1}
	g := New(fm, fs, nil, discardLogger()).WithSettings(allow)
	for _, host := range []string{"192.168.1.10", "localhost:3000", "gitlab.com"} {
		adm, err := g.Admit(context.Background(), git.RepoRef{Host: host, Path: "o/r"}, git.VerbUploadPack, auth.Anonymous)
		if err != nil {
			t.Fatal(err)
		}
		if adm.Allowed || !strings.Contains(adm.BlockMsg, "not an upstream") {
			t.Fatalf("%s: admission = %+v, want refused", host, adm)
		}
	}
	if fm.calls != 0 || fs.lookups != 0 || fs.upserts != 0 {
		t.Fatalf("refused hosts reached the mirror/store: ensure=%d lookups=%d upserts=%d", fm.calls, fs.lookups, fs.upserts)
	}

	adm, err := g.Admit(context.Background(), git.RepoRef{Host: "GitHub.com", Path: "o/r"}, git.VerbUploadPack, auth.Anonymous)
	if err != nil || !adm.Allowed {
		t.Fatalf("listed host: admission = %+v, err %v, want allowed", adm, err)
	}
}

// fetch_records = off (spec §5.9): the access event keeps the repo, status
// and size, but neither the person nor the source IP; notify keeps both.
func TestFinishAudit_FetchRecordsOff(t *testing.T) {
	mode := "off"
	fs := &fakeStore{}
	g := New(&fakeMirror{}, fs, nil, discardLogger()).WithFetchRecords(func() string { return mode })
	g.FinishAudit(context.Background(), Access{RepoID: 7, UserID: 3, SourceIP: "1.2.3.4", Status: 200, Bytes: 42})
	mode = "notify"
	g.FinishAudit(context.Background(), Access{RepoID: 7, UserID: 3, SourceIP: "1.2.3.4", Status: 200, Bytes: 42})
	if len(fs.events) != 2 {
		t.Fatalf("events = %+v", fs.events)
	}
	if e := fs.events[0]; e.UserID != 0 || e.SourceIP != "" || e.RepoID != 7 || e.Bytes != 42 {
		t.Errorf("off kept %+v", e)
	}
	if e := fs.events[1]; e.UserID != 3 || e.SourceIP != "1.2.3.4" {
		t.Errorf("notify dropped the person: %+v", e)
	}
}

type recFetches struct{ got []Fetch }

func (r *recFetches) RecordFetch(_ context.Context, f Fetch) error {
	r.got = append(r.got, f)
	return nil
}

// What a fetch took is matched to the served refs (spec §5.9): an object to
// every ref at it, an unknown object to no ref, a want-ref to its ref. A user
// is the fetcher, else the source IP; with fetch_records = off nothing is
// recorded, and a fetch without a pack (Wants nil) neither.
func TestFinishAudit_RecordsWhatTheFetchTook(t *testing.T) {
	tips := map[string][]git.Tip{
		"c1": {{Ref: "refs/heads/main", Commit: "c1"}, {Ref: "refs/heads/dev", Commit: "c1"}},
		"t1": {{Ref: "refs/tags/v1", Commit: "c0"}},
		"c0": {{Ref: "refs/tags/v1", Commit: "c0"}},
	}
	mode := "notify"
	rec := &recFetches{}
	g := New(&fakeMirror{}, &fakeStore{}, nil, discardLogger()).WithFetchRecords(func() string { return mode }).
		WithFetchRecorder(rec, func(context.Context, string) (map[string][]git.Tip, error) { return tips, nil })
	w := &git.Wants{OIDs: []string{"c1", "t1", "c9"}, Refs: []string{"refs/tags/v1"}}

	g.FinishAudit(context.Background(), Access{RepoID: 7, UserID: 3, SourceIP: "192.0.2.1", Wants: w})
	g.FinishAudit(context.Background(), Access{RepoID: 7, SourceIP: "192.0.2.1", Wants: w})
	g.FinishAudit(context.Background(), Access{RepoID: 7, UserID: 3}) // no pack
	mode = "off"
	g.FinishAudit(context.Background(), Access{RepoID: 7, UserID: 3, SourceIP: "192.0.2.1", Wants: w})

	if len(rec.got) != 2 {
		t.Fatalf("recorded %d fetches, want 2: %+v", len(rec.got), rec.got)
	}
	want := []FetchedItem{{"refs/heads/main", "c1"}, {"refs/heads/dev", "c1"}, {"refs/tags/v1", "c0"}, {"", "c9"}}
	if f := rec.got[0]; f.UserID != 3 || f.SourceIP != "" || fmt.Sprint(f.Items) != fmt.Sprint(want) {
		t.Errorf("user's fetch = %+v", f)
	}
	if f := rec.got[1]; f.UserID != 0 || f.SourceIP != "192.0.2.1" {
		t.Errorf("anonymous fetch = %+v", f)
	}
}

// Held-back refs (spec §5.9): the fetch carries one line counting the
// quarantined refs, naming none; staged updates do not count.
func TestAdmit_HeldBackNotice(t *testing.T) {
	admit := func(g *Gatekeeper) []string {
		t.Helper()
		adm, err := g.Admit(context.Background(), git.RepoRef{Host: "h", Path: "o/r"}, git.VerbUploadPack, auth.Anonymous)
		if err != nil || !adm.Allowed {
			t.Fatalf("admit: %+v %v", adm, err)
		}
		return adm.Notices
	}
	hidden := []string{"refs/heads/leak-AKIA", "refs/tags/bad", git.StagingNamespace + "incoming/refs/heads/x"}
	g := New(&fakeMirror{dir: "/m/x.git"}, &fakeStore{repoID: 7, verdict: Verdict{HiddenRefs: hidden}}, nil, discardLogger())
	got := admit(g)
	if len(got) != 1 || got[0] != "tulli: 2 refs of this repo are held back (quarantined); the repo's page in tulli lists why" {
		t.Errorf("notice without a web URL = %q", got)
	}
	g.WithSettings(settings.Static{WebURL: "https://tulli.example/"})
	if got := admit(g); len(got) != 1 || got[0] != "tulli: 2 refs of this repo are held back (quarantined): https://tulli.example/repos/7" {
		t.Errorf("notice = %q", got)
	} else if strings.Contains(got[0], "AKIA") || strings.Contains(got[0], "refs/") {
		t.Errorf("the notice names a ref: %q", got[0])
	}
	one := New(&fakeMirror{dir: "/m/x.git"}, &fakeStore{repoID: 7, verdict: Verdict{HiddenRefs: hidden[1:]}}, nil, discardLogger())
	if got := admit(one); len(got) != 1 || !strings.HasPrefix(got[0], "tulli: 1 ref of this repo is held back") {
		t.Errorf("one ref = %q", got)
	}
	staged := New(&fakeMirror{dir: "/m/x.git"}, &fakeStore{repoID: 7, verdict: Verdict{HiddenRefs: hidden[2:]}}, nil, discardLogger())
	if got := admit(staged); len(got) != 0 {
		t.Errorf("only a staged update held back: %q", got)
	}
}
