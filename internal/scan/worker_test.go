package scan

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// stubScanner returns a fixed finding set regardless of scope.
type stubScanner struct {
	findings []verdict.Finding
	err      error
}

func (stubScanner) Name() string           { return "gitleaks" }
func (stubScanner) Descriptor() Descriptor { return Descriptor{Lane: Fast} }
func (s stubScanner) Scan(context.Context, ScanScope) (ScanResult, error) {
	return ScanResult{Findings: s.findings}, s.err
}

type recRec struct{ repoID int64 }

type recReconciler struct{ calls []recRec }

func (r *recReconciler) ReconcileRepo(_ context.Context, repoID int64, _ string) error {
	r.calls = append(r.calls, recRec{repoID})
	return nil
}

// The worker attributes a HIGH secret to the refs containing its commit, stores
// the findings, recomputes the verdict (QUARANTINED), and triggers reconcile.
func TestWorker_ScanQuarantinesAffectedRef(t *testing.T) {
	st := store.NewMem()
	rec := &recReconciler{}
	attr := func(_ context.Context, _, commit string) ([]string, error) {
		if commit != "C1" {
			t.Errorf("attributor got commit %q", commit)
		}
		return []string{"refs/heads/evil"}, nil
	}
	scanner := stubScanner{findings: []verdict.Finding{
		{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: "C1", Fingerprint: "fp1"},
	}}
	w := NewWorker(scanner, st, attr, rec, discardLogger())

	if err := w.process(context.Background(), core.ScanRequest{RepoID: 5, RepoPath: "/m/x.git"}); err != nil {
		t.Fatal(err)
	}

	// The affected ref is now quarantined (resolver reports it hidden).
	v, _ := st.ResolveVerdict(context.Background(), 5)
	if len(v.HiddenRefs) != 1 || v.HiddenRefs[0] != "refs/heads/evil" {
		t.Fatalf("hidden refs = %v, want [refs/heads/evil]", v.HiddenRefs)
	}
	if len(rec.calls) != 1 || rec.calls[0].repoID != 5 {
		t.Fatalf("reconcile calls = %+v, want one for repo 5", rec.calls)
	}
}

// A clean scan writes a repo-wide CLEAN baseline and hides nothing.
func TestWorker_CleanScanBaseline(t *testing.T) {
	st := store.NewMem()
	rec := &recReconciler{}
	w := NewWorker(stubScanner{}, st, nil, rec, discardLogger())

	if err := w.process(context.Background(), core.ScanRequest{RepoID: 9, RepoPath: "/m/x.git"}); err != nil {
		t.Fatal(err)
	}
	if d, _ := st.CurrentDecision(context.Background(), 9, ""); d != verdict.DecisionClean {
		t.Errorf("repo-wide decision = %q, want CLEAN", d)
	}
	v, _ := st.ResolveVerdict(context.Background(), 9)
	if v.RepoBlocked || len(v.HiddenRefs) != 0 {
		t.Errorf("clean scan should block nothing; got %+v", v)
	}
}

// Enqueue must never block the caller even when the queue is full.
func TestWorker_EnqueueNeverBlocks(t *testing.T) {
	w := NewWorker(stubScanner{}, store.NewMem(), nil, nil, discardLogger())
	// Do not Run the worker, so nothing drains the queue; fill past capacity.
	for i := 0; i < cap(w.jobs)+10; i++ {
		w.Enqueue(core.ScanRequest{RepoID: int64(i)})
	}
	// Reaching here without deadlock is the assertion.
}

// #57: a MEDIUM secret (docs, tests) and a LOW placeholder hide no ref; one
// triage.pending notice counts the new MEDIUM ones that are neither waived
// nor confirmed; a confirmation makes a MEDIUM secret block; a rescan
// notifies nobody.
func TestWorker_NoiseFindings(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	attr := func(context.Context, string, string) ([]string, error) { return []string{"refs/heads/main"}, nil }
	med := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityMedium, Commit: "C1", Fingerprint: "fpM", LeakID: "leakM", Noise: "path:docs"}
	med2 := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityMedium, Commit: "C1", Fingerprint: "fpM2", Noise: "path:test"}
	waivedMed := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityMedium, Commit: "C1", Fingerprint: "fpW", Noise: "path:docs"}
	low := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityLow, Commit: "C1", Fingerprint: "fpL", Noise: "placeholder:example"}
	if _, err := st.PutOverride(ctx, 5, "", "fpW", "known sample", "rev"); err != nil {
		t.Fatal(err)
	}
	tr := &triageRecorder{}
	w := NewWorker(stubScanner{findings: []verdict.Finding{med, med2, waivedMed, low}}, st, attr, nil, discardLogger()).
		WithTriageNotifier(tr)
	if err := w.process(ctx, core.ScanRequest{RepoID: 5, RepoPath: "/m/x.git"}); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.ResolveVerdict(ctx, 5); len(v.HiddenRefs) != 0 || v.RepoBlocked {
		t.Fatalf("MEDIUM/LOW blocked: %+v", v)
	}
	if len(tr.calls) != 1 || tr.calls[0].ref != "refs/heads/main" || tr.calls[0].by[verdict.SeverityMedium] != 2 || len(tr.calls[0].by) != 1 {
		t.Fatalf("triage notices = %+v, want one with MEDIUM: 2", tr.calls)
	}

	// A reviewer confirms the docs secret: it blocks.
	if _, err := st.PutAck(ctx, 5, verdict.LeakOverrideKey("leakM"), "real, rotate", "rev"); err != nil {
		t.Fatal(err)
	}
	if err := verdict.RecomputeRepo(ctx, st, 5); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.ResolveVerdict(ctx, 5); len(v.HiddenRefs) != 1 {
		t.Fatalf("confirmed MEDIUM does not block: %+v", v)
	}

	// The confirmed one no longer counts; a rescan tells nobody.
	tr.calls = nil
	if err := w.process(ctx, core.ScanRequest{RepoID: 5, RepoPath: "/m/x.git"}); err != nil {
		t.Fatal(err)
	}
	if len(tr.calls) != 1 || tr.calls[0].by[verdict.SeverityMedium] != 1 {
		t.Errorf("second scan notices = %+v, want MEDIUM: 1", tr.calls)
	}
	tr.calls = nil
	if err := w.process(ctx, core.ScanRequest{RepoID: 5, RepoPath: "/m/x.git", Rescan: true}); err != nil {
		t.Fatal(err)
	}
	if len(tr.calls) != 0 {
		t.Errorf("rescan notified: %+v", tr.calls)
	}
}

type aiQueueRecorder struct{ repos []int64 }

func (q *aiQueueRecorder) EnqueueRepo(_ context.Context, repoID int64) (int, error) {
	q.repos = append(q.repos, repoID)
	return 0, nil
}

// After each scan (a rescan too) the AI queue hears about the repo (#55);
// a failed scan queues nothing.
func TestWorker_QueuesAIReviews(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	attr := func(context.Context, string, string) ([]string, error) { return []string{"refs/heads/main"}, nil }
	f := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: "C1", Fingerprint: "fp"}
	q := &aiQueueRecorder{}
	w := NewWorker(stubScanner{findings: []verdict.Finding{f}}, st, attr, nil, discardLogger()).WithAIQueue(q)
	if err := w.process(ctx, core.ScanRequest{RepoID: 7, RepoPath: "/m/x.git"}); err != nil {
		t.Fatal(err)
	}
	if err := w.process(ctx, core.ScanRequest{RepoID: 7, RepoPath: "/m/x.git", Rescan: true}); err != nil {
		t.Fatal(err)
	}
	if len(q.repos) != 2 || q.repos[0] != 7 {
		t.Errorf("queued = %v, want [7 7]", q.repos)
	}
	q.repos = nil
	failing := NewWorker(stubScanner{err: errors.New("boom")}, st, attr, nil, discardLogger()).WithAIQueue(q)
	if err := failing.process(ctx, core.ScanRequest{RepoID: 7, RepoPath: "/m/x.git"}); err == nil {
		t.Fatal("no error")
	}
	if len(q.repos) != 0 {
		t.Errorf("a failed scan queued reviews: %v", q.repos)
	}
}
