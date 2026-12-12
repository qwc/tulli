package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

type errScanner struct{}

func (errScanner) Name() string           { return "gitleaks" }
func (errScanner) Descriptor() Descriptor { return Descriptor{Lane: Fast} }
func (errScanner) Scan(context.Context, ScanScope) (ScanResult, error) {
	return ScanResult{}, errors.New("gitleaks crashed")
}

func seedOld(t *testing.T, st *store.Mem) {
	t.Helper()
	ctx := context.Background()
	id, _ := st.InsertScan(ctx, 5, "gitleaks", "RANGE", "")
	for _, ref := range []string{"refs/heads/main", "refs/tags/v1"} {
		st.InsertFinding(ctx, id, 5, ref, verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh,
			Commit: "C1", Fingerprint: "C1:a:aws:3", FilePath: "a"}) // old: no snippet, no leak ID
	}
	st.InsertFinding(ctx, id, 5, "refs/heads/main", verdict.Finding{Scanner: "trivy", Severity: verdict.SeverityLow, Fingerprint: "other"})
	if err := verdict.RecomputeRepo(ctx, st, 5); err != nil {
		t.Fatal(err)
	}
}

// A rescan replaces the repo's gitleaks findings: old ones gain snippet and
// leak ID, gone ones disappear (and their refs serve again), other
// scanners' findings and every waiver stay.
func TestWorker_RescanReplacesFindings(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	seedOld(t, st)
	st.InsertOverride(ctx, 5, "", "C2:b:gh:1", "doc example", "ann")

	attr := func(_ context.Context, _, commit string) ([]string, error) {
		return map[string][]string{"C1": {"refs/heads/main"}, "C2": {"refs/heads/main"}}[commit], nil
	}
	scanner := stubScanner{findings: []verdict.Finding{
		{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: "C1", Fingerprint: "C1:a:aws:3", FilePath: "a", Snippet: "masked", LeakID: "L1"},
		{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: "C2", Fingerprint: "C2:b:gh:1", FilePath: "b", LeakID: "L2"},
	}}
	w := NewWorker(scanner, st, attr, nil, discardLogger())
	if err := w.process(ctx, core.ScanRequest{RepoID: 5, RepoPath: "/m", Rescan: true}); err != nil {
		t.Fatal(err)
	}
	main, _ := st.FindingsForRef(ctx, 5, "refs/heads/main")
	if len(main) != 3 { // C1 + C2 + the trivy one
		t.Fatalf("main findings = %+v, want 3", main)
	}
	for _, f := range main {
		if f.Scanner == "gitleaks" && f.Fingerprint == "C1:a:aws:3" && (f.Snippet != "masked" || f.LeakID != "L1") {
			t.Errorf("C1 not refreshed: %+v", f)
		}
	}
	if v1, _ := st.FindingsForRef(ctx, 5, "refs/tags/v1"); len(v1) != 0 {
		t.Errorf("v1 still has findings the rescan no longer attributes there: %+v", v1)
	}
	v, _ := st.ResolveVerdict(ctx, 5)
	if len(v.HiddenRefs) != 1 || v.HiddenRefs[0] != "refs/heads/main" {
		t.Errorf("hidden = %v, want main only (C1 open; C2 waived; v1 no longer reaches C1)", v.HiddenRefs)
	}
	if ovs, _ := st.OverridesForRepo(ctx, 5); len(ovs) != 1 {
		t.Errorf("waivers changed: %+v", ovs)
	}
}

// A failed scan, or a failed attribution, changes nothing (fail closed).
func TestWorker_RescanFailureKeepsFindings(t *testing.T) {
	ctx := context.Background()
	for name, w := range map[string]func(st *store.Mem) *Worker{
		"scan fails": func(st *store.Mem) *Worker { return NewWorker(errScanner{}, st, nil, nil, discardLogger()) },
		"attribution fails": func(st *store.Mem) *Worker {
			return NewWorker(stubScanner{findings: []verdict.Finding{{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: "C9", Fingerprint: "x"}}},
				st, func(context.Context, string, string) ([]string, error) { return nil, errors.New("git broke") }, nil, discardLogger())
		},
	} {
		st := store.NewMem()
		seedOld(t, st)
		if err := w(st).process(ctx, core.ScanRequest{RepoID: 5, RepoPath: "/m", Rescan: true}); err == nil {
			t.Errorf("%s: no error", name)
		}
		if fs, _ := st.FindingsForRef(ctx, 5, "refs/tags/v1"); len(fs) != 1 {
			t.Errorf("%s: old findings touched: %+v", name, fs)
		}
		if v, _ := st.ResolveVerdict(ctx, 5); len(v.HiddenRefs) != 2 {
			t.Errorf("%s: hidden = %v, want both refs still hidden", name, v.HiddenRefs)
		}
	}
}

// Repeated requests queue one rescan; it is pending until done, and the
// first-fetch dedupe does not swallow it.
func TestWorker_RescanDedupe(t *testing.T) {
	st := store.NewMem()
	w := NewWorker(stubScanner{}, st, nil, nil, discardLogger())
	w.Enqueue(core.ScanRequest{RepoID: 5, RepoPath: "/m"}) // the first full scan, marks the repo
	<-w.jobs
	if !w.Rescan(5, "/m") || w.Rescan(5, "/m") {
		t.Fatal("want the first rescan queued, the second absorbed")
	}
	if !w.RescanPending(5) || len(w.jobs) != 1 {
		t.Fatalf("pending = %v, queued = %d", w.RescanPending(5), len(w.jobs))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for w.RescanPending(5) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if w.RescanPending(5) {
		t.Fatal("rescan still pending after it ran")
	}
	if !w.Rescan(5, "/m") {
		t.Error("a new rescan after the last one finished must queue")
	}
}
