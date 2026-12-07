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

// drainFast runs every queued fast-lane job, as the worker loop would.
func drainFast(t *testing.T, w *Worker) int {
	t.Helper()
	n := 0
	for {
		select {
		case req := <-w.jobs:
			if err := w.process(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			n++
		default:
			return n
		}
	}
}

func queued(ch chan core.ScanRequest) []core.ScanRequest {
	var out []core.ScanRequest
	for {
		select {
		case r := <-ch:
			out = append(out, r)
		default:
			return out
		}
	}
}

func noBranch(context.Context, string) (string, string, error) {
	return "", "", errors.New("no default branch")
}

// #37: a repo cloned just before a restart lost its first scan with the old
// process's queue. The new process's boot sweep scans it; once it has a
// complete scan, later sweeps leave it alone.
func TestBackfill_RestartBetweenCloneAndScan(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	repo, _ := st.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")

	// Old process: the first fetch enqueued the scan, then tulli restarted.
	NewWorker(stubScanner{}, st, nil, nil, discardLogger()).Enqueue(core.ScanRequest{RepoID: repo, RepoPath: "/m/r.git"})

	// New process.
	w := NewWorker(stubScanner{}, st, nil, nil, discardLogger())
	b := NewBackfill(st, w, nil, noBranch, discardLogger())
	if fast, _, err := b.Sweep(ctx); err != nil || fast != 1 {
		t.Fatalf("boot sweep = (%d, %v), want 1 owed scan", fast, err)
	}
	if n := drainFast(t, w); n != 1 {
		t.Fatalf("ran %d scans, want 1", n)
	}
	if d, _ := st.CurrentDecision(ctx, repo, ""); d != verdict.DecisionClean {
		t.Fatalf("repo-wide decision after backfill = %q, want CLEAN from a real scan", d)
	}

	// Another restart: the repo has its scan, nothing is owed.
	w2 := NewWorker(stubScanner{}, st, nil, nil, discardLogger())
	if fast, _, err := NewBackfill(st, w2, nil, noBranch, discardLogger()).Sweep(ctx); err != nil || fast != 0 {
		t.Fatalf("sweep after the scan = (%d, %v), want nothing owed", fast, err)
	}
}

// A staged-refresh scan covers only the new commits, so it does not stand in
// for the lost first scan; a removed repo is never backfilled.
func TestBackfill_OnlyWholeHistoryScansCount(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	staged, _ := st.UpsertRepo(ctx, "https://h/o/staged", "/m/staged.git")
	gone, _ := st.UpsertRepo(ctx, "https://h/o/gone", "/m/gone.git")
	_ = st.MarkRepoDeleted(ctx, gone)
	_, _ = st.InsertScan(ctx, staged, "gitleaks", "RANGE", "refs/tulli/incoming/heads/main --not --branches --tags")

	w := NewWorker(stubScanner{}, st, nil, nil, discardLogger())
	if _, _, err := NewBackfill(st, w, nil, noBranch, discardLogger()).Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	got := queued(w.jobs)
	if len(got) != 1 || got[0].RepoID != staged || got[0].Range != "" {
		t.Fatalf("queued %+v, want one whole-history scan of repo %d", got, staged)
	}
}

// The first-fetch scan and a sweep racing it end up as one scan.
func TestWorker_WholeHistoryScanDeduped(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	repo, _ := st.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	w := NewWorker(stubScanner{}, st, nil, nil, discardLogger())
	b := NewBackfill(st, w, nil, noBranch, discardLogger())

	w.Enqueue(core.ScanRequest{RepoID: repo, RepoPath: "/m/r.git"}) // first fetch
	_, _, _ = b.Sweep(ctx)                                          // while still queued
	if n := drainFast(t, w); n != 1 {
		t.Fatalf("ran %d whole-history scans, want 1", n)
	}
	w.Enqueue(core.ScanRequest{RepoID: repo, RepoPath: "/m/r.git"}) // late duplicate
	if n := drainFast(t, w); n != 0 {
		t.Fatalf("a done repo was scanned again (%d)", n)
	}

	// Staged-refresh scans are never deduped: each covers new commits.
	upd := core.ScanRequest{RepoID: repo, RepoPath: "/m/r.git", Range: "x --not --branches --tags"}
	w.Enqueue(upd)
	w.Enqueue(upd)
	if n := drainFast(t, w); n != 2 {
		t.Fatalf("ran %d refresh scans, want 2", n)
	}
}

type failingScanner struct{ stubScanner }

func (failingScanner) Scan(context.Context, ScanScope) (ScanResult, error) {
	return ScanResult{}, errors.New("gitleaks: exit 2")
}

// A failed scan leaves the repo owed: the next sweep enqueues it again.
func TestBackfill_RetriesFailedScan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := store.NewMem()
	repo, _ := st.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	w := NewWorker(failingScanner{}, st, nil, nil, discardLogger())
	go w.Run(ctx)
	w.Enqueue(core.ScanRequest{RepoID: repo, RepoPath: "/m/r.git"})

	deadline := time.Now().Add(5 * time.Second)
	for {
		w.mu.Lock()
		marked := w.full[repo]
		w.mu.Unlock()
		if !marked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("failed scan still marked as done")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if missing, _ := st.ReposMissingFullScan(ctx, "gitleaks"); len(missing) != 1 {
		t.Fatalf("repos owed a scan after failure = %v, want the repo", missing)
	}
}

// The deep lane is owed a scan whenever the default-branch tip is not the tip
// it last scanned: never scanned, or the tip moved (a lost post-promotion scan).
func TestBackfill_DeepLaneFollowsTip(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	fresh, _ := st.UpsertRepo(ctx, "https://h/o/fresh", "/m/fresh.git")
	current, _ := st.UpsertRepo(ctx, "https://h/o/current", "/m/current.git")
	moved, _ := st.UpsertRepo(ctx, "https://h/o/moved", "/m/moved.git")
	empty, _ := st.UpsertRepo(ctx, "https://h/o/empty", "/m/empty.git")
	for _, id := range []int64{fresh, current, moved, empty} {
		_, _ = st.InsertScan(ctx, id, "gitleaks", "RANGE", "") // fast lane is done
	}
	_, _ = st.InsertTreeScan(ctx, current, "trivy", "refs/heads/main", "tip-now")
	_, _ = st.InsertTreeScan(ctx, moved, "trivy", "refs/heads/main", "tip-old")

	branch := func(_ context.Context, path string) (string, string, error) {
		if path == "/m/empty.git" {
			return "", "", errors.New("no default branch")
		}
		return "refs/heads/main", "tip-now", nil
	}
	fast := NewWorker(stubScanner{}, st, nil, nil, discardLogger())
	deep := NewDeepWorker(fakeDeep{}, st, nil, branch, nil, discardLogger())
	b := NewBackfill(st, fast, deep, branch, discardLogger())

	f, d, err := b.Sweep(ctx)
	if err != nil || f != 0 || d != 2 {
		t.Fatalf("sweep = (fast %d, deep %d, %v), want (0, 2)", f, d, err)
	}
	got := map[int64]bool{}
	for _, r := range queued(deep.jobs) {
		got[r.RepoID] = true
	}
	if !got[fresh] || !got[moved] || len(got) != 2 {
		t.Fatalf("deep scans queued for %v, want repos %d and %d", got, fresh, moved)
	}
}

// A deep scan already queued or running for a repo absorbs further requests.
func TestDeepWorker_DedupesQueuedRepo(t *testing.T) {
	w := NewDeepWorker(fakeDeep{}, store.NewMem(), nil, nil, nil, discardLogger())
	w.Enqueue(core.ScanRequest{RepoID: 1})
	w.Enqueue(core.ScanRequest{RepoID: 1})
	w.Enqueue(core.ScanRequest{RepoID: 2})
	if n := len(queued(w.jobs)); n != 2 {
		t.Fatalf("queued %d deep scans, want 2 (one per repo)", n)
	}
}
