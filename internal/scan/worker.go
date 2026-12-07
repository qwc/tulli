package scan

import (
	"context"
	"log/slog"
	"sync"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Store is what the worker persists through. It is verdict.Store (recompute
// inputs/outputs) plus the raw scan/finding writers. Both internal/store.Mem and
// internal/store/pg satisfy it.
type Store interface {
	verdict.Store
	InsertScan(ctx context.Context, repoID int64, scanner, scopeKind, scopeExpr string) (int64, error)
	InsertFinding(ctx context.Context, scanID, repoID int64, ref string, f verdict.Finding) error
	// SetRefUpdateScanState records a staged update's scan result (spec §8.9).
	SetRefUpdateScanState(ctx context.Context, id int64, state string) error
}

// Reconciler applies the recomputed verdicts to the on-disk mirror (hideRefs).
// Implemented by internal/mirror.Reconciler; a narrow seam avoids an import on
// the whole mirror package.
type Reconciler interface {
	ReconcileRepo(ctx context.Context, repoID int64, repoPath string) error
}

// Attributor maps a finding's commit to the refs that reach it (spec §8.1).
// Implemented by internal/git.RefsContaining.
type Attributor func(ctx context.Context, repoPath, commit string) ([]string, error)

// Worker runs scans off the request path (fail-open-once, spec §7). It owns a
// single fast-lane scanner for the prototype (gitleaks); the lane split (§8.4)
// is where a deep-lane pool would be added.
type Worker struct {
	scanner    Scanner
	store      Store
	attribute  Attributor
	reconciler Reconciler
	log        *slog.Logger
	jobs       chan core.ScanRequest

	mu sync.Mutex
	// full marks repos whose whole-history scan is queued, running or done in
	// this process, so the first-fetch scan and the backfill (#37) never scan a
	// repo twice. A failed scan clears its mark: the next backfill retries it.
	full map[int64]bool
}

func NewWorker(scanner Scanner, store Store, attr Attributor, rec Reconciler, log *slog.Logger) *Worker {
	return &Worker{
		scanner:    scanner,
		store:      store,
		attribute:  attr,
		reconciler: rec,
		log:        log,
		jobs:       make(chan core.ScanRequest, 128),
		full:       map[int64]bool{},
	}
}

// ScannerName is the scanner whose scans this worker records.
func (w *Worker) ScannerName() string { return w.scanner.Name() }

// isFullScan reports whether req scans the whole history (the fail-open-once
// first scan, or its backfill), as opposed to a staged-refresh range.
func isFullScan(req core.ScanRequest) bool { return req.Range == "" && len(req.Updates) == 0 }

// Enqueue implements core.Enqueuer. Never blocks the request path: a full queue
// spills onto a goroutine rather than stalling the fetch.
// A whole-history scan of a repo that already has one queued, running or done
// is dropped.
func (w *Worker) Enqueue(req core.ScanRequest) {
	if isFullScan(req) {
		w.mu.Lock()
		dup := w.full[req.RepoID]
		w.full[req.RepoID] = true
		w.mu.Unlock()
		if dup {
			return
		}
	}
	select {
	case w.jobs <- req:
	default:
		go func() { w.jobs <- req }()
	}
}

// Run processes the queue until ctx is cancelled. Single worker for the
// prototype; a fast-lane pool is a trivial fan-out here.
func (w *Worker) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-w.jobs:
			if err := w.process(ctx, req); err != nil {
				w.log.Error("scan job failed", "repo_id", req.RepoID, "err", err)
				if isFullScan(req) {
					w.mu.Lock()
					delete(w.full, req.RepoID)
					w.mu.Unlock()
				}
			}
		}
	}
}

// process is the fail-open-once pipeline: scan → attribute findings to refs →
// persist → recompute verdicts → reconcile hideRefs.
func (w *Worker) process(ctx context.Context, req core.ScanRequest) error {
	res, err := w.scanner.Scan(ctx, ScanScope{RepoPath: req.RepoPath, Range: req.Range})
	if err != nil {
		return err
	}

	scanID, err := w.store.InsertScan(ctx, req.RepoID, w.scanner.Name(), "RANGE", req.Range)
	if err != nil {
		return err
	}

	findingRefs := map[string]bool{}
	for _, f := range res.Findings {
		if f.Commit == "" {
			continue // unattributable without a commit; skip (gitleaks always has one)
		}
		refs, err := w.attribute(ctx, req.RepoPath, f.Commit)
		if err != nil {
			w.log.Error("attribute finding failed", "commit", f.Commit, "err", err)
			continue
		}
		for _, ref := range refs {
			if err := w.store.InsertFinding(ctx, scanID, req.RepoID, ref, f); err != nil {
				return err
			}
			findingRefs[ref] = true
		}
	}

	// Recompute every affected ref (+ a CLEAN baseline if none) then apply.
	if err := verdict.RecomputeRepo(ctx, w.store, req.RepoID); err != nil {
		return err
	}
	if w.reconciler != nil {
		if err := w.reconciler.ReconcileRepo(ctx, req.RepoID, req.RepoPath); err != nil {
			return err
		}
	}

	// Staged refresh (§8.9): record each covered update's result last, after the
	// verdicts exist, so the promotion sweep never sees CLEAN/FINDINGS before the
	// verdict that decides eligibility. A failed scan returns above and leaves
	// the updates PENDING: they are never promoted unscanned (fail closed).
	for _, u := range req.Updates {
		state := core.ScanClean
		if findingRefs[u.StagingRef] {
			state = core.ScanFindings
		}
		if err := w.store.SetRefUpdateScanState(ctx, u.ID, state); err != nil {
			return err
		}
	}
	return nil
}
