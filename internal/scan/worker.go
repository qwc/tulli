package scan

import (
	"context"
	"fmt"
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
	// ReplaceFindings atomically swaps every finding of scanner on repoID for
	// fs (#59): no reader ever sees the repo without its findings, so a
	// concurrent verdict recompute cannot unhide a ref mid-rescan.
	ReplaceFindings(ctx context.Context, repoID, scanID int64, scanner string, fs []verdict.RefFinding) error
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
	// rescans marks repos with a rescan (#59) queued or running, so repeated
	// requests queue one, and the page can say it is running.
	rescans map[int64]bool
	// triage hears about new secrets that wait in the triage queue without
	// blocking (MEDIUM, #57). nil = nobody to tell.
	triage TriageNotifier
	// ai queues AI pre-reviews of open secrets after a scan (spec §6.8).
	// nil = none.
	ai AIQueue
}

// AIQueue queues AI pre-reviews of a repo's open secrets (spec §6.8);
// implemented by internal/aireview.Worker.
type AIQueue interface {
	EnqueueRepo(ctx context.Context, repoID int64) (int, error)
}

// WithAIQueue sets who queues AI pre-reviews after each scan (#55).
func (w *Worker) WithAIQueue(q AIQueue) *Worker {
	w.ai = q
	return w
}

// WithTriageNotifier sets who hears about new MEDIUM secrets (#57): with no
// quarantine, the triage.pending event is what draws attention to them.
func (w *Worker) WithTriageNotifier(n TriageNotifier) *Worker {
	w.triage = n
	return w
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
		rescans:    map[int64]bool{},
	}
}

// ScannerName is the scanner whose scans this worker records.
func (w *Worker) ScannerName() string { return w.scanner.Name() }

// isFullScan reports whether req scans the whole history (the fail-open-once
// first scan, or its backfill), as opposed to a staged-refresh range.
func isFullScan(req core.ScanRequest) bool {
	return req.Range == "" && len(req.Updates) == 0 && !req.Rescan
}

// Rescan queues a whole-history scan of the repo whose result replaces its
// findings (#59). A rescan already queued or running absorbs the request.
// It reports whether a new one was queued.
func (w *Worker) Rescan(repoID int64, repoPath string) bool {
	w.mu.Lock()
	if w.rescans[repoID] {
		w.mu.Unlock()
		return false
	}
	w.rescans[repoID] = true
	w.full[repoID] = true // it is also the repo's full scan
	w.mu.Unlock()
	w.Enqueue(core.ScanRequest{RepoID: repoID, RepoPath: repoPath, Rescan: true})
	return true
}

// RescanPending reports whether a rescan of the repo is queued or running.
func (w *Worker) RescanPending(repoID int64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rescans[repoID]
}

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
			err := w.process(ctx, req)
			if err != nil {
				w.log.Error("scan job failed", "repo_id", req.RepoID, "rescan", req.Rescan, "err", err)
				if isFullScan(req) {
					w.mu.Lock()
					delete(w.full, req.RepoID)
					w.mu.Unlock()
				}
			}
			if req.Rescan {
				w.mu.Lock()
				delete(w.rescans, req.RepoID)
				w.mu.Unlock()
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
	var replaced []verdict.RefFinding // a rescan writes all at once
	var triaged []verdict.RefFinding  // new MEDIUM findings, one ref each (#57)
	for _, f := range res.Findings {
		if f.Commit == "" {
			continue // unattributable without a commit; skip (gitleaks always has one)
		}
		refs, err := w.attribute(ctx, req.RepoPath, f.Commit)
		if err != nil {
			if req.Rescan {
				// A dropped finding would replace a blocking one with nothing.
				return fmt.Errorf("rescan aborted, old findings kept: attribute %s: %w", f.Commit, err)
			}
			w.log.Error("attribute finding failed", "commit", f.Commit, "err", err)
			continue
		}
		if f.Severity == verdict.SeverityMedium && len(refs) > 0 {
			triaged = append(triaged, verdict.RefFinding{Ref: refs[0], Finding: f})
		}
		for _, ref := range refs {
			findingRefs[ref] = true
			if req.Rescan {
				replaced = append(replaced, verdict.RefFinding{Ref: ref, Finding: f})
				continue
			}
			if err := w.store.InsertFinding(ctx, scanID, req.RepoID, ref, f); err != nil {
				return err
			}
		}
	}
	var before []string // refs with findings before a rescan
	if req.Rescan {
		if before, err = w.store.AffectedRefs(ctx, req.RepoID); err != nil {
			return err
		}
		// Fail closed: only a completed scan replaces anything (an error
		// returned above leaves the old findings in place).
		if err := w.store.ReplaceFindings(ctx, req.RepoID, scanID, w.scanner.Name(), replaced); err != nil {
			return err
		}
		w.log.Info("rescan complete", "repo_id", req.RepoID, "scanner", w.scanner.Name(), "findings", len(replaced))
	}

	// Recompute every affected ref (+ a CLEAN baseline if none) then apply.
	if err := verdict.RecomputeRepo(ctx, w.store, req.RepoID); err != nil {
		return err
	}
	// RecomputeRepo visits refs that have findings now; a ref the rescan
	// emptied still carries its old verdict until it is recomputed too.
	for _, ref := range before {
		if !findingRefs[ref] {
			if _, err := verdict.RecomputeRef(ctx, w.store, req.RepoID, ref); err != nil {
				return err
			}
		}
	}
	if w.reconciler != nil {
		if err := w.reconciler.ReconcileRepo(ctx, req.RepoID, req.RepoPath); err != nil {
			return err
		}
	}

	if !req.Rescan { // a rescan finds what the queue already holds
		w.notifyTriage(ctx, req.RepoID, triaged)
	}
	// After every scan, a rescan too: groups that already have a review are
	// left alone, so this only adds what is new. A failure is logged; the
	// findings stand either way.
	if w.ai != nil {
		if _, err := w.ai.EnqueueRepo(ctx, req.RepoID); err != nil {
			w.log.Warn("ai review: queue failed", "repo_id", req.RepoID, "err", err)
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

// notifyTriage emits one triage.pending event for the new MEDIUM secrets of
// a scan that are neither waived nor confirmed (#57). A failure is logged:
// the findings are stored and in the queue either way.
func (w *Worker) notifyTriage(ctx context.Context, repoID int64, fs []verdict.RefFinding) {
	if w.triage == nil || len(fs) == 0 {
		return
	}
	keys, err := w.store.ConfirmedKeys(ctx, repoID)
	if err != nil {
		w.log.Warn("triage notice: read confirmations", "repo_id", repoID, "err", err)
		return
	}
	confirmed := map[string]bool{}
	for _, k := range keys {
		confirmed[k] = true
	}
	n, ref := 0, ""
	for _, rf := range fs {
		ov, err := w.store.OverriddenFingerprints(ctx, repoID, rf.Ref)
		if err != nil {
			w.log.Warn("triage notice: read waivers", "repo_id", repoID, "err", err)
			return
		}
		waived := map[string]bool{}
		for _, o := range ov {
			waived[o] = true
		}
		if verdict.Waived(rf.Finding, waived) || verdict.Confirmed(rf.Finding, confirmed) {
			continue
		}
		if n == 0 {
			ref = rf.Ref
		}
		n++
	}
	if n == 0 {
		return
	}
	if err := w.triage.TriageFindings(ctx, repoID, ref, map[string]int{verdict.SeverityMedium: n}); err != nil {
		w.log.Warn("triage notice failed", "repo_id", repoID, "err", err)
	}
}
