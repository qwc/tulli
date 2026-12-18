package scan

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"codeberg.org/qwc/tulli/internal/core"
)

// DeepStore is what the deep worker persists through: a tree scan, then the SBOM
// (components), advisories (vulnerabilities), their join (vuln_matches), and a
// triage item per match. All primitives so the store need not import scan. Both
// internal/store.Mem and internal/store/pg satisfy it.
type DeepStore interface {
	InsertTreeScan(ctx context.Context, repoID int64, scanner, ref, tip string) (int64, error)
	UpsertVulnerability(ctx context.Context, source, sourceID string, aliases []string, kind, severity, cvssVector, summary string) (int64, error)
	UpsertComponent(ctx context.Context, repoID int64, ref, tip, purl, scope string, scanID int64) (int64, error)
	UpsertVulnMatch(ctx context.Context, componentID, vulnID, scanID int64, scanner, toolSeverity, fixedVersion string) (int64, error)
	// OpenTriage opens a triage item for a match unless it has one, and
	// reports whether it opened one.
	OpenTriage(ctx context.Context, repoID int64, ref string, matchID int64) (bool, error)
	// SettleComponentScopes marks what the scan did not classify unknown
	// (§8.10), so a repo scanned before scopes existed is rescanned once.
	SettleComponentScopes(ctx context.Context, repoID int64) error
}

// TriageNotifier is told when a deep scan added findings to the review queue
// (the triage.pending webhook event, spec §5.2), with the new findings counted
// by severity. Implemented by *webhook.Dispatcher.
type TriageNotifier interface {
	TriageFindings(ctx context.Context, repoID int64, ref string, bySeverity map[string]int) error
}

// Exporter materialises a ref tip's tree into destDir (internal/git.ExportTree).
type Exporter func(ctx context.Context, repoPath, rev, destDir string) error

// DefaultBrancher resolves a mirror's default branch ref + tip
// (internal/git.DefaultBranch) — the tree-state target for the deep scan.
type DefaultBrancher func(ctx context.Context, repoPath string) (ref, tip string, err error)

// TempDirer makes a fresh temp export dir and its cleanup (internal/git.MkTempExport).
type TempDirer func(prefix string) (dir string, cleanup func(), err error)

// DeepWorker runs the deep lane (SBOM / CVE) off the request path, entirely
// separate from the fast/secret Worker so a slow external tool can't starve it
// (spec §8.4). Its output lands in the vuln tables and the triage queue — it does
// NOT recompute verdicts or reconcile, because CVEs never gate (§6.6).
type DeepWorker struct {
	scanner DeepScanner
	store   DeepStore
	export  Exporter
	branch  DefaultBrancher
	tempDir TempDirer
	log     *slog.Logger
	jobs    chan core.ScanRequest
	triage  TriageNotifier // nil = nobody to tell
	// depTriage is the dependency_cve_triage setting (§8.10): which new
	// matches the notifier hears about. nil = all of them.
	depTriage func() string
	// after is told about every finished scan: the own-CVE check (§8.10)
	// follows the default branch. nil = nobody.
	after core.Enqueuer

	mu sync.Mutex
	// busy marks repos with a deep scan queued or running. Every deep scan
	// targets the default-branch tip as of when it runs, so a second request
	// for the same repo adds nothing; if the tip moves during a running scan,
	// the next backfill (#37) sees the stale tip and asks again.
	busy map[int64]bool
}

func NewDeepWorker(scanner DeepScanner, store DeepStore, export Exporter, branch DefaultBrancher, tempDir TempDirer, log *slog.Logger) *DeepWorker {
	return &DeepWorker{
		scanner: scanner, store: store, export: export, branch: branch, tempDir: tempDir,
		log: log, jobs: make(chan core.ScanRequest, 128), busy: map[int64]bool{},
	}
}

// WithTriageNotifier sets who hears about new findings in the review queue.
func (w *DeepWorker) WithTriageNotifier(n TriageNotifier) *DeepWorker {
	w.triage = n
	return w
}

// WithDependencyTriage sets where the dependency_cve_triage setting (off,
// direct or all) is read: a new match outside it is recorded but not
// announced, as the queue does not list it (§8.10).
func (w *DeepWorker) WithDependencyTriage(setting func() string) *DeepWorker {
	w.depTriage = setting
	return w
}

// WithAfterScan sets who runs after every finished deep scan of a repo
// (the own-CVE check, §8.10).
func (w *DeepWorker) WithAfterScan(e core.Enqueuer) *DeepWorker {
	w.after = e
	return w
}

// ScannerName is the scanner whose tree scans this worker records.
func (w *DeepWorker) ScannerName() string { return w.scanner.Name() }

// Enqueue implements core.Enqueuer; never blocks the request path. A request
// for a repo that already has a deep scan queued or running is dropped.
func (w *DeepWorker) Enqueue(req core.ScanRequest) {
	w.mu.Lock()
	dup := w.busy[req.RepoID]
	w.busy[req.RepoID] = true
	w.mu.Unlock()
	if dup {
		return
	}
	select {
	case w.jobs <- req:
	default:
		go func() { w.jobs <- req }()
	}
}

func (w *DeepWorker) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-w.jobs:
			if err := w.process(ctx, req); err != nil {
				w.log.Error("deep scan job failed", "repo_id", req.RepoID, "err", err)
			}
			w.mu.Lock()
			delete(w.busy, req.RepoID)
			w.mu.Unlock()
		}
	}
}

// process: resolve default branch tip → export its tree → Trivy → persist SBOM +
// advisories + matches → open triage. No verdict/reconcile.
func (w *DeepWorker) process(ctx context.Context, req core.ScanRequest) error {
	ref, tip, err := w.branch(ctx, req.RepoPath)
	if err != nil {
		return err
	}
	dir, cleanup, err := w.tempDir("tulli-deep-")
	if err != nil {
		return err
	}
	defer cleanup()
	if err := w.export(ctx, req.RepoPath, tip, dir); err != nil {
		return err
	}

	res, err := w.scanner.ScanTree(ctx, ScanScope{RepoPath: req.RepoPath, Ref: ref, Tip: tip, Worktree: dir})
	if err != nil {
		return err
	}

	scanID, err := w.store.InsertTreeScan(ctx, req.RepoID, w.scanner.Name(), ref, tip)
	if err != nil {
		return err
	}

	opened := map[string]int{} // new triage items by severity
	depTriage := "all"
	if w.depTriage != nil {
		depTriage = w.depTriage()
	}
	for _, m := range res.Matches {
		vulnID, err := w.store.UpsertVulnerability(ctx, m.Vuln.Source, m.Vuln.SourceID, m.Vuln.Aliases,
			m.Vuln.Kind, m.Vuln.Severity, m.Vuln.CVSSVector, m.Vuln.Summary)
		if err != nil {
			return err
		}
		scope := m.Package.Scope
		if scope == "" {
			scope = core.ScopeUnknown
		}
		compID, err := w.store.UpsertComponent(ctx, req.RepoID, ref, tip, m.Package.PURL, scope, scanID)
		if err != nil {
			return err
		}
		matchID, err := w.store.UpsertVulnMatch(ctx, compID, vulnID, scanID, w.scanner.Name(), m.ToolSeverity, m.FixedVersion)
		if err != nil {
			return err
		}
		isNew, err := w.store.OpenTriage(ctx, req.RepoID, ref, matchID)
		if err != nil {
			return err
		}
		if isNew && core.InTriage(scope, depTriage) {
			sev := m.Vuln.Severity
			if sev == "" {
				sev = m.ToolSeverity
			}
			if sev == "" {
				sev = "UNKNOWN"
			}
			opened[strings.ToUpper(sev)]++
		}
	}
	if err := w.store.SettleComponentScopes(ctx, req.RepoID); err != nil {
		return err
	}
	// A re-scan of known matches opens nothing and tells nobody.
	if len(opened) > 0 && w.triage != nil {
		if err := w.triage.TriageFindings(ctx, req.RepoID, ref, opened); err != nil {
			w.log.Error("triage notification failed", "repo_id", req.RepoID, "err", err)
		}
	}
	w.log.Info("deep scan complete", "repo_id", req.RepoID, "ref", ref, "matches", len(res.Matches))
	if w.after != nil {
		w.after.Enqueue(req)
	}
	return nil
}

// FanOut is a core.Enqueuer that hands each request to several enqueuers — used
// to trigger both the fast (secret) and deep (SBOM/CVE) workers on first fetch.
type FanOut []core.Enqueuer

func (f FanOut) Enqueue(req core.ScanRequest) {
	for _, e := range f {
		if e != nil {
			e.Enqueue(req)
		}
	}
}
