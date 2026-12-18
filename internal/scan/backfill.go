package scan

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

// BackfillStore is what the backfill reads to find repos the scan lanes owe a
// scan (#37).
type BackfillStore interface {
	ListRepos(ctx context.Context) ([]core.RepoInfo, error)
	ReposMissingFullScan(ctx context.Context, scanner string) ([]core.RepoInfo, error)
	LatestTreeScanTips(ctx context.Context, scanner string) (map[int64]string, error)
	// ReposWithUnscopedComponents: repos with CVE matches from before §8.10,
	// owed one deep scan that classifies them.
	ReposWithUnscopedComponents(ctx context.Context) ([]int64, error)
	// ReposWithoutOwnCheck: repos never checked for own CVEs (§8.10).
	ReposWithoutOwnCheck(ctx context.Context) ([]int64, error)
}

// Backfill re-enqueues scans the in-memory queues lost (#37). The queues are
// channels: a restart drops what was queued or running. Staged updates survive
// that on their own (they stay PENDING and are rescanned on the next refresh),
// but the fail-open-once first scan is enqueued exactly once, so without this a
// repo cloned shortly before a restart would be served CLEAN, never scanned.
//
// It runs on boot and then periodically, which also retries failed scans:
//   - fast lane: every live repo without a completed whole-history scan;
//   - deep lane: every live repo whose default-branch tip is not the tip of
//     its newest completed tree scan;
//   - own-CVE check: every live repo never checked (§8.10). Later checks
//     follow the deep lane, new tags and DB refreshes.
//
// The workers drop duplicates, so a sweep racing a first fetch is harmless.
type Backfill struct {
	store  BackfillStore
	fast   *Worker
	deep   *DeepWorker   // nil = deep lane disabled
	own    core.Enqueuer // nil = no own-CVE check
	branch DefaultBrancher
	log    *slog.Logger
}

func NewBackfill(st BackfillStore, fast *Worker, deep *DeepWorker, branch DefaultBrancher, log *slog.Logger) *Backfill {
	return &Backfill{store: st, fast: fast, deep: deep, branch: branch, log: log}
}

// WithOwnCheck sets the own-CVE check (§8.10) the sweep feeds.
func (b *Backfill) WithOwnCheck(own core.Enqueuer) *Backfill {
	b.own = own
	return b
}

// Sweep enqueues every owed scan once and reports how many it asked for (the
// workers may still drop some as duplicates).
func (b *Backfill) Sweep(ctx context.Context) (fast, deep int, err error) {
	missing, err := b.store.ReposMissingFullScan(ctx, b.fast.ScannerName())
	if err != nil {
		return 0, 0, err
	}
	for _, r := range missing {
		b.fast.Enqueue(core.ScanRequest{RepoID: r.ID, RepoPath: r.MirrorPath})
		fast++
	}
	if b.own != nil {
		never, err := b.store.ReposWithoutOwnCheck(ctx)
		if err != nil {
			return fast, 0, err
		}
		paths := map[int64]string{}
		if len(never) > 0 {
			repos, err := b.store.ListRepos(ctx)
			if err != nil {
				return fast, 0, err
			}
			for _, r := range repos {
				paths[r.ID] = r.MirrorPath
			}
		}
		for _, id := range never {
			if p, ok := paths[id]; ok {
				b.own.Enqueue(core.ScanRequest{RepoID: id, RepoPath: p})
			}
		}
	}
	if b.deep == nil {
		return fast, 0, nil
	}

	tips, err := b.store.LatestTreeScanTips(ctx, b.deep.ScannerName())
	if err != nil {
		return fast, 0, err
	}
	repos, err := b.store.ListRepos(ctx)
	if err != nil {
		return fast, 0, err
	}
	unscoped, err := b.store.ReposWithUnscopedComponents(ctx)
	if err != nil {
		return fast, 0, err
	}
	for _, r := range repos {
		_, tip, err := b.branch(ctx, r.MirrorPath)
		if err != nil {
			// An empty upstream has no default branch: nothing to scan.
			b.log.Debug("backfill: no default branch", "repo_id", r.ID, "err", err)
			continue
		}
		if tips[r.ID] == tip && !slices.Contains(unscoped, r.ID) {
			continue
		}
		b.deep.Enqueue(core.ScanRequest{RepoID: r.ID, RepoPath: r.MirrorPath})
		deep++
	}
	return fast, deep, nil
}

// Run sweeps now (boot) and then every interval until ctx is cancelled.
func (b *Backfill) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		fast, deep, err := b.Sweep(ctx)
		switch {
		case err != nil:
			b.log.Error("scan backfill failed", "err", err)
		case fast+deep > 0:
			b.log.Info("scan backfill: enqueued owed scans", "fast", fast, "deep", deep)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
