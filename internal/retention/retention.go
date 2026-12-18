// Package retention deletes fetch records past fetch_retention (spec §5.9).
// Who fetched what is personal data; it is kept no longer than the
// organization decided.
package retention

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Store is what the sweep deletes from.
type Store interface {
	// DeleteAccessEventsBefore deletes access events recorded before t and
	// says how many.
	DeleteAccessEventsBefore(ctx context.Context, t time.Time) (int64, error)
	// DeleteFetchedCommitsBefore deletes fetched_commits rows last fetched
	// before t.
	DeleteFetchedCommitsBefore(ctx context.Context, t time.Time) (int64, error)
}

// Result is what one sweep deleted.
type Result struct {
	AccessEvents   int64 `json:"access_events"`
	FetchedCommits int64 `json:"fetched_commits"`
}

// Sweeper runs the retention sweep, daily and on request.
type Sweeper struct {
	store  Store
	window func() time.Duration // fetch_retention
	log    *slog.Logger
	now    func() time.Time
	mu     sync.Mutex // one sweep at a time
}

func New(store Store, window func() time.Duration, log *slog.Logger) *Sweeper {
	return &Sweeper{store: store, window: window, log: log, now: time.Now}
}

// Sweep deletes everything older than the retention window.
func (s *Sweeper) Sweep(ctx context.Context) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := s.now().Add(-s.window())
	var r Result
	var err error
	if r.AccessEvents, err = s.store.DeleteAccessEventsBefore(ctx, cut); err != nil {
		return Result{}, err
	}
	if r.FetchedCommits, err = s.store.DeleteFetchedCommitsBefore(ctx, cut); err != nil {
		return r, err
	}
	if r.AccessEvents+r.FetchedCommits > 0 {
		s.log.Info("retention: fetch records deleted", "access_events", r.AccessEvents,
			"fetched_commits", r.FetchedCommits, "before", cut.UTC().Format(time.RFC3339))
	}
	return r, nil
}

// Run sweeps at start and then every interval until ctx ends. A failed
// sweep is logged and tried again at the next tick.
func (s *Sweeper) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("retention sweep failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
