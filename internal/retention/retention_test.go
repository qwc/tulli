package retention

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
)

// Access events older than fetch_retention go; newer ones stay.
func TestSweep_DeletesPastTheWindow(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	repo, _ := mem.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	_ = mem.InsertAccessEvent(ctx, core.Access{RepoID: repo, UserID: 1, SourceIP: "192.0.2.1"})
	_ = mem.InsertAccessEvent(ctx, core.Access{RepoID: repo, UserID: 2, SourceIP: "192.0.2.2"})
	_ = mem.RecordFetch(ctx, core.Fetch{RepoID: repo, UserID: 1, Items: []core.FetchedItem{{Ref: "refs/heads/main", Commit: "c1"}}})

	window := 30 * 24 * time.Hour
	s := New(mem, func() time.Duration { return window }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if r, err := s.Sweep(ctx); err != nil || r.AccessEvents != 0 || len(mem.Events()) != 2 {
		t.Fatalf("fresh events swept: %+v, %v, %d left", r, err, len(mem.Events()))
	}
	s.now = func() time.Time { return time.Now().Add(window + time.Hour) }
	if r, err := s.Sweep(ctx); err != nil || r.AccessEvents != 2 || r.FetchedCommits != 1 || len(mem.Events()) != 0 {
		t.Fatalf("old events kept: %+v, %v, %d left", r, err, len(mem.Events()))
	}
}
