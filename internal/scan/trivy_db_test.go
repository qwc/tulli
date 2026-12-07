package scan

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// RunDBRefresh refreshes at start and then on every tick; a failure is
// survivable and retried.
func TestTrivy_RunDBRefresh(t *testing.T) {
	var calls atomic.Int32
	tr := &Trivy{dbFn: func(context.Context) error {
		if calls.Add(1) == 1 {
			return errors.New("ghcr.io unreachable")
		}
		return nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { tr.RunDBRefresh(ctx, 10*time.Millisecond, discardLogger()); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("refresh ran %d times, want >= 3 (start + ticks, failure retried)", calls.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunDBRefresh did not stop on cancel")
	}
}

// A scan never runs while the DB is being replaced.
func TestTrivy_RefreshExcludesScans(t *testing.T) {
	var inRefresh, overlap atomic.Bool
	tr := &Trivy{
		dbFn: func(context.Context) error {
			inRefresh.Store(true)
			time.Sleep(20 * time.Millisecond)
			inRefresh.Store(false)
			return nil
		},
		runFn: func(context.Context, string) ([]byte, error) {
			if inRefresh.Load() {
				overlap.Store(true)
			}
			return []byte(trivyFixture), nil
		},
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = tr.RefreshDB(context.Background()) }()
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := tr.ScanTree(context.Background(), ScanScope{Worktree: "/w"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if overlap.Load() {
		t.Fatal("a scan ran during a DB refresh")
	}
}
