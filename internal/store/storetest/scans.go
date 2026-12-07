package storetest

import (
	"context"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
)

// ScanCoverageStore is the scan-backfill surface (#37) plus the calls the
// contract needs to set up repos and scans.
type ScanCoverageStore interface {
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	MarkRepoDeleted(ctx context.Context, id int64) error
	InsertScan(ctx context.Context, repoID int64, scanner, scopeKind, scopeExpr string) (int64, error)
	InsertTreeScan(ctx context.Context, repoID int64, scanner, ref, tip string) (int64, error)

	ReposMissingFullScan(ctx context.Context, scanner string) ([]core.RepoInfo, error)
	LatestTreeScanTips(ctx context.Context, scanner string) (map[int64]string, error)
}

// ScanCoverage checks which repos the boot/periodic backfill finds unscanned:
// only a whole-history scan by the same scanner counts for the fast lane, the
// newest tree scan's tip is reported for the deep lane, and removed repos are
// left out.
func ScanCoverage(t *testing.T, s ScanCoverageStore) {
	ctx := context.Background()
	repo := func(name string) int64 {
		t.Helper()
		id, err := s.UpsertRepo(ctx, "https://example.test/cov/"+name, "/m/cov/"+name+".git")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	never := repo("never")        // mirrored, scan lost
	full := repo("full")          // first scan done
	refreshOnly := repo("staged") // only a staged-refresh scan: still unscanned
	otherTool := repo("other")    // scanned by another scanner only
	gone := repo("gone")          // removed: never backfilled
	if err := s.MarkRepoDeleted(ctx, gone); err != nil {
		t.Fatal(err)
	}
	mustScan := func(repoID int64, scanner, expr string) {
		t.Helper()
		if _, err := s.InsertScan(ctx, repoID, scanner, "RANGE", expr); err != nil {
			t.Fatal(err)
		}
	}
	mustScan(full, "gitleaks", "")
	mustScan(full, "gitleaks", "refs/tulli/incoming/heads/main --not --branches --tags")
	mustScan(refreshOnly, "gitleaks", "refs/tulli/incoming/heads/main --not --branches --tags")
	mustScan(otherTool, "other", "")

	missing, err := s.ReposMissingFullScan(ctx, "gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, r := range missing {
		got[r.ID] = true
		if r.MirrorPath == "" {
			t.Errorf("repo %d: no mirror path", r.ID)
		}
	}
	// The store may hold other tests' repos: judge only this test's own.
	for id, want := range map[int64]bool{never: true, full: false, refreshOnly: true, otherTool: true, gone: false} {
		if got[id] != want {
			t.Errorf("repo %d: missing full scan = %v, want %v", id, got[id], want)
		}
	}

	tree := func(repoID int64, scanner, tip string) {
		t.Helper()
		if _, err := s.InsertTreeScan(ctx, repoID, scanner, "refs/heads/main", tip); err != nil {
			t.Fatal(err)
		}
	}
	tree(full, "trivy", "aaa")
	tree(full, "trivy", "bbb")
	tree(never, "other", "ccc")
	tree(gone, "trivy", "ddd")
	tips, err := s.LatestTreeScanTips(ctx, "trivy")
	if err != nil {
		t.Fatal(err)
	}
	if tips[full] != "bbb" {
		t.Errorf("tree tip of repo %d = %q, want the newest (bbb)", full, tips[full])
	}
	for _, id := range []int64{never, gone} {
		if tip, ok := tips[id]; ok {
			t.Errorf("repo %d: tree tip %q, want none", id, tip)
		}
	}
}
