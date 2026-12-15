package storetest

import (
	"context"
	"testing"

	"codeberg.org/qwc/tulli/internal/verdict"
)

// FindingStore is what the rescan contract needs (#59).
type FindingStore interface {
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	InsertScan(ctx context.Context, repoID int64, scanner, scopeKind, scopeExpr string) (int64, error)
	InsertFinding(ctx context.Context, scanID, repoID int64, ref string, f verdict.Finding) error
	ReplaceFindings(ctx context.Context, repoID, scanID int64, scanner string, fs []verdict.RefFinding) error
	FindingsForRef(ctx context.Context, repoID int64, ref string) ([]verdict.Finding, error)
}

// ReplaceFindings: a rescan swaps one scanner's findings of one repo, and
// nothing else (other scanners, other repos).
func ReplaceFindings(t *testing.T, s FindingStore) {
	ctx := context.Background()
	a, err := s.UpsertRepo(ctx, "https://h/rescan/a", "/m/rescan-a.git")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.UpsertRepo(ctx, "https://h/rescan/b", "/m/rescan-b.git")
	scanA, _ := s.InsertScan(ctx, a, "gitleaks", "RANGE", "")
	scanB, _ := s.InsertScan(ctx, b, "gitleaks", "RANGE", "")
	old := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh, Commit: "c1", Fingerprint: "old"}
	other := verdict.Finding{Scanner: "trivy", Severity: verdict.SeverityLow, Fingerprint: "keep"}
	for _, err := range []error{
		s.InsertFinding(ctx, scanA, a, "refs/heads/main", old),
		s.InsertFinding(ctx, scanA, a, "refs/heads/dev", old),
		s.InsertFinding(ctx, scanA, a, "refs/heads/main", other),
		s.InsertFinding(ctx, scanB, b, "refs/heads/main", old),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	rescan, _ := s.InsertScan(ctx, a, "gitleaks", "RANGE", "")
	// The rescan judges it with today's noise rules (#57): now MEDIUM.
	fresh := verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityMedium, Commit: "c1", Fingerprint: "old",
		Snippet: "masked", LeakID: "0123456789abcdef0123456789abcdef", Line: 3, Noise: "path:docs",
		Shape: `{"length":20}`}
	if err := s.ReplaceFindings(ctx, a, rescan, "gitleaks", []verdict.RefFinding{{Ref: "refs/heads/main", Finding: fresh}}); err != nil {
		t.Fatal(err)
	}
	main, _ := s.FindingsForRef(ctx, a, "refs/heads/main")
	if len(main) != 2 {
		t.Fatalf("main = %+v, want the fresh gitleaks finding + the trivy one", main)
	}
	for _, f := range main {
		if f.Scanner == "gitleaks" && (f.Snippet != "masked" || f.LeakID != fresh.LeakID || f.Line != 3 ||
			f.Severity != verdict.SeverityMedium || f.Noise != "path:docs" || f.Shape != fresh.Shape) {
			t.Errorf("gitleaks finding not replaced: %+v", f)
		}
	}
	if dev, _ := s.FindingsForRef(ctx, a, "refs/heads/dev"); len(dev) != 0 {
		t.Errorf("dev = %+v, want none", dev)
	}
	if fb, _ := s.FindingsForRef(ctx, b, "refs/heads/main"); len(fb) != 1 {
		t.Errorf("another repo's findings changed: %+v", fb)
	}
	// An empty result clears the scanner's findings of the repo.
	if err := s.ReplaceFindings(ctx, a, rescan, "gitleaks", nil); err != nil {
		t.Fatal(err)
	}
	if main, _ := s.FindingsForRef(ctx, a, "refs/heads/main"); len(main) != 1 || main[0].Scanner != "trivy" {
		t.Errorf("after an empty rescan main = %+v, want only trivy", main)
	}
}
