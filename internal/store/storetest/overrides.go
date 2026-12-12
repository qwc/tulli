package storetest

import (
	"context"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
)

// OverrideStore is what the waiver contract needs (spec §6.6, #50).
type OverrideStore interface {
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	PutOverride(ctx context.Context, repoID int64, ref, fingerprint, reason, actor string) (core.Override, error)
	OverridesForRepo(ctx context.Context, repoID int64) ([]core.Override, error)
	OverriddenFingerprints(ctx context.Context, repoID int64, ref string) ([]string, error)
	OverrideByID(ctx context.Context, repoID, id int64) (core.Override, bool, error)
	DeleteOverride(ctx context.Context, repoID, id int64) (bool, error)
}

// Overrides: CRUD by stable ID, one per (repo, scope, key), scoped to its repo;
// a deleted waiver no longer waives.
func Overrides(t *testing.T, s OverrideStore) {
	ctx := context.Background()
	a, _ := s.UpsertRepo(ctx, "https://h/ovr/a", "/m/ovr-a.git")
	b, _ := s.UpsertRepo(ctx, "https://h/ovr/b", "/m/ovr-b.git")
	const key = "leak:0123456789abcdef0123456789abcdef"
	o, err := s.PutOverride(ctx, a, "", key, "doc example", "ann")
	if err != nil || o.ID == 0 || o.RepoID != a || o.Ref != "" || o.Fingerprint != key || o.Reason != "doc example" || o.CreatedAt.IsZero() {
		t.Fatalf("PutOverride = %+v, %v", o, err)
	}
	again, err := s.PutOverride(ctx, a, "", key, "doc example, checked", "bob")
	if err != nil || again.ID != o.ID || again.Reason != "doc example, checked" || again.Actor != "bob" {
		t.Errorf("second PutOverride = %+v, %v; want the same ID with the new reason", again, err)
	}
	scoped, _ := s.PutOverride(ctx, a, "refs/heads/dev", key, "dev only", "ann")
	if scoped.ID == o.ID || scoped.Ref != "refs/heads/dev" {
		t.Errorf("a ref-scoped waiver of the same key must be its own object: %+v", scoped)
	}
	s.PutOverride(ctx, b, "", key, "other repo", "ann")
	if l, _ := s.OverridesForRepo(ctx, a); len(l) != 2 {
		t.Errorf("OverridesForRepo(a) = %+v, want 2", l)
	}
	if got, ok, err := s.OverrideByID(ctx, a, o.ID); err != nil || !ok || got.Reason != "doc example, checked" {
		t.Errorf("OverrideByID = %+v %v %v", got, ok, err)
	}
	if _, ok, _ := s.OverrideByID(ctx, b, o.ID); ok {
		t.Error("OverrideByID found a waiver under another repo")
	}
	if ok, _ := s.DeleteOverride(ctx, b, o.ID); ok {
		t.Error("DeleteOverride deleted through another repo")
	}
	if ok, err := s.DeleteOverride(ctx, a, o.ID); err != nil || !ok {
		t.Fatalf("DeleteOverride = %v %v", ok, err)
	}
	if ok, _ := s.DeleteOverride(ctx, a, o.ID); ok {
		t.Error("DeleteOverride twice reported a delete")
	}
	// The repo-wide waiver is gone: main is no longer waived, dev still is.
	if fps, _ := s.OverriddenFingerprints(ctx, a, "refs/heads/main"); len(fps) != 0 {
		t.Errorf("main still waived after delete: %v", fps)
	}
	if fps, _ := s.OverriddenFingerprints(ctx, a, "refs/heads/dev"); len(fps) != 1 {
		t.Errorf("dev waiver lost: %v", fps)
	}
	if l, _ := s.OverridesForRepo(ctx, b); len(l) != 1 {
		t.Errorf("repo b's waiver lost: %+v", l)
	}
}
