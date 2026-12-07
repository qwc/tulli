// Package storetest holds contract tests that every store backend must pass, so
// internal/store.Mem (the test fake) and internal/store/pg (production) cannot
// drift apart. Each backend's own _test.go calls these with a fresh store.
package storetest

import (
	"context"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
)

// RefreshStore is the staged-refresh surface (spec §8.9) plus the few calls the
// contract needs to set up repos and users.
type RefreshStore interface {
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	InsertAccessEvent(ctx context.Context, a core.Access) error
	MarkRepoDeleted(ctx context.Context, id int64) error
	InsertUser(ctx context.Context, name string, role auth.Role, kind auth.Kind) (int64, error)

	RefreshCandidates(ctx context.Context) ([]core.RefreshCandidate, error)
	RepoRefreshInfo(ctx context.Context, repoID int64) (core.RefreshCandidate, bool, error)
	ListHeldRefUpdates(ctx context.Context) ([]core.RefUpdate, error)
	MarkRefreshed(ctx context.Context, repoID int64, startedAt time.Time) error
	RequestRefresh(ctx context.Context, repoID int64, at time.Time) (bool, error)
	SetRepoCooldown(ctx context.Context, repoID int64, cooldown *time.Duration) (bool, error)

	StageRefUpdate(ctx context.Context, repoID int64, ref, oldSHA, newSHA, kind string, seenAt time.Time) (core.RefUpdate, bool, error)
	SupersedeOpenRefUpdatesExcept(ctx context.Context, repoID int64, keep []string) (int64, error)
	OpenRefUpdates(ctx context.Context, repoID int64) ([]core.RefUpdate, error)
	SetRefUpdateScanState(ctx context.Context, id int64, state string) error
	ResolveRefUpdate(ctx context.Context, id int64, state string, actor int64, reason string) (bool, error)
	ApproveRefUpdate(ctx context.Context, id int64, promoteNow bool, actor int64, reason string) (bool, error)
	RefUpdateByID(ctx context.Context, id int64) (core.RefUpdate, bool, error)
	ListRefUpdates(ctx context.Context, repoID int64, limit int) ([]core.RefUpdate, error)
}

const (
	sha1 = "1111111111111111111111111111111111111111"
	sha2 = "2222222222222222222222222222222222222222"
	sha3 = "3333333333333333333333333333333333333333"
)

// RefUpdates checks the ref_updates lifecycle: entry states, idempotence,
// supersede, rejection memory, approval and closing.
func RefUpdates(t *testing.T, s RefreshStore) {
	ctx := context.Background()
	repo, err := s.UpsertRepo(ctx, "https://example.test/refupdates", "/m/refupdates.git")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := s.InsertUser(ctx, "refupdates-admin", auth.RoleAdmin, auth.KindHuman)
	if err != nil {
		t.Fatal(err)
	}
	seen := time.Now().Truncate(time.Second)
	stage := func(ref, oldSHA, newSHA, kind string) (core.RefUpdate, bool) {
		t.Helper()
		seen = seen.Add(time.Minute)
		u, created, err := s.StageRefUpdate(ctx, repo, ref, oldSHA, newSHA, kind, seen)
		if err != nil {
			t.Fatalf("stage %s: %v", ref, err)
		}
		return u, created
	}
	get := func(id int64) core.RefUpdate {
		t.Helper()
		u, ok, err := s.RefUpdateByID(ctx, id)
		if err != nil || !ok {
			t.Fatalf("RefUpdateByID(%d): ok=%v err=%v", id, ok, err)
		}
		return u
	}

	// Entry states (§8.9): a fast-forward is STAGED + PENDING scan, a moved tag
	// is HELD, a deletion needs no scan.
	ff, created := stage("refs/heads/main", sha1, sha2, core.RefFastForward)
	if !created || ff.State != core.UpdateStaged || ff.ScanState != core.ScanPending ||
		ff.OldSHA != sha1 || ff.NewSHA != sha2 || ff.FirstSeenAt.IsZero() {
		t.Fatalf("fast-forward entry = %+v (created %v)", ff, created)
	}
	tag, _ := stage("refs/tags/v1", sha1, sha3, core.RefTagMove)
	if tag.State != core.UpdateHeld {
		t.Fatalf("tag move state = %s, want HELD", tag.State)
	}
	held, err := s.ListHeldRefUpdates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := countRepo(held, repo); n != 1 {
		t.Fatalf("held updates for repo = %d, want 1 (the tag move)", n)
	}
	del, _ := stage("refs/heads/gone", sha1, "", core.RefDelete)
	if del.ScanState != core.ScanClean || del.NewSHA != "" {
		t.Fatalf("delete entry = %+v, want scan CLEAN and no new sha", del)
	}

	// Seeing the same upstream state again is a no-op: the cooldown keeps
	// counting from the first sighting.
	again, created := stage("refs/heads/main", sha1, sha2, core.RefFastForward)
	if created || again.ID != ff.ID {
		t.Fatalf("restaging the same change: created=%v id=%d, want no-op on %d", created, again.ID, ff.ID)
	}

	// A newer upstream value supersedes the open update and restarts the clock.
	newer, created := stage("refs/heads/main", sha1, sha3, core.RefFastForward)
	if !created || newer.ID == ff.ID {
		t.Fatalf("newer change not inserted: %+v", newer)
	}
	if old := get(ff.ID); old.State != core.UpdateSuperseded || old.DecidedAt.IsZero() {
		t.Fatalf("older update = %+v, want SUPERSEDED with decided_at", old)
	}
	if !newer.FirstSeenAt.After(ff.FirstSeenAt) {
		t.Fatalf("superseding update kept first_seen_at %v (older: %v); its cooldown must restart", newer.FirstSeenAt, ff.FirstSeenAt)
	}
	if again.FirstSeenAt != ff.FirstSeenAt {
		t.Fatalf("a no-op restage changed first_seen_at")
	}

	open, err := s.OpenRefUpdates(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 3 || open[0].Ref != "refs/heads/gone" || open[1].Ref != "refs/heads/main" || open[2].Ref != "refs/tags/v1" {
		t.Fatalf("open updates = %+v, want gone/main/v1 sorted by ref", open)
	}

	// Scan state is recorded.
	if err := s.SetRefUpdateScanState(ctx, newer.ID, core.ScanFindings); err != nil {
		t.Fatal(err)
	}
	if u := get(newer.ID); u.ScanState != core.ScanFindings {
		t.Fatalf("scan state = %s, want FINDINGS", u.ScanState)
	}

	// Rejecting a held tag move is remembered: the same move is not re-staged
	// on every refresh, but a different one is.
	ok, err := s.ResolveRefUpdate(ctx, tag.ID, core.UpdateRejected, admin, "release tag rewritten")
	if err != nil || !ok {
		t.Fatalf("reject: ok=%v err=%v", ok, err)
	}
	if u := get(tag.ID); u.State != core.UpdateRejected || u.DecidedBy != admin || u.Reason != "release tag rewritten" {
		t.Fatalf("rejected = %+v", u)
	}
	if u, created := stage("refs/tags/v1", sha1, sha3, core.RefTagMove); created || u.ID != tag.ID {
		t.Fatalf("rejected move re-staged: created=%v %+v", created, u)
	}
	moved, created := stage("refs/tags/v1", sha1, sha2, core.RefTagMove)
	if !created || moved.State != core.UpdateHeld {
		t.Fatalf("a different tag move must be held again: created=%v %+v", created, moved)
	}

	if held, _ := s.ListHeldRefUpdates(ctx); countRepo(held, repo) != 1 {
		t.Fatalf("held after reject + new move = %d, want 1", countRepo(held, repo))
	}

	// Closing is only possible from an open state.
	if ok, _ := s.ResolveRefUpdate(ctx, tag.ID, core.UpdatePromoted, 0, ""); ok {
		t.Fatal("a rejected update must not be promotable")
	}

	// Approval releases a held update; promote-now is sticky; an automatic
	// promotion afterwards keeps the human's actor and reason.
	ok, err = s.ApproveRefUpdate(ctx, moved.ID, true, admin, "verified with maintainers")
	if err != nil || !ok {
		t.Fatalf("approve: ok=%v err=%v", ok, err)
	}
	if u := get(moved.ID); u.State != core.UpdateStaged || !u.PromoteNow || u.DecidedBy != admin {
		t.Fatalf("approved = %+v, want STAGED + promote_now by admin", u)
	}
	ok, err = s.ResolveRefUpdate(ctx, moved.ID, core.UpdatePromoted, 0, "")
	if err != nil || !ok {
		t.Fatalf("promote: ok=%v err=%v", ok, err)
	}
	if u := get(moved.ID); u.State != core.UpdatePromoted || u.DecidedBy != admin || u.Reason != "verified with maintainers" {
		t.Fatalf("promoted = %+v, want the approver kept", u)
	}

	// Upstream reverted main: everything not kept is superseded.
	n, err := s.SupersedeOpenRefUpdatesExcept(ctx, repo, []string{"refs/heads/gone"})
	if err != nil || n != 1 {
		t.Fatalf("supersede except: n=%d err=%v, want 1 (main)", n, err)
	}
	if n, err := s.SupersedeOpenRefUpdatesExcept(ctx, repo, nil); err != nil || n != 1 {
		t.Fatalf("supersede all: n=%d err=%v, want 1 (gone)", n, err)
	}
	if open, _ := s.OpenRefUpdates(ctx, repo); len(open) != 0 {
		t.Fatalf("open after supersede = %+v", open)
	}

	// History, newest first, limited.
	list, err := s.ListRefUpdates(ctx, repo, 2)
	if err != nil || len(list) != 2 || list[0].ID <= list[1].ID {
		t.Fatalf("ListRefUpdates = %+v (err %v), want 2 newest-first", list, err)
	}
	if _, ok, _ := s.RefUpdateByID(ctx, 999999); ok {
		t.Fatal("RefUpdateByID of a missing id reported ok")
	}
}

// RefreshScheduling checks the per-repo refresh bookkeeping.
func RefreshScheduling(t *testing.T, s RefreshStore) {
	ctx := context.Background()
	repo, err := s.UpsertRepo(ctx, "https://example.test/sched", "/m/sched.git")
	if err != nil {
		t.Fatal(err)
	}
	gone, err := s.UpsertRepo(ctx, "https://example.test/sched-gone", "/m/sched-gone.git")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRepoDeleted(ctx, gone); err != nil {
		t.Fatal(err)
	}
	find := func() core.RefreshCandidate {
		t.Helper()
		cs, err := s.RefreshCandidates(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var found *core.RefreshCandidate
		for i := range cs {
			if cs[i].ID == gone {
				t.Fatal("a tombstoned repo must not be a refresh candidate")
			}
			if cs[i].ID == repo {
				found = &cs[i]
			}
		}
		if found == nil {
			t.Fatal("repo missing from refresh candidates")
		}
		return *found
	}

	if info, ok, err := s.RepoRefreshInfo(ctx, repo); err != nil || !ok || info.ID != repo || info.UpstreamURL != "https://example.test/sched" {
		t.Fatalf("RepoRefreshInfo = %+v ok=%v err=%v", info, ok, err)
	}
	if _, ok, _ := s.RepoRefreshInfo(ctx, gone); ok {
		t.Fatal("RepoRefreshInfo of a tombstoned repo reported ok")
	}
	c := find()
	if c.FirstSeen.IsZero() || !c.LastRefreshed.IsZero() || !c.LastPulled.IsZero() ||
		!c.RefreshRequested.IsZero() || c.Cooldown != nil || c.MirrorPath != "/m/sched.git" {
		t.Fatalf("fresh candidate = %+v", c)
	}

	if err := s.InsertAccessEvent(ctx, core.Access{RepoID: repo, Status: 200}); err != nil {
		t.Fatal(err)
	}
	if c := find(); c.LastPulled.IsZero() {
		t.Fatal("a pull must set LastPulled")
	}

	// A request made before the refresh started is consumed; one made after it
	// survives.
	t0 := time.Now().Truncate(time.Millisecond)
	if ok, err := s.RequestRefresh(ctx, repo, t0); err != nil || !ok {
		t.Fatalf("request: ok=%v err=%v", ok, err)
	}
	if err := s.MarkRefreshed(ctx, repo, t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	c = find()
	if !c.RefreshRequested.IsZero() || !c.LastRefreshed.Equal(t0.Add(time.Second)) {
		t.Fatalf("after refresh: %+v", c)
	}
	if _, err := s.RequestRefresh(ctx, repo, t0.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRefreshed(ctx, repo, t0.Add(time.Second+500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c := find(); !c.RefreshRequested.Equal(t0.Add(2 * time.Second)) {
		t.Fatalf("a request made during the refresh was swallowed: %+v", c)
	}
	if ok, _ := s.RequestRefresh(ctx, gone, t0); ok {
		t.Fatal("refresh request on a tombstoned repo must report not found")
	}

	d := 90 * time.Minute
	if ok, err := s.SetRepoCooldown(ctx, repo, &d); err != nil || !ok {
		t.Fatalf("set cooldown: ok=%v err=%v", ok, err)
	}
	if c := find(); c.Cooldown == nil || *c.Cooldown != d {
		t.Fatalf("cooldown = %v, want %v", c.Cooldown, d)
	}
	if _, err := s.SetRepoCooldown(ctx, repo, nil); err != nil {
		t.Fatal(err)
	}
	if c := find(); c.Cooldown != nil {
		t.Fatalf("cooldown after reset = %v, want default (nil)", *c.Cooldown)
	}
}

func countRepo(us []core.RefUpdate, repoID int64) int {
	n := 0
	for _, u := range us {
		if u.RepoID == repoID {
			n++
		}
	}
	return n
}
