package git

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// refreshFixture is an upstream working repo plus a tulli-style bare mirror
// cloned from it. The test mutates upstream and drives the mirror's staging.
type refreshFixture struct {
	t        *testing.T
	upstream string // non-bare working repo (acts as the upstream remote)
	mirror   string // bare mirror, as gitCloneMirror makes it
}

func newRefreshFixture(t *testing.T) *refreshFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	base := t.TempDir()
	f := &refreshFixture{t: t, upstream: filepath.Join(base, "up"), mirror: filepath.Join(base, "m.git")}
	if err := os.MkdirAll(f.upstream, 0o755); err != nil {
		t.Fatal(err)
	}
	f.git("init", "-q", "-b", "main", ".")
	f.commit("one")
	f.git("tag", "v1")
	f.git("branch", "rewrite")
	f.git("branch", "gone")
	if err := gitCloneMirror(context.Background(), f.upstream, f.mirror); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *refreshFixture) git(args ...string) string {
	f.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = f.upstream
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (f *refreshFixture) commit(name string) string {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.upstream, name+".txt"), []byte(name), 0o644); err != nil {
		f.t.Fatal(err)
	}
	f.git("add", "-A")
	f.git("commit", "-q", "-m", name)
	return f.git("rev-parse", "HEAD")
}

func (f *refreshFixture) servedSHA(ref string) string {
	f.t.Helper()
	out, err := runGit(context.Background(), f.mirror, "for-each-ref", "--format=%(objectname)", ref)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func TestRefresh_NoChangesAfterFirstFetch(t *testing.T) {
	f := newRefreshFixture(t)
	ctx := context.Background()
	if err := FetchIncoming(ctx, f.mirror, f.upstream); err != nil {
		t.Fatal(err)
	}
	changes, err := DiffIncoming(ctx, f.mirror)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("fresh mirror should match upstream, got %+v", changes)
	}
}

func TestRefresh_ClassifiesAndPromotes(t *testing.T) {
	f := newRefreshFixture(t)
	ctx := context.Background()
	oldMain := f.servedSHA("refs/heads/main")
	oldTag := f.servedSHA("refs/tags/v1")

	// Upstream moves on: fast-forward main, a new branch and tag, a rewritten
	// branch, a moved tag and a deleted branch.
	ffMain := f.commit("two")
	f.git("tag", "v2")
	f.git("checkout", "-q", "-b", "feat")
	feat := f.commit("feat")
	f.git("checkout", "-q", "--orphan", "tmp")
	f.git("rm", "-q", "-rf", ".")
	rewritten := f.commit("rewritten")
	f.git("branch", "-f", "rewrite", rewritten)
	f.git("checkout", "-q", "main")
	f.git("branch", "-D", "tmp")
	f.git("tag", "-f", "v1", ffMain)
	f.git("branch", "-D", "gone")

	if err := FetchIncoming(ctx, f.mirror, f.upstream); err != nil {
		t.Fatal(err)
	}

	// Staging must not change what is served.
	if got := f.servedSHA("refs/heads/main"); got != oldMain {
		t.Fatalf("fetch moved served main: %s, want %s", got, oldMain)
	}

	changes, err := DiffIncoming(ctx, f.mirror)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]RefChange{
		"refs/heads/feat":    {Ref: "refs/heads/feat", NewSHA: feat, Kind: ChangeCreate},
		"refs/heads/gone":    {Ref: "refs/heads/gone", OldSHA: oldMain, Kind: ChangeDelete},
		"refs/heads/main":    {Ref: "refs/heads/main", OldSHA: oldMain, NewSHA: ffMain, Kind: ChangeFastForward},
		"refs/heads/rewrite": {Ref: "refs/heads/rewrite", OldSHA: oldMain, NewSHA: rewritten, Kind: ChangeForce},
		"refs/tags/v1":       {Ref: "refs/tags/v1", OldSHA: oldTag, NewSHA: ffMain, Kind: ChangeTagMove},
		"refs/tags/v2":       {Ref: "refs/tags/v2", NewSHA: ffMain, Kind: ChangeCreate},
	}
	if len(changes) != len(want) {
		t.Fatalf("got %d changes %+v, want %d", len(changes), changes, len(want))
	}
	for i, c := range changes {
		if i > 0 && changes[i-1].Ref >= c.Ref {
			t.Errorf("changes not sorted by ref: %s before %s", changes[i-1].Ref, c.Ref)
		}
		if w, ok := want[c.Ref]; !ok || w != c {
			t.Errorf("change %s = %+v, want %+v", c.Ref, c, want[c.Ref])
		}
	}

	for _, c := range changes {
		if err := PromoteRef(ctx, f.mirror, c); err != nil {
			t.Fatalf("promote %s: %v", c.Ref, err)
		}
	}
	after, err := DiffIncoming(ctx, f.mirror)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("after promoting everything served should equal staged, got %+v", after)
	}
	if got := f.servedSHA("refs/heads/gone"); got != "" {
		t.Fatalf("deleted branch still served at %s", got)
	}
}

// A promotion is a compare-and-swap: a stale change must not clobber a served
// ref that moved in the meantime.
func TestPromoteRef_StaleChangeRefused(t *testing.T) {
	f := newRefreshFixture(t)
	ctx := context.Background()
	oldMain := f.servedSHA("refs/heads/main")
	two := f.commit("two")
	three := f.commit("three")
	if err := FetchIncoming(ctx, f.mirror, f.upstream); err != nil {
		t.Fatal(err)
	}
	if err := PromoteRef(ctx, f.mirror, RefChange{Ref: "refs/heads/main", OldSHA: oldMain, NewSHA: three}); err != nil {
		t.Fatal(err)
	}
	err := PromoteRef(ctx, f.mirror, RefChange{Ref: "refs/heads/main", OldSHA: oldMain, NewSHA: two})
	if !errors.Is(err, ErrRefMoved) {
		t.Fatalf("stale move: err = %v, want ErrRefMoved", err)
	}
	if got := f.servedSHA("refs/heads/main"); got != three {
		t.Fatalf("served main = %s, want %s", got, three)
	}
	// A CREATE for a ref that already exists is stale too.
	err = PromoteRef(ctx, f.mirror, RefChange{Ref: "refs/heads/main", NewSHA: two})
	if !errors.Is(err, ErrRefMoved) {
		t.Fatalf("stale create: err = %v, want ErrRefMoved", err)
	}
	// So is a DELETE whose expected old value is gone.
	err = PromoteRef(ctx, f.mirror, RefChange{Ref: "refs/heads/main", OldSHA: oldMain})
	if !errors.Is(err, ErrRefMoved) {
		t.Fatalf("stale delete: err = %v, want ErrRefMoved", err)
	}
}

func TestPromoteRef_RefusesNonServedRef(t *testing.T) {
	f := newRefreshFixture(t)
	err := PromoteRef(context.Background(), f.mirror, RefChange{Ref: "refs/tulli/x", NewSHA: f.servedSHA("refs/heads/main")})
	if err == nil {
		t.Fatal("promoting outside refs/heads|tags must be refused")
	}
}

// Staged refs are never advertised: FetchIncoming hides the namespace itself,
// and a later quarantine reconcile keeps it hidden.
func TestRefresh_StagingIsHidden(t *testing.T) {
	f := newRefreshFixture(t)
	ctx := context.Background()
	f.commit("two")
	if err := FetchIncoming(ctx, f.mirror, f.upstream); err != nil {
		t.Fatal(err)
	}
	assertNoStagingAdvertised := func(when string) {
		t.Helper()
		out, err := exec.Command("git", "ls-remote", f.mirror).CombinedOutput()
		if err != nil {
			t.Fatalf("ls-remote: %v\n%s", err, out)
		}
		if strings.Contains(string(out), StagingNamespace) {
			t.Fatalf("%s: staging refs advertised:\n%s", when, out)
		}
		if !strings.Contains(string(out), "refs/heads/main") {
			t.Fatalf("%s: served main not advertised:\n%s", when, out)
		}
	}
	assertNoStagingAdvertised("after fetch")

	if err := SetHiddenRefs(ctx, f.mirror, []string{"refs/heads/rewrite"}); err != nil {
		t.Fatal(err)
	}
	assertNoStagingAdvertised("after quarantine reconcile")
	if err := SetHiddenRefs(ctx, f.mirror, nil); err != nil {
		t.Fatal(err)
	}
	assertNoStagingAdvertised("after clearing quarantine")

	// FetchIncoming must not duplicate the entry on every run.
	if err := FetchIncoming(ctx, f.mirror, f.upstream); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, h := range rawHidden(t, f.mirror) {
		if h == StagingNamespace {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("staging namespace listed %d times in hideRefs, want 1", n)
	}
}

func TestIncomingServedRefMapping(t *testing.T) {
	for _, served := range []string{"refs/heads/main", "refs/heads/a/b", "refs/tags/v1.2.3"} {
		in := IncomingRef(served)
		if !strings.HasPrefix(in, IncomingPrefix) {
			t.Errorf("IncomingRef(%s) = %s, not under %s", served, in, IncomingPrefix)
		}
		if back := ServedRef(in); back != served {
			t.Errorf("ServedRef(IncomingRef(%s)) = %s", served, back)
		}
	}
	if got := ServedRef("refs/heads/main"); got != "" {
		t.Errorf("ServedRef of a served ref = %q, want empty", got)
	}
}
