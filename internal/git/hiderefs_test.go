package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// makeBareRepo creates a real bare mirror on disk (via git) for the reconcile test.
func makeBareRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "r.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, out)
	}
	return dir
}

// getHidden returns the quarantine entries of uploadpack.hideRefs, i.e. without
// the always-present staging namespace (asserted separately).
func getHidden(t *testing.T, repoPath string) []string {
	t.Helper()
	var got []string
	for _, h := range rawHidden(t, repoPath) {
		if h != StagingNamespace {
			got = append(got, h)
		}
	}
	return got
}

// rawHidden returns every uploadpack.hideRefs entry as written.
func rawHidden(t *testing.T, repoPath string) []string {
	t.Helper()
	out, err := exec.Command("git", "config", "--file", repoPath+"/config", "--get-all", "uploadpack.hideRefs").Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return nil // key absent
		}
		t.Fatalf("git config --get-all: %v", err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" {
			got = append(got, l)
		}
	}
	return got
}

func TestSetHiddenRefs(t *testing.T) {
	repo := makeBareRepo(t)
	ctx := context.Background()

	// Set two refs.
	if err := SetHiddenRefs(ctx, repo, []string{"refs/heads/evil", "refs/tags/bad"}); err != nil {
		t.Fatal(err)
	}
	if got := getHidden(t, repo); len(got) != 2 || got[0] != "refs/heads/evil" || got[1] != "refs/tags/bad" {
		t.Fatalf("hidden = %v, want the two refs", got)
	}

	// Idempotent + replaces (not accumulates): reconcile to a different single ref.
	if err := SetHiddenRefs(ctx, repo, []string{"refs/heads/only"}); err != nil {
		t.Fatal(err)
	}
	if got := getHidden(t, repo); len(got) != 1 || got[0] != "refs/heads/only" {
		t.Fatalf("after re-reconcile hidden = %v, want [refs/heads/only] (no accumulation)", got)
	}

	// Empty slice clears the block (self-heal on un-quarantine).
	if err := SetHiddenRefs(ctx, repo, nil); err != nil {
		t.Fatal(err)
	}
	if got := getHidden(t, repo); got != nil {
		t.Fatalf("after clear hidden = %v, want none", got)
	}

	// The staging namespace survives every reconcile, including a clear.
	if raw := rawHidden(t, repo); len(raw) != 1 || raw[0] != StagingNamespace {
		t.Fatalf("after clear raw hideRefs = %v, want only %s", raw, StagingNamespace)
	}

	// Clearing an already-empty set is a no-op success (--unset-all exit 5).
	if err := SetHiddenRefs(ctx, repo, nil); err != nil {
		t.Fatalf("clearing an empty set should succeed: %v", err)
	}
}

func TestSetHiddenRefs_NotBareRepo(t *testing.T) {
	if err := SetHiddenRefs(context.Background(), t.TempDir(), []string{"refs/heads/x"}); err == nil {
		t.Fatal("want error for a non-bare-repo path")
	}
}

// While hideRefs is rewritten, a concurrent reader (upload-pack serving a
// fetch) must never see a config without the quarantined ref or the staging
// namespace. The old clear-then-add rewrite left a window with none at all.
func TestSetHiddenRefs_NeverUnhidesWhileRewriting(t *testing.T) {
	repo := makeBareRepo(t)
	ctx := context.Background()
	evil := "refs/heads/evil"
	if err := SetHiddenRefs(ctx, repo, []string{evil}); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { // the reconciler, flipping between two sets that both hide evil
		sets := [][]string{{evil, "refs/tags/a"}, {"refs/tags/b", evil}}
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := SetHiddenRefs(ctx, repo, sets[i%2]); err != nil {
				done <- err
				return
			}
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	reads := 0
	for time.Now().Before(deadline) {
		out, err := exec.Command("git", "config", "--file", repo+"/config", "--get-all", "uploadpack.hideRefs").Output()
		reads++
		got := string(out)
		if err != nil || !strings.Contains(got, evil+"\n") || !strings.Contains(got, StagingNamespace) {
			close(stop)
			t.Fatalf("read %d saw hideRefs = %q (err %v): the quarantined ref or staging was unhidden", reads, got, err)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if reads < 20 {
		t.Logf("only %d reads", reads)
	}
}

// Unchanged sets do not rewrite the file; other config keys survive a
// rewrite; no temp or lock file is left behind.
func TestSetHiddenRefs_NoOpAndPreserves(t *testing.T) {
	repo := makeBareRepo(t)
	ctx := context.Background()
	if out, err := exec.Command("git", "config", "--file", repo+"/config", "remote.origin.url", "https://h/o/r").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	SetHiddenRefs(ctx, repo, []string{"refs/heads/evil"})
	st1, _ := os.Stat(repo + "/config")
	time.Sleep(20 * time.Millisecond)
	if err := SetHiddenRefs(ctx, repo, []string{"refs/heads/evil", "refs/heads/evil"}); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(repo + "/config"); !os.SameFile(st1, st2) || !st2.ModTime().Equal(st1.ModTime()) {
		t.Error("an unchanged set rewrote the config")
	}
	SetHiddenRefs(ctx, repo, []string{"refs/tags/x"})
	if out, _ := exec.Command("git", "config", "--file", repo+"/config", "remote.origin.url").Output(); strings.TrimSpace(string(out)) != "https://h/o/r" {
		t.Errorf("remote.origin.url lost: %q", out)
	}
	ents, _ := os.ReadDir(repo)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "config.") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

// A fresh lock held by another git writer makes us wait and then fail
// (the previous hideRefs stay); a stale one from a crash is taken over.
func TestSetHiddenRefs_ConfigLock(t *testing.T) {
	repo := makeBareRepo(t)
	ctx := context.Background()
	SetHiddenRefs(ctx, repo, []string{"refs/heads/evil"})
	lock := repo + "/config.lock"
	os.WriteFile(lock, nil, 0o644)
	ctx2, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if err := SetHiddenRefs(ctx2, repo, []string{"refs/heads/other"}); err == nil {
		t.Fatal("wrote through a held config.lock")
	}
	if got := getHidden(t, repo); len(got) != 1 || got[0] != "refs/heads/evil" {
		t.Errorf("hidden = %v, want the previous set untouched", got)
	}
	old := time.Now().Add(-10 * time.Minute)
	os.Chtimes(lock, old, old)
	if err := SetHiddenRefs(ctx, repo, []string{"refs/heads/other"}); err != nil {
		t.Fatalf("stale lock not taken over: %v", err)
	}
	if got := getHidden(t, repo); len(got) != 1 || got[0] != "refs/heads/other" {
		t.Errorf("hidden = %v", got)
	}
}
