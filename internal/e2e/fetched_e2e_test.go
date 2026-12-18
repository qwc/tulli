package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
)

// What each fetch took (spec §5.9, #4), read along with real git over HTTP
// (protocol v2 and v0, with and without a token) and SSH.

func fetchedUpstream(t *testing.T) (up, upstream string, refs map[string]string) {
	t.Helper()
	up = t.TempDir()
	upstream = filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "fetched\n")
	makeUpstreamBranch(t, upstream, "feature", "second\n")
	run(t, upstream, "git", "-c", "user.email=t@t", "-c", "user.name=t", "tag", "-a", "-m", "v1", "v1", "main")
	refs = map[string]string{}
	for _, r := range []string{"refs/heads/main", "refs/heads/feature", "refs/tags/v1^{commit}"} {
		out, err := exec.Command("git", "-C", upstream, "rev-parse", r).Output()
		if err != nil {
			t.Fatal(err)
		}
		refs[strings.TrimSuffix(r, "^{commit}")] = strings.TrimSpace(string(out))
	}
	return up, upstream, refs
}

// rowsBy returns fetcher → "ref commit count" lines, sorted.
func rowsBy(t *testing.T, st *store.Mem) map[string][]string {
	t.Helper()
	repos, _ := st.ListRepos(context.Background())
	if len(repos) != 1 {
		t.Fatalf("repos = %+v", repos)
	}
	rows, _ := st.FetchedCommitsForRepo(context.Background(), repos[0].ID)
	out := map[string][]string{}
	for _, r := range rows {
		k := core.FetcherKey(r.UserID, r.SourceIP)
		out[k] = append(out[k], r.Ref+" "+r.Commit+" "+strconv.FormatInt(r.Count, 10))
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

func wantRows(refs map[string]string, count string) []string {
	out := []string{
		"refs/heads/feature " + refs["refs/heads/feature"] + " " + count,
		"refs/heads/main " + refs["refs/heads/main"] + " " + count,
		"refs/tags/v1 " + refs["refs/tags/v1"] + " " + count,
	}
	sort.Strings(out)
	return out
}

func TestE2E_HTTP_FetchedCommits(t *testing.T) {
	up, upstream, refs := fetchedUpstream(t)
	s := newStack(t, "file://"+up, noopScanner{})
	uid, err := s.st.CreateUser(context.Background(), auth.NewUser{Name: "Pat", Email: "pat@example.org",
		Role: auth.RoleViewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.CreateToken(context.Background(), auth.NewToken{UserID: uid, Hash: auth.HashToken("tok"),
		Name: "laptop", Scopes: []auth.Scope{auth.ScopeGit}}); err != nil {
		t.Fatal(err)
	}
	repoURL := s.ts.URL + "/repos/example.com/acme/widget"
	git := func(tok string, args ...string) {
		t.Helper()
		pre := []string{}
		if tok != "" {
			pre = append(pre, "-c", "http.extraHeader=Authorization: Bearer "+tok)
		}
		cmd := exec.Command("git", append(pre, args...)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	// Protocol v2 clone with a token: every served ref, the tag as its commit.
	dst := filepath.Join(t.TempDir(), "v2")
	git("tok", "-c", "protocol.version=2", "clone", "-q", repoURL, dst)
	checkClone(t, dst, upstream)
	me := core.FetcherKey(uid, "")
	if got := rowsBy(t, s.st); len(got) != 1 || strings.Join(got[me], "|") != strings.Join(wantRows(refs, "1"), "|") {
		t.Fatalf("after the v2 clone: %v\nwant %v", got, wantRows(refs, "1"))
	}

	// A fetch with nothing new takes no pack: nothing counted.
	git("tok", "-C", dst, "fetch", "-q", "origin")
	if got := rowsBy(t, s.st)[me]; strings.Join(got, "|") != strings.Join(wantRows(refs, "1"), "|") {
		t.Errorf("an up-to-date fetch was counted: %v", got)
	}

	// Anonymous protocol v0 clone: recorded by source IP.
	git("", "-c", "protocol.version=0", "clone", "-q", repoURL, filepath.Join(t.TempDir(), "v0"))
	got := rowsBy(t, s.st)
	if anon := got["ip:127.0.0.1"]; strings.Join(anon, "|") != strings.Join(wantRows(refs, "1"), "|") {
		t.Errorf("anonymous v0 clone: %v", got)
	}

	// Again with the token: the same rows, counted twice.
	git("tok", "clone", "-q", repoURL, filepath.Join(t.TempDir(), "again"))
	if got := rowsBy(t, s.st)[me]; strings.Join(got, "|") != strings.Join(wantRows(refs, "2"), "|") {
		t.Errorf("second clone: %v", got)
	}
}

func TestE2E_SSH_FetchedCommits(t *testing.T) {
	up, upstream, refs := fetchedUpstream(t)
	s := newSSHStack(t, "file://"+up)
	key, uid := registerClientKey(t, s)
	dst := filepath.Join(t.TempDir(), "ssh")
	if out, err := sshGit(t, s, key, "clone", "-q", s.url("example.com/acme/widget"), dst); err != nil {
		t.Fatalf("ssh clone: %v\n%s", err, out)
	}
	checkClone(t, dst, upstream)
	if got := rowsBy(t, s.st); strings.Join(got[core.FetcherKey(uid, "")], "|") != strings.Join(wantRows(refs, "1"), "|") || len(got) != 1 {
		t.Errorf("after the SSH clone: %v\nwant %v", got, wantRows(refs, "1"))
	}
}
