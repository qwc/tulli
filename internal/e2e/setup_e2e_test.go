package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/web"
)

// TestE2E_SetupPageConfigFetchesAsUser follows the /setup page literally (#20):
// download the git config fragment from the web UI, store the token with
// `git credential approve`, then clone the plain upstream URL. The clone must
// go through tulli, authenticated as the user (http.proactiveAuth: tulli never
// asks with a 401, so without it git would fetch anonymously), while the push
// URL stays upstream.
func TestE2E_SetupPageConfigFetchesAsUser(t *testing.T) {
	const adminTok = "admin-secret"
	up := t.TempDir()
	makeUpstream(t, filepath.Join(up, "example.com/acme/widget"), "via setup\n")
	s := newStack(t, "file://"+up, noopScanner{})

	ctx := context.Background()
	uid, err := s.st.InsertUser(ctx, "dev", auth.RoleViewer, auth.KindHuman)
	if err != nil {
		t.Fatal(err)
	}
	const userTok = "dev-token-0123456789"
	if err := s.st.InsertToken(ctx, uid, auth.HashToken(userTok)); err != nil {
		t.Fatal(err)
	}

	w := web.New(s.st, auth.NewDBProvider(s.st), adminTok, []byte("k"), false, discardLogger()).
		WithSettings(settings.Static{Hosts: []string{"example.com"}, GitURL: s.ts.URL})
	ws := httptest.NewServer(w.Handler())
	t.Cleanup(ws.Close)

	// The download, fetched with the user's own token as a bearer.
	req, _ := http.NewRequest("GET", ws.URL+"/setup/tulli.gitconfig", nil)
	req.Header.Set("Authorization", "Bearer "+userTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	frag, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download = %d %s", resp.StatusCode, frag)
	}

	// A user's machine: an empty HOME with only the fragment included and a
	// credential helper, as the page instructs.
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "git")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "tulli.gitconfig"), frag, 0o644); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(home, ".gitconfig"),
		"GIT_TERMINAL_PROMPT=0")
	userGit := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = env
		cmd.Dir = home
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	userGit("", "config", "--global", "include.path", "~/.config/git/tulli.gitconfig")
	userGit("", "config", "--global", "credential.helper", "store")
	host := strings.TrimPrefix(s.ts.URL, "http://")
	userGit("protocol=http\nhost="+host+"\nusername=dev\npassword="+userTok+"\n\n", "credential", "approve")

	dst := filepath.Join(home, "widget")
	userGit("", "clone", "-q", "https://example.com/acme/widget.git", dst)
	if got, err := os.ReadFile(filepath.Join(dst, "README.md")); err != nil || string(got) != "via setup\n" {
		t.Fatalf("cloned README = %q, %v", got, err)
	}
	if push := userGit("", "-C", dst, "remote", "get-url", "--push", "origin"); push != "https://example.com/acme/widget.git" {
		t.Errorf("push URL = %s, want upstream", push)
	}

	var asUser, anon int
	for _, e := range s.st.Events() {
		switch {
		case e.UserID == uid:
			asUser++
		case e.UserID == 0:
			anon++
		}
	}
	ver := userGit("", "version")
	if !gitAtLeast(ver, 2, 46) {
		// What the page promises for old git: proactiveAuth is ignored, the
		// clone still works, anonymously.
		t.Logf("%s predates http.proactiveAuth (2.46): checking the anonymous fallback", ver)
		if asUser != 0 || anon == 0 {
			t.Errorf("fetch events on old git: %d as the user, %d anonymous; want anonymous", asUser, anon)
		}
		return
	}
	if asUser == 0 || anon != 0 {
		t.Errorf("fetch events (%s): %d as the user, %d anonymous; want all as the user (%+v)", ver, asUser, anon, s.st.Events())
	}
}

// gitAtLeast reports whether `git version` output (e.g. "git version 2.43.0"
// or "git version 2.39.5 (Apple Git-154)") is at least major.minor.
func gitAtLeast(version string, major, minor int) bool {
	var ma, mi int
	if _, err := fmt.Sscanf(strings.TrimPrefix(version, "git version "), "%d.%d", &ma, &mi); err != nil {
		return false
	}
	return ma > major || (ma == major && mi >= minor)
}

func TestGitAtLeast(t *testing.T) {
	for v, want := range map[string]bool{
		"git version 2.55.0":                 true,
		"git version 2.46.0":                 true,
		"git version 2.43.0":                 false,
		"git version 2.39.5 (Apple Git-154)": false,
		"git version 3.0.0":                  true,
		"garbage":                            false,
	} {
		if got := gitAtLeast(v, 2, 46); got != want {
			t.Errorf("gitAtLeast(%q) = %v, want %v", v, got, want)
		}
	}
}
