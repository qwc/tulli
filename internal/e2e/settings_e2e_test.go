package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

const settingsAdminTok = "admin-secret-for-settings-e2e"

// settingsStack is the git stack plus a web server sharing one runtime
// settings provider, as main wires them (spec §5.3).
func settingsStack(t *testing.T, upstreamBase string, start settings.Start, production bool) (*stack, *httptest.Server, *settings.Layered) {
	t.Helper()
	l, err := settings.NewLayered(store.NewMem(), start, production, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := newStackWith(t, upstreamBase, noopScanner{}, l)
	w := web.New(s.st, auth.NewDBProvider(s.st), settingsAdminTok, []byte("k"), false, discardLogger()).WithSettings(l)
	ws := httptest.NewServer(w.Handler())
	t.Cleanup(ws.Close)
	return s, ws, l
}

func apiCall(t *testing.T, ws *httptest.Server, method, path, token string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r, _ := http.NewRequest(method, ws.URL+path, rd)
	r.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func cloneFails(t *testing.T, url string) string {
	t.Helper()
	out, err := exec.Command("git", "clone", "-q", url, filepath.Join(t.TempDir(), "x")).CombinedOutput()
	if err == nil {
		t.Fatalf("clone of %s should fail; output:\n%s", url, out)
	}
	return string(out)
}

// Security property (§5.3): a host removed through the API is refused on the
// very next fetch, with no restart, and a host added is served at once.
func TestE2E_HostChangedAtRuntimeAppliesToNextFetch(t *testing.T) {
	up := t.TempDir()
	makeUpstream(t, filepath.Join(up, "allowed.example/acme/widget"), "allowed\n")
	makeUpstream(t, filepath.Join(up, "added.example/acme/tool"), "added\n")
	s, ws, _ := settingsStack(t, "file://"+up, settings.Start{settings.KeyUpstreamHosts: "allowed.example"}, true)

	clone := filepath.Join(t.TempDir(), "widget")
	run(t, "", "git", "clone", "-q", s.ts.URL+"/repos/allowed.example/acme/widget", clone)
	if out := cloneFails(t, s.ts.URL+"/repos/added.example/acme/tool"); !strings.Contains(out, "not an upstream this proxy mirrors") {
		t.Fatalf("unlisted host refused without the operator message:\n%s", out)
	}

	if code, body := apiCall(t, ws, "PUT", "/api/v1/settings/upstream_hosts", settingsAdminTok,
		map[string]any{"value": []string{"added.example"}}); code != http.StatusOK {
		t.Fatalf("PUT upstream_hosts: %d %s", code, body)
	}
	run(t, "", "git", "clone", "-q", s.ts.URL+"/repos/added.example/acme/tool", filepath.Join(t.TempDir(), "tool"))
	cloneFails(t, s.ts.URL+"/repos/allowed.example/acme/widget")
	// An existing clone's fetch is refused too: the gate checks every fetch.
	if out, err := exec.Command("git", "-C", clone, "fetch", "-q").CombinedOutput(); err == nil {
		t.Fatalf("fetch from a removed host succeeded:\n%s", out)
	}

	if code, body := apiCall(t, ws, "DELETE", "/api/v1/settings/upstream_hosts", settingsAdminTok, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE upstream_hosts: %d %s", code, body)
	}
	run(t, "", "git", "-C", clone, "fetch", "-q")
	cloneFails(t, s.ts.URL+"/repos/added.example/acme/tool")
}

// Production with no host list anywhere starts and fails closed.
func TestE2E_ProductionWithoutHostsFailsClosed(t *testing.T) {
	up := t.TempDir()
	makeUpstream(t, filepath.Join(up, "example.com/acme/widget"), "x\n")
	s, _, _ := settingsStack(t, "file://"+up, nil, true)
	cloneFails(t, s.ts.URL+"/repos/example.com/acme/widget")
	if _, err := os.Stat(filepath.Join(s.mirrors, "example.com")); !os.IsNotExist(err) {
		t.Fatalf("something was mirrored with no host allowed (stat err %v)", err)
	}
}

var refreshPre = regexp.MustCompile(`(?s)<pre class="snippet" id="refresh">(.*?)</pre>`)

// The refresh one-liner from /setup, run as written on a developer machine
// (credential helper holding the git token), replaces a stale config with one
// that covers a host added since, and git then fetches that host through
// tulli instead of straight upstream.
func TestE2E_SetupRefreshCommandPicksUpNewHost(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	up := t.TempDir()
	makeUpstream(t, filepath.Join(up, "example.com/acme/widget"), "one\n")
	makeUpstream(t, filepath.Join(up, "added.example/acme/tool"), "via tulli\n")
	s, ws, l := settingsStack(t, "file://"+up, settings.Start{settings.KeyUpstreamHosts: "example.com"}, false)
	if _, _, err := l.Put(context.Background(), settings.KeyPublicGitURL, json.RawMessage(`"`+s.ts.URL+`"`), "test"); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	uid, err := s.st.InsertUser(ctx, "dev", auth.RoleViewer, auth.KindHuman)
	if err != nil {
		t.Fatal(err)
	}
	const userTok = "dev-token-for-refresh-0123456789"
	if err := s.st.InsertToken(ctx, uid, auth.HashToken(userTok)); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "git")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "HOME="+home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(home, ".gitconfig"),
		"GIT_TERMINAL_PROMPT=0")
	sh := func(stdin, script string) string {
		t.Helper()
		cmd := exec.Command("sh", "-c", script)
		cmd.Env, cmd.Dir, cmd.Stdin = env, home, strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sh -c %q: %v\n%s", script, err, out)
		}
		return string(out)
	}
	sh("", "git config --global include.path ~/.config/git/tulli.gitconfig && git config --global credential.helper store")
	host := strings.TrimPrefix(s.ts.URL, "http://")
	sh("protocol=http\nhost="+host+"\nusername=dev\npassword="+userTok+"\n\n", "git credential approve")

	page := func() string {
		code, body := apiCall(t, ws, "GET", "/setup", userTok, nil)
		if code != http.StatusOK {
			t.Fatalf("GET /setup: %d", code)
		}
		m := refreshPre.FindStringSubmatch(body)
		if m == nil {
			t.Fatal("no refresh command on /setup")
		}
		return html.UnescapeString(m[1])
	}
	cfgFile := filepath.Join(cfgDir, "tulli.gitconfig")

	sh("", page()) // first save, through the command itself
	stale, _ := os.ReadFile(cfgFile)
	if !strings.HasPrefix(string(stale), "# tulli.gitconfig revision") || strings.Contains(string(stale), "added.example") {
		t.Fatalf("first config:\n%s", stale)
	}

	if code, body := apiCall(t, ws, "PUT", "/api/v1/settings/upstream_hosts", settingsAdminTok,
		map[string]any{"value": []string{"example.com", "added.example"}}); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}
	sh("", page())
	fresh, _ := os.ReadFile(cfgFile)
	if !strings.Contains(string(fresh), "/repos/added.example/") || strings.SplitN(string(fresh), "\n", 2)[0] == strings.SplitN(string(stale), "\n", 2)[0] {
		t.Fatalf("refreshed config lacks the new host or kept its revision:\n%s", fresh)
	}
	sh("", "git clone -q https://added.example/acme/tool.git tool")
	if got, _ := os.ReadFile(filepath.Join(home, "tool", "README.md")); string(got) != "via tulli\n" {
		t.Fatalf("clone through the refreshed config: README = %q", got)
	}
	if _, err := os.Stat(filepath.Join(s.mirrors, "added.example/acme/tool.git", "HEAD")); err != nil {
		t.Errorf("the new host was not fetched through tulli: %v", err)
	}

	// A refused token leaves the saved copy alone (curl -f, then mv).
	sh("", "git credential reject <<'EOF'\nprotocol=http\nhost="+host+"\n\nEOF\n"+
		"printf 'protocol=http\\nhost="+host+"\\nusername=dev\\npassword=wrong\\n\\n' | git credential approve")
	cmd := exec.Command("sh", "-c", page())
	cmd.Env, cmd.Dir = env, home
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Errorf("refresh with a bad token succeeded:\n%s", out)
	}
	if kept, _ := os.ReadFile(cfgFile); !bytes.Equal(kept, fresh) {
		t.Error("a failed refresh changed the saved config")
	}
}
