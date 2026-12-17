package web_test

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// newSettingsAPI is a web server whose settings are a Layered provider over
// the same Mem store, as main wires it.
func newSettingsAPI(t *testing.T, start settings.Start, production bool) (*httptest.Server, *store.Mem, *settings.Layered, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	l, err := settings.NewLayered(mem, start, production, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, log).WithSettings(l)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, l, buf
}

func settingView(t *testing.T, raw []byte) settings.View {
	t.Helper()
	var v settings.View
	mustJSON(t, raw, &v)
	return v
}

// The API is full CRUD by key (#50): read, update in place, reset (DELETE,
// idempotent; the key still exists afterwards).
func TestSettingsAPI_CRUD(t *testing.T) {
	ts, _, l, _ := newSettingsAPI(t, settings.Start{settings.KeyUpstreamHosts: "github.com"}, false)

	code, body := req(t, ts, "GET", "/api/v1/settings", adminTok, nil)
	var list []settings.View
	mustJSON(t, items(t, body), &list)
	if code != http.StatusOK || len(list) != len(settings.Keys()) {
		t.Fatalf("list = %d, %d entries", code, len(list))
	}

	code, body = req(t, ts, "PUT", "/api/v1/settings/upstream_hosts", adminTok,
		map[string]any{"value": []string{"github.com", "go.googlesource.com"}})
	v := settingView(t, body)
	if code != http.StatusOK || v.Source != settings.SourceStored || v.UpdatedBy != "bootstrap-admin" {
		t.Fatalf("PUT = %d %s", code, body)
	}
	if !l.UpstreamHosts().Allows("go.googlesource.com") {
		t.Error("PUT did not reach the provider")
	}
	// It returns what it accepts, and GET returns the same.
	_, again := req(t, ts, "GET", "/api/v1/settings/upstream_hosts", adminTok, nil)
	if g := settingView(t, again); !reflect.DeepEqual(g.Value, v.Value) || g.Source != settings.SourceStored {
		t.Errorf("GET after PUT = %s", again)
	}

	for i := 0; i < 2; i++ { // idempotent
		if code, body := req(t, ts, "DELETE", "/api/v1/settings/upstream_hosts", adminTok, nil); code != http.StatusNoContent {
			t.Fatalf("DELETE #%d = %d %s", i+1, code, body)
		}
	}
	code, body = req(t, ts, "GET", "/api/v1/settings/upstream_hosts", adminTok, nil)
	if v := settingView(t, body); code != http.StatusOK || v.Source != settings.SourceEnv {
		t.Errorf("GET after DELETE = %d %s; want the env value", code, body)
	}
}

func TestSettingsAPI_Errors(t *testing.T) {
	ts, mem, _, _ := newSettingsAPI(t, nil, false)
	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{"GET", "/api/v1/settings/no_such_key", nil, http.StatusNotFound},
		{"PUT", "/api/v1/settings/no_such_key", map[string]any{"value": "x"}, http.StatusNotFound},
		{"DELETE", "/api/v1/settings/no_such_key", nil, http.StatusNotFound},
		{"PUT", "/api/v1/settings/upstream_hosts", map[string]any{"value": []string{}}, http.StatusBadRequest},
		{"PUT", "/api/v1/settings/upstream_hosts", map[string]any{"value": []string{"github.com/acme"}}, http.StatusBadRequest},
		{"PUT", "/api/v1/settings/upstream_hosts", map[string]any{}, http.StatusBadRequest},
		{"PUT", "/api/v1/settings/public_ssh_url", map[string]any{"value": "https://not-ssh.example"}, http.StatusBadRequest},
		{"PUT", "/api/v1/settings/refresh_cooldown", map[string]any{"value": "soon"}, http.StatusBadRequest},
	} {
		if code, body := req(t, ts, c.method, c.path, adminTok, c.body); code != c.want {
			t.Errorf("%s %s = %d %s, want %d", c.method, c.path, code, body, c.want)
		}
	}
	if rows, _ := mem.ListSettings(context.Background()); len(rows) != 0 {
		t.Errorf("a refused value was stored: %+v", rows)
	}
}

// Only admins read or change settings.
func TestSettingsAPI_AdminOnly(t *testing.T) {
	ts, mem, _, _ := newSettingsAPI(t, nil, false)
	_, reviewer := mkUser(t, ts, "rita", "reviewer", "robot")
	_, viewer := mkUser(t, ts, "vic", "viewer", "robot")
	for _, tok := range []string{reviewer, viewer, ""} {
		for _, c := range []struct{ method, path string }{
			{"GET", "/api/v1/settings"}, {"GET", "/api/v1/settings/upstream_hosts"},
			{"PUT", "/api/v1/settings/upstream_hosts"}, {"DELETE", "/api/v1/settings/upstream_hosts"},
		} {
			code, _ := req(t, ts, c.method, c.path, tok, map[string]any{"value": []string{"*"}})
			if code != http.StatusForbidden && code != http.StatusUnauthorized {
				t.Errorf("%s %s as non-admin = %d", c.method, c.path, code)
			}
		}
	}
	if rows, _ := mem.ListSettings(context.Background()); len(rows) != 0 {
		t.Errorf("a non-admin stored a setting: %+v", rows)
	}
}

func TestSettingsAPI_StaticProviderIsReadOnly(t *testing.T) {
	ts := newSetupAPI(t, settings.Static{Hosts: []string{"github.com"}})
	if code, _ := req(t, ts, "PUT", "/api/v1/settings/upstream_hosts", adminTok, map[string]any{"value": []string{"*"}}); code != http.StatusServiceUnavailable {
		t.Errorf("PUT with a static provider = %d, want 503", code)
	}
}

// A real change is audited with old and new value; putting the same value
// again writes nothing and audits nothing.
func TestSettingsAPI_Audit(t *testing.T) {
	ts, _, _, buf := newSettingsAPI(t, settings.Start{settings.KeyRefreshCooldown: "72h"}, false)
	for i := 0; i < 2; i++ {
		if code, body := req(t, ts, "PUT", "/api/v1/settings/refresh_cooldown", adminTok, map[string]any{"value": "24h"}); code != http.StatusOK {
			t.Fatalf("PUT: %d %s", code, body)
		}
	}
	req(t, ts, "DELETE", "/api/v1/settings/refresh_cooldown", adminTok, nil)
	var updates, resets []map[string]any
	for _, l := range auditLines(t, buf.String()) {
		switch l["event.action"] {
		case "setting-update":
			updates = append(updates, l)
		case "setting-reset":
			resets = append(resets, l)
		}
	}
	if len(updates) != 1 || updates[0]["tulli.setting.key"] != "refresh_cooldown" || updates[0]["event.category"] != "configuration" {
		t.Fatalf("setting-update audits = %v", updates)
	}
	u := updates[0]
	if u["tulli.setting.old"] != `"72h0m0s"` || u["tulli.setting.new"] != `"24h0m0s"` {
		t.Errorf("audit lacks old/new: %v", u)
	}
	if len(resets) != 1 {
		t.Errorf("setting-reset audits = %v", resets)
	}
}

// The settings page saves through the same path, and asks before a host
// change stops serving mirrored repos.
func TestSettingsUI_SaveConfirmAndReset(t *testing.T) {
	ts, mem, l, _ := newSettingsAPI(t, settings.Start{settings.KeyUpstreamHosts: "github.com,gitlab.com"}, false)
	ctx := context.Background()
	if _, err := mem.UpsertRepo(ctx, "https://gitlab.com/acme/lib.git", "/m/lib.git"); err != nil {
		t.Fatal(err)
	}
	c := browserLogin(t, ts, adminTok)
	code, body := getBody(t, c, ts.URL+"/settings")
	if code != http.StatusOK || !strings.Contains(body, "upstream_hosts") || !strings.Contains(body, "go.googlesource.com") {
		t.Fatalf("GET /settings = %d", code)
	}

	// Dropping gitlab.com would cut off the mirrored repo: asks first.
	resp, err := postForm(t, c, ts, "/settings/upstream_hosts", url.Values{"value": {"github.com\r\ngo.googlesource.com"}}) // a textarea sends CRLF
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "Save anyway") || !strings.Contains(string(page), "<strong>1</strong> mirrored repo") {
		t.Fatalf("no confirmation for cutting off a repo:\n%s", page)
	}
	if l.UpstreamHosts().Allows("go.googlesource.com") {
		t.Fatal("saved without confirmation")
	}
	resp, err = postForm(t, c, ts, "/settings/upstream_hosts", url.Values{"value": {"github.com\r\ngo.googlesource.com"}, "confirm": {"yes"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !l.UpstreamHosts().Allows("go.googlesource.com") || !l.UpstreamHosts().Allows("github.com") || l.UpstreamHosts().Allows("gitlab.com") {
		t.Fatalf("confirmed save not applied: %+v", l.UpstreamHosts())
	}

	// Reset goes back to the start value (which allows gitlab.com again: no question).
	resp, err = postForm(t, c, ts, "/settings/upstream_hosts/reset", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if v, _ := l.View(settings.KeyUpstreamHosts); v.Source != settings.SourceEnv {
		t.Errorf("after reset: source %s", v.Source)
	}

	// A bad value shows the error and stores nothing.
	resp, err = postForm(t, c, ts, "/settings/refresh_cooldown", url.Values{"value": {"-3h"}})
	if err != nil {
		t.Fatal(err)
	}
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(page), "must not be negative") {
		t.Errorf("bad cooldown: %d", resp.StatusCode)
	}
}

func TestSettingsUI_NonAdminForbidden(t *testing.T) {
	ts, _, _, _ := newSettingsAPI(t, nil, false)
	_, tok := mkUser(t, ts, "rob", "reviewer", "human")
	c := browserLogin(t, ts, tok)
	if code, _ := getBody(t, c, ts.URL+"/settings"); code != http.StatusForbidden {
		t.Errorf("GET /settings as reviewer = %d", code)
	}
}

// Production with no host anywhere: admins see a banner, /setup has nothing
// to hand out, and the download refuses instead of serving an empty config.
func TestSettings_ProductionNoHostsBannerAndSetup(t *testing.T) {
	ts, _, _, _ := newSettingsAPI(t, nil, true)
	c := browserLogin(t, ts, adminTok)
	_, body := getBody(t, c, ts.URL+"/")
	if !strings.Contains(body, "No upstream host is allowed yet") {
		t.Error("no banner for admins")
	}
	_, body = getBody(t, c, ts.URL+"/setup")
	if !strings.Contains(body, "does not mirror from any host yet") || strings.Contains(body, "insteadOf") {
		t.Error("/setup should say there is nothing to set up")
	}
	if code, _ := getBody(t, c, ts.URL+"/setup/tulli.gitconfig"); code != http.StatusServiceUnavailable {
		t.Errorf("download with no hosts = %d, want 503", code)
	}
}

var revisionRe = regexp.MustCompile(`# tulli.gitconfig revision ([0-9a-f]{12}); hosts: ([^\n]*)\n`)

// A host added at runtime shows up in /setup at once, the revision changes,
// and a git-scoped token can fetch the fresh fragment with the refresh
// command's request.
func TestSetup_RefreshAfterHostChange(t *testing.T) {
	ts, _, _, _ := newSettingsAPI(t, settings.Start{
		settings.KeyUpstreamHosts: "github.com",
		settings.KeyPublicGitURL:  "https://git.tulli.example",
	}, false)
	_, tok := mkUser(t, ts, "dev", "viewer", "human")
	c := browserLogin(t, ts, tok)
	gitTok := createTokenViaPage(t, c, ts.URL, "/account/tokens", "laptop", "git")

	download := func(token string) (int, string) {
		r, _ := http.NewRequest("GET", ts.URL+"/setup/tulli.gitconfig?bypass=github.com%2Fme", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := noRedirect(nil).Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, before := download(gitTok)
	m := revisionRe.FindStringSubmatch(before)
	if code != http.StatusOK || m == nil || m[2] != "github.com" || !strings.HasPrefix(before, "# tulli.gitconfig revision") {
		t.Fatalf("download with a git token = %d:\n%s", code, before)
	}
	if !strings.Contains(before, "insteadOf = https://github.com/me/") {
		t.Error("the bypass from the query is missing")
	}

	if code, body := req(t, ts, "PUT", "/api/v1/settings/upstream_hosts", adminTok,
		map[string]any{"value": []string{"github.com", "go.googlesource.com"}}); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}
	_, after := download(gitTok)
	m2 := revisionRe.FindStringSubmatch(after)
	if m2 == nil || m2[1] == m[1] || !strings.Contains(after, `[url "https://git.tulli.example/repos/go.googlesource.com/"]`) {
		t.Fatalf("after adding a host: revision %v → %v, fragment:\n%s", m[1], m2, after)
	}

	// The page shows the same revision and the refresh command.
	_, page := getBody(t, c, ts.URL+"/setup?bypass=github.com%2Fme")
	page = html.UnescapeString(page)
	if !strings.Contains(page, m2[1]) || !strings.Contains(page, "git credential fill") ||
		!strings.Contains(page, `mv "$f.new" "$f"`) || !strings.Contains(page, "/setup/tulli.gitconfig?bypass=github.com%2Fme'") {
		t.Errorf("/setup lacks revision or refresh command:\n%s", page)
	}

	// A bad or empty token gets a 401, never the login redirect (whose body a
	// script would save over the config).
	for _, bad := range []string{"not-a-token", " "} {
		if code, _ := download(bad); code != http.StatusUnauthorized {
			t.Errorf("download with token %q = %d, want 401", bad, code)
		}
	}
	// A browser without a session still goes to the login page.
	if code, _ := download(""); code != http.StatusSeeOther {
		t.Errorf("download without credentials = %d, want 303", code)
	}
}

// The git scope opens the fragment download only, not the other pages.
func TestSetup_GitTokenOnlyReadsTheFragment(t *testing.T) {
	ts, _, _, _ := newSettingsAPI(t, settings.Start{settings.KeyUpstreamHosts: "github.com"}, false)
	_, tok := mkUser(t, ts, "dev2", "viewer", "human")
	c := browserLogin(t, ts, tok)
	gitTok := createTokenViaPage(t, c, ts.URL, "/account/tokens", "laptop", "git")
	if code, _ := req(t, ts, "GET", "/setup", gitTok, nil); code != http.StatusForbidden {
		t.Errorf("GET /setup with a git token = %d, want 403", code)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", gitTok, nil); code != http.StatusForbidden {
		t.Errorf("GET /api/v1/repos with a git token = %d, want 403", code)
	}
}
