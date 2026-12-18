package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// Objects a tool manages (spec §5.10, #50).

type managedEnv struct {
	ts  *httptest.Server
	mem *store.Mem
	buf *syncBuf
}

// newManagedEnv wires every kind that can be managed: settings, the AI
// stores, sign-in providers (with a secret file) and webhooks.
func newManagedEnv(t *testing.T) *managedEnv {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	l, err := settings.NewLayered(mem, settings.Start{}, false, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "contoso"), []byte("s3cret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := aireview.NewWorker(mem, mem, nil, log).WithClientFactory(
		func(aireview.Reviewer, string, *http.Client) (aireview.Client, error) { return fakeModelAPI{"{}"}, nil })
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, log).
		WithSettings(l).WithAIReview(mem, w).WithAIAutoWaive(mem).WithOIDCSecrets(dir)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &managedEnv{ts: ts, mem: mem, buf: buf}
}

type managedOut struct {
	ID        int64   `json:"id"`
	Key       string  `json:"key"`
	ManagedBy *string `json:"managed_by"`
}

func (e *managedEnv) call(t *testing.T, method, path string, body any) (int, managedOut, string) {
	t.Helper()
	code, raw := req(t, e.ts, method, path, adminTok, body)
	var o managedOut
	_ = json.Unmarshal(raw, &o)
	return code, o, string(raw)
}

func by(o managedOut) string {
	if o.ManagedBy == nil {
		return "<missing>"
	}
	return *o.ManagedBy
}

// listedBy finds the object in a list and returns its managed_by.
func (e *managedEnv) listedBy(t *testing.T, path string, id int64, key string) string {
	t.Helper()
	code, raw := req(t, e.ts, "GET", path, adminTok, nil)
	var l struct {
		Items []managedOut `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &l) != nil {
		t.Fatalf("list %s: %d %s", path, code, raw)
	}
	for _, o := range l.Items {
		if (key != "" && o.Key == key) || (key == "" && o.ID == id) {
			return by(o)
		}
	}
	t.Fatalf("%s: object %d%s not listed", path, id, key)
	return ""
}

func with(m map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func (e *managedEnv) team(t *testing.T, name string) int64 {
	t.Helper()
	code, o, raw := e.call(t, "POST", "/api/v1/teams", map[string]any{"name": name})
	if code != http.StatusCreated {
		t.Fatalf("team: %d %s", code, raw)
	}
	return o.ID
}

// Every kind: create with managed_by, read and list it, a PUT without it
// keeps it, a PUT with "" releases it.
func TestManaged_APIRoundTrip(t *testing.T) {
	e := newManagedEnv(t)
	teamID := e.team(t, "platform")
	oidcBody := map[string]any{
		"slug": "contoso", "name": "Contoso", "type": "entra",
		"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-1", "secret_ref": "file:contoso",
	}
	cases := []struct {
		name, list, path string
		body             map[string]any
		put              func(id int64) map[string]any
	}{
		{"team", "/api/v1/teams", "/api/v1/teams/%d", map[string]any{"name": "tf-team"},
			func(int64) map[string]any { return map[string]any{"name": "tf-team", "description": "changed"} }},
		{"repo rule", "/api/v1/repo-rules", "/api/v1/repo-rules/%d", map[string]any{"team_id": teamID, "pattern": "github.com/acme/**", "role": "watcher"},
			func(int64) map[string]any {
				return map[string]any{"team_id": teamID, "pattern": "github.com/acme/**", "role": "reviewer"}
			}},
		{"webhook", "/api/v1/webhooks", "/api/v1/webhooks/%d", map[string]any{"name": "ops", "format": "json", "url": "https://hooks.example/x", "events": []string{"quarantine"}},
			func(int64) map[string]any {
				return map[string]any{"name": "ops", "format": "json", "url": "https://hooks.example/y", "events": []string{"quarantine"}}
			}},
		{"oidc provider", "/api/v1/oidc-providers", "/api/v1/oidc-providers/%d", oidcBody,
			func(int64) map[string]any { return with(oidcBody, "name", "Contoso AD") }},
		{"ai reviewer", "/api/v1/ai-reviewers", "/api/v1/ai-reviewers/%d", localReviewer,
			func(int64) map[string]any { return with(localReviewer, "model", "llama3.2") }},
		{"ai waive rule", "/api/v1/ai-waive-rules", "/api/v1/ai-waive-rules/%d", fixturesRule,
			func(int64) map[string]any {
				return with(fixturesRule, "min_confidence", 0.95, "daily_limit", 3)
			}},
		{"robot", "/api/v1/robots", "/api/v1/robots/%d", map[string]any{"name": "terraform"},
			func(int64) map[string]any { return map[string]any{"name": "terraform", "description": "applies"} }},
		{"person", "/api/v1/users", "/api/v1/users/%d", map[string]any{"email": "pia@test.example", "role": "viewer", "kind": "human"},
			func(int64) map[string]any {
				return map[string]any{"email": "pia@test.example", "role": "reviewer", "disabled": false, "security_officer": false}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, o, raw := e.call(t, "POST", c.list, with(c.body, "managed_by", "terraform"))
			if code != http.StatusCreated || by(o) != "terraform" {
				t.Fatalf("create: %d %s", code, raw)
			}
			path := fmt.Sprintf(c.path, o.ID)
			if _, g, raw := e.call(t, "GET", path, nil); by(g) != "terraform" {
				t.Errorf("get: %s", raw)
			}
			if got := e.listedBy(t, c.list, o.ID, ""); got != "terraform" {
				t.Errorf("list: %q", got)
			}
			if code, p, raw := e.call(t, "PUT", path, c.put(o.ID)); code != http.StatusOK || by(p) != "terraform" {
				t.Errorf("put without managed_by: %d %s (want it kept)", code, raw)
			}
			if code, p, raw := e.call(t, "PUT", path, with(c.put(o.ID), "managed_by", "")); code != http.StatusOK || by(p) != "" {
				t.Errorf("put with \"\": %d %s (want it released)", code, raw)
			}
			if _, g, raw := e.call(t, "GET", path, nil); by(g) != "" {
				t.Errorf("get after release: %s", raw)
			}
			if code, p, raw := e.call(t, "PUT", path, with(c.put(o.ID), "managed_by", "tofu")); code != http.StatusOK || by(p) != "tofu" {
				t.Errorf("put taking it back: %d %s", code, raw)
			}
		})
	}

	t.Run("setting", func(t *testing.T) {
		path := "/api/v1/settings/refresh_cooldown"
		code, o, raw := e.call(t, "PUT", path, map[string]any{"value": "48h", "managed_by": "terraform"})
		if code != http.StatusOK || by(o) != "terraform" {
			t.Fatalf("put: %d %s", code, raw)
		}
		if got := e.listedBy(t, "/api/v1/settings", 0, "refresh_cooldown"); got != "terraform" {
			t.Errorf("list: %q", got)
		}
		if code, o, raw := e.call(t, "PUT", path, map[string]any{"value": "24h"}); code != http.StatusOK || by(o) != "terraform" {
			t.Errorf("put without managed_by: %d %s", code, raw)
		}
		if code, _, _ := e.call(t, "DELETE", path, nil); code != http.StatusNoContent {
			t.Fatalf("reset: %d", code)
		}
		if _, o, raw := e.call(t, "GET", path, nil); by(o) != "" {
			t.Errorf("after reset: %s (a reset clears the mark)", raw)
		}
	})

	t.Run("waiver", func(t *testing.T) {
		repo, _ := e.mem.UpsertRepo(t.Context(), "https://example.org/w.git", "/m/w.git")
		list := fmt.Sprintf("/api/v1/repos/%d/overrides", repo)
		code, o, raw := e.call(t, "POST", list, map[string]any{"fingerprint": "abc:config.yml:generic-api-key:3", "reason": "test fixture", "managed_by": "terraform"})
		if code != http.StatusAccepted || by(o) != "terraform" {
			t.Fatalf("create: %d %s", code, raw)
		}
		if _, g, raw := e.call(t, "GET", fmt.Sprintf("%s/%d", list, o.ID), nil); by(g) != "terraform" {
			t.Errorf("get: %s", raw)
		}
		if got := e.listedBy(t, list, o.ID, ""); got != "terraform" {
			t.Errorf("list: %q", got)
		}
		if code, raw := req(t, e.ts, "GET", fmt.Sprintf("/api/v1/repos/%d", repo), adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), `"managed_by":"terraform"`) {
			t.Errorf("repo detail: %d %s", code, raw)
		}
	})
}

// A bad managed_by is a field error, and nothing is saved.
func TestManaged_BadValue(t *testing.T) {
	e := newManagedEnv(t)
	for _, v := range []string{"Terraform", "terra form", "-x", strings.Repeat("a", 33)} {
		code, raw := req(t, e.ts, "POST", "/api/v1/teams", adminTok, map[string]any{"name": "t", "managed_by": v})
		if code != http.StatusBadRequest || !strings.Contains(string(raw), `"field":"managed_by"`) {
			t.Errorf("%q: %d %s", v, code, raw)
		}
	}
	code, raw := req(t, e.ts, "GET", "/api/v1/teams", adminTok, nil)
	if code != http.StatusOK || strings.Contains(string(raw), `"name":"t"`) {
		t.Errorf("a team was saved: %s", raw)
	}
}

func postUI(t *testing.T, c *http.Client, ts *httptest.Server, path string, v url.Values) (int, string) {
	t.Helper()
	resp, err := postForm(t, c, ts, path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Every UI write to a managed object is refused and changes nothing; the
// API still writes; revoking a robot's token stays possible.
func TestManaged_UIRefused(t *testing.T) {
	e := newManagedEnv(t)
	tf := map[string]any{"managed_by": "terraform"}
	mk := func(path string, body map[string]any) int64 {
		t.Helper()
		code, o, raw := e.call(t, "POST", path, with(body, "managed_by", "terraform"))
		if code != http.StatusCreated && code != http.StatusAccepted {
			t.Fatalf("create %s: %d %s", path, code, raw)
		}
		return o.ID
	}
	team := mk("/api/v1/teams", map[string]any{"name": "tf-team"})
	rule := mk("/api/v1/repo-rules", map[string]any{"team_id": team, "pattern": "github.com/acme/**", "role": "watcher"})
	hook := mk("/api/v1/webhooks", map[string]any{"name": "ops", "format": "json", "url": "https://hooks.example/x", "events": []string{"quarantine"}})
	rev := mk("/api/v1/ai-reviewers", localReviewer)
	wr := mk("/api/v1/ai-waive-rules", fixturesRule)
	oidcID := mk("/api/v1/oidc-providers", map[string]any{"slug": "contoso", "name": "Contoso", "type": "entra",
		"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-1", "secret_ref": "file:contoso"})
	robot := mk("/api/v1/robots", map[string]any{"name": "terraform"})
	person := mk("/api/v1/users", map[string]any{"email": "pia@test.example", "role": "viewer", "kind": "human"})
	repo, _ := e.mem.UpsertRepo(t.Context(), "https://example.org/w.git", "/m/w.git")
	waiver := mk(fmt.Sprintf("/api/v1/repos/%d/overrides", repo), map[string]any{"fingerprint": "abc:c.yml:generic-api-key:3", "reason": "fixture"})
	if code, _, raw := e.call(t, "PUT", "/api/v1/settings/refresh_cooldown", with(tf, "value", "48h")); code != http.StatusOK {
		t.Fatalf("setting: %d %s", code, raw)
	}
	tok := mkRobotToken(t, e.ts, robot, map[string]any{"name": "tf", "scopes": []string{"api"}})
	code, raw := req(t, e.ts, "POST", fmt.Sprintf("/api/v1/robots/%d/keys", robot), adminTok, map[string]any{"public_key": robotKey})
	var key managedOut
	_ = json.Unmarshal([]byte(raw), &key)
	if code != http.StatusCreated {
		t.Fatalf("key: %d %s", code, raw)
	}

	c := browserLogin(t, e.ts, adminTok)
	routes := []string{
		fmt.Sprintf("/teams/%d", team),
		fmt.Sprintf("/teams/%d/delete", team),
		fmt.Sprintf("/teams/%d/rules/%d/delete", team, rule),
		fmt.Sprintf("/webhooks/%d", hook),
		fmt.Sprintf("/webhooks/%d/delete", hook),
		fmt.Sprintf("/ai-reviewers/%d", rev),
		fmt.Sprintf("/ai-reviewers/%d/delete", rev),
		fmt.Sprintf("/ai-waive-rules/%d", wr),
		fmt.Sprintf("/ai-waive-rules/%d/delete", wr),
		fmt.Sprintf("/oidc-providers/%d", oidcID),
		fmt.Sprintf("/oidc-providers/%d/delete", oidcID),
		fmt.Sprintf("/robots/%d", robot),
		fmt.Sprintf("/robots/%d/disable", robot),
		fmt.Sprintf("/robots/%d/enable", robot),
		fmt.Sprintf("/robots/%d/delete", robot),
		fmt.Sprintf("/robots/%d/tokens", robot),
		fmt.Sprintf("/robots/%d/tokens/%d/rotate", robot, tok.ID),
		fmt.Sprintf("/robots/%d/keys", robot),
		fmt.Sprintf("/robots/%d/keys/%d/delete", robot, key.ID),
		fmt.Sprintf("/users/%d/profile", person),
		fmt.Sprintf("/users/%d/disable", person),
		fmt.Sprintf("/users/%d/enable", person),
		fmt.Sprintf("/users/%d/delete", person),
		fmt.Sprintf("/users/%d/security-officer", person),
		"/settings/refresh_cooldown",
		"/settings/refresh_cooldown/reset",
		fmt.Sprintf("/repos/%d/overrides/%d/delete", repo, waiver),
	}
	for _, p := range routes {
		code, body := postUI(t, c, e.ts, p, url.Values{"name": {"changed"}, "value": {"1h"}, "reason": {"try"}})
		if code != http.StatusForbidden || !strings.Contains(body, "Managed by terraform") {
			t.Errorf("POST %s: %d (want 403 naming terraform)", p, code)
		}
	}
	// Nothing changed.
	for _, p := range []string{
		fmt.Sprintf("/api/v1/teams/%d", team), fmt.Sprintf("/api/v1/repo-rules/%d", rule),
		fmt.Sprintf("/api/v1/webhooks/%d", hook), fmt.Sprintf("/api/v1/ai-reviewers/%d", rev),
		fmt.Sprintf("/api/v1/ai-waive-rules/%d", wr), fmt.Sprintf("/api/v1/oidc-providers/%d", oidcID),
		fmt.Sprintf("/api/v1/robots/%d", robot), fmt.Sprintf("/api/v1/users/%d", person),
		fmt.Sprintf("/api/v1/robots/%d/keys/%d", robot, key.ID),
		fmt.Sprintf("/api/v1/repos/%d/overrides/%d", repo, waiver),
	} {
		if code, _, raw := e.call(t, "GET", p, nil); code != http.StatusOK || strings.Contains(raw, "changed") {
			t.Errorf("GET %s after the refused writes: %d %s", p, code, raw)
		}
	}
	if _, o, raw := e.call(t, "GET", "/api/v1/settings/refresh_cooldown", nil); !strings.Contains(raw, `"value":"48h0m0s"`) && !strings.Contains(raw, `"value":"48h"`) || by(o) != "terraform" {
		t.Errorf("setting after the refused writes: %s", raw)
	}
	if code, raw := req(t, e.ts, "GET", fmt.Sprintf("/api/v1/robots/%d", robot), adminTok, nil); !strings.Contains(string(raw), `"disabled":false`) || !strings.Contains(string(raw), `"live_tokens":1`) {
		t.Errorf("robot: %d %s", code, raw)
	}
	// Taking access away stays possible: revoke the robot's token.
	if code, _ := postUI(t, c, e.ts, fmt.Sprintf("/robots/%d/tokens/%d/revoke", robot, tok.ID), nil); code != http.StatusSeeOther {
		t.Errorf("revoke a managed robot's token: %d", code)
	}
	// The API writes as before.
	if code, _, raw := e.call(t, "PUT", fmt.Sprintf("/api/v1/teams/%d", team), map[string]any{"name": "tf-team", "description": "by api"}); code != http.StatusOK {
		t.Errorf("api put: %d %s", code, raw)
	}
	// An unmanaged object is not affected.
	other := e.team(t, "free")
	if code, _ := postUI(t, c, e.ts, fmt.Sprintf("/teams/%d/delete", other), nil); code != http.StatusSeeOther {
		t.Errorf("delete an unmanaged team: %d", code)
	}
}

// Release: admin only, with a reason, audited; afterwards the UI may write.
func TestManaged_Release(t *testing.T) {
	e := newManagedEnv(t)
	team := e.team(t, "platform")
	if code, _, raw := e.call(t, "PUT", fmt.Sprintf("/api/v1/teams/%d", team), map[string]any{"name": "platform", "managed_by": "terraform"}); code != http.StatusOK {
		t.Fatalf("mark: %d %s", code, raw)
	}
	rel := fmt.Sprintf("/api/v1/managed/team/%d/release", team)
	_, revTok := mkUser(t, e.ts, "rita", "reviewer", "human")
	if code, _ := req(t, e.ts, "POST", rel, revTok, map[string]any{"reason": "incident 42"}); code != http.StatusForbidden {
		t.Errorf("reviewer: %d", code)
	}
	if code, raw := req(t, e.ts, "POST", rel, adminTok, map[string]any{"reason": " "}); code != http.StatusBadRequest || !strings.Contains(string(raw), `"field":"reason"`) {
		t.Errorf("no reason: %d %s", code, raw)
	}
	if code, _ := req(t, e.ts, "POST", "/api/v1/managed/gadget/1/release", adminTok, map[string]any{"reason": "incident 42"}); code != http.StatusNotFound {
		t.Errorf("unknown kind: %d", code)
	}
	if code, _ := req(t, e.ts, "POST", fmt.Sprintf("/api/v1/managed/team/%d/release", team+100), adminTok, map[string]any{"reason": "incident 42"}); code != http.StatusNotFound {
		t.Errorf("not managed: %d", code)
	}
	if by, _ := e.mem.ManagedBy(t.Context(), "team", fmt.Sprint(team)); by != "terraform" {
		t.Fatalf("refused releases changed the mark: %q", by)
	}
	if code, raw := req(t, e.ts, "POST", rel, adminTok, map[string]any{"reason": "incident 42"}); code != http.StatusNoContent {
		t.Fatalf("release: %d %s", code, raw)
	}
	if _, o, raw := e.call(t, "GET", fmt.Sprintf("/api/v1/teams/%d", team), nil); by(o) != "" {
		t.Errorf("after release: %s", raw)
	}
	var found bool
	for _, l := range auditLines(t, e.buf.String()) {
		if l["event.action"] == "managed.release" {
			found = l["tulli.managed.kind"] == "team" && l["tulli.managed.key"] == fmt.Sprint(team) &&
				l["tulli.managed.by"] == "terraform" && l["event.reason"] == "incident 42"
		}
	}
	if !found {
		t.Errorf("no managed.release audit record with kind, key, by and reason:\n%s", e.buf.String())
	}
	c := browserLogin(t, e.ts, adminTok)
	if code, _ := postUI(t, c, e.ts, fmt.Sprintf("/teams/%d/delete", team), nil); code != http.StatusSeeOther {
		t.Errorf("UI delete after release: %d", code)
	}

	// The UI's release form: back to the page it came from.
	if code, _, raw := e.call(t, "PUT", "/api/v1/settings/refresh_cooldown", map[string]any{"value": "48h", "managed_by": "terraform"}); code != http.StatusOK {
		t.Fatalf("setting: %d %s", code, raw)
	}
	resp, err := postForm(t, c, e.ts, "/managed/setting/refresh_cooldown/release", url.Values{"reason": {"hotfix"}, "return": {"/settings"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/settings" {
		t.Errorf("UI release: %d → %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if by, _ := e.mem.ManagedBy(t.Context(), "setting", "refresh_cooldown"); by != "" {
		t.Errorf("UI release left %q", by)
	}
	if code, _ := postUI(t, c, e.ts, "/managed/setting/refresh_cooldown/release", url.Values{"reason": {""}}); code != http.StatusBadRequest {
		t.Errorf("UI release without a reason: %d", code)
	}
}

// Deleting an object drops its mark (a later object never inherits one).
func TestManaged_DeleteClears(t *testing.T) {
	e := newManagedEnv(t)
	code, o, raw := e.call(t, "POST", "/api/v1/teams", map[string]any{"name": "gone", "managed_by": "terraform"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, raw)
	}
	if code, _, _ := e.call(t, "DELETE", fmt.Sprintf("/api/v1/teams/%d", o.ID), nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	if by, _ := e.mem.ManagedBy(t.Context(), "team", fmt.Sprint(o.ID)); by != "" {
		t.Errorf("mark left behind: %q", by)
	}
	code, p, raw := e.call(t, "POST", "/api/v1/users", map[string]any{"email": "gil@test.example", "role": "viewer", "kind": "human", "managed_by": "terraform"})
	if code != http.StatusCreated || by(p) != "terraform" {
		t.Fatalf("person: %d %s", code, raw)
	}
	if code, _, _ := e.call(t, "DELETE", fmt.Sprintf("/api/v1/users/%d", p.ID), nil); code != http.StatusNoContent {
		t.Fatalf("delete person: %d", code)
	}
	if by, _ := e.mem.ManagedBy(t.Context(), "user", fmt.Sprint(p.ID)); by != "" {
		t.Errorf("person's mark left behind: %q", by)
	}
}

// The UI shows what a tool manages: a label on the object and its list row,
// read-only forms, and for admins the release form that returns to the
// page. Unmanaged objects show none of it.
func TestManaged_UIShows(t *testing.T) {
	e := newManagedEnv(t)
	mk := func(path string, body map[string]any, managed bool) int64 {
		t.Helper()
		if managed {
			body = with(body, "managed_by", "terraform")
		}
		code, o, raw := e.call(t, "POST", path, body)
		if code != http.StatusCreated && code != http.StatusAccepted {
			t.Fatalf("create %s: %d %s", path, code, raw)
		}
		return o.ID
	}
	oidc := func(slug string) map[string]any {
		return map[string]any{"slug": slug, "name": slug, "type": "entra",
			"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-1", "secret_ref": "file:contoso"}
	}
	type pair struct{ list, page, kind string }
	var pages []struct {
		pair
		managed, free int64
	}
	add := func(p pair, api string, body func(n string) map[string]any) {
		pages = append(pages, struct {
			pair
			managed, free int64
		}{p, mk(api, body("tf"), true), mk(api, body("free"), false)})
	}
	add(pair{"/teams", "/teams/%d", "team"}, "/api/v1/teams", func(n string) map[string]any { return map[string]any{"name": n} })
	add(pair{"/webhooks", "/webhooks/%d", "webhook"}, "/api/v1/webhooks", func(n string) map[string]any {
		return map[string]any{"name": n, "format": "json", "url": "https://hooks.example/" + n, "events": []string{"quarantine"}}
	})
	add(pair{"/robots", "/robots/%d", "user"}, "/api/v1/robots", func(n string) map[string]any { return map[string]any{"name": "robot-" + n} })
	add(pair{"/oidc-providers", "/oidc-providers/%d", "oidc_provider"}, "/api/v1/oidc-providers", func(n string) map[string]any { return oidc("p-" + n) })
	add(pair{"/ai-reviewers", "/ai-reviewers/%d", "ai_reviewer"}, "/api/v1/ai-reviewers", func(n string) map[string]any { return with(localReviewer, "name", n) })
	add(pair{"/ai-waive-rules", "/ai-waive-rules/%d", "ai_waive_rule"}, "/api/v1/ai-waive-rules", func(n string) map[string]any { return with(fixturesRule, "name", n) })

	c := browserLogin(t, e.ts, adminTok)
	for _, p := range pages {
		managed := fmt.Sprintf(p.page, p.managed)
		_, body := getBody(t, c, e.ts.URL+managed)
		for _, want := range []string{
			`class="badge managed"`, `id="managed"`, "Managed by terraform.",
			fmt.Sprintf(`action="/managed/%s/%d/release"`, p.kind, p.managed),
			fmt.Sprintf(`name="return" value="%s"`, managed),
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %s", managed, want)
			}
		}
		offManaged := strings.Count(body, "<fieldset disabled>") + strings.Count(body, `type="submit" disabled`)
		free := fmt.Sprintf(p.page, p.free)
		_, body = getBody(t, c, e.ts.URL+free)
		if strings.Contains(body, "badge managed") || strings.Contains(body, "/release\"") || strings.Contains(body, "<fieldset disabled>") {
			t.Errorf("%s: an unmanaged object looks managed", free)
		}
		if offFree := strings.Count(body, `type="submit" disabled`); offManaged == 0 || offManaged <= offFree {
			t.Errorf("%s: %d disabled controls, unmanaged twin %d", managed, offManaged, offFree)
		}
		_, body = getBody(t, c, e.ts.URL+p.list)
		if n := strings.Count(body, `class="badge managed"`); n != 1 {
			t.Errorf("%s: %d managed labels, want 1", p.list, n)
		}
	}

	// People: the row carries the label, read-only forms and the release form.
	person := mk("/api/v1/users", map[string]any{"email": "pia@test.example", "role": "viewer", "kind": "human"}, true)
	_, body := getBody(t, c, e.ts.URL+"/users")
	if !strings.Contains(body, fmt.Sprintf(`action="/managed/user/%d/release"`, person)) || !strings.Contains(body, `<fieldset class="bare" disabled>`) {
		t.Errorf("/users: no label, release form or read-only profile for the managed person")
	}

	// Settings: the managed one is read-only, the others are not.
	if code, _, raw := e.call(t, "PUT", "/api/v1/settings/refresh_cooldown", map[string]any{"value": "48h", "managed_by": "terraform"}); code != http.StatusOK {
		t.Fatalf("setting: %d %s", code, raw)
	}
	_, body = getBody(t, c, e.ts.URL+"/settings")
	if !strings.Contains(body, `<fieldset id="refresh_cooldown" disabled>`) || !strings.Contains(body, `action="/managed/setting/refresh_cooldown/release"`) {
		t.Errorf("/settings: refresh_cooldown is not shown as managed")
	}
	if strings.Count(body, " disabled>") != 1 {
		t.Errorf("/settings: %d disabled fieldsets, want only the managed one", strings.Count(body, " disabled>"))
	}

	// A waiver on the repo page: a reviewer sees the label and a disabled
	// remove button, but no release form (admins only).
	repo, _ := e.mem.UpsertRepo(t.Context(), "https://example.org/w.git", "/m/w.git")
	mk(fmt.Sprintf("/api/v1/repos/%d/overrides", repo), map[string]any{"fingerprint": "abc:c.yml:generic-api-key:3", "reason": "fixture"}, true)
	_, revTok := mkUser(t, e.ts, "rita", "reviewer", "human")
	rc := browserLogin(t, e.ts, revTok)
	_, body = getBody(t, rc, fmt.Sprintf("%s/repos/%d", e.ts.URL, repo))
	if !strings.Contains(body, `class="badge managed"`) || !strings.Contains(body, "Managed by terraform.") {
		t.Errorf("repo page: the managed waiver is not labelled")
	}
	if strings.Contains(body, "/release\"") {
		t.Errorf("repo page: a reviewer is offered the release form")
	}
	_, body = getBody(t, c, fmt.Sprintf("%s/repos/%d", e.ts.URL, repo))
	if !strings.Contains(body, "/release\"") {
		t.Errorf("repo page: an admin is not offered the release form")
	}
}
