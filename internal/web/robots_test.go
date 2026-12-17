package web_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// Robot users (spec §5.6, #2).

func newRobotAPI(t *testing.T) (*httptest.Server, *store.Mem, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, buf
}

type robotOut struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Role        string `json:"role"`
	Disabled    bool   `json:"disabled"`
	LiveTokens  int    `json:"live_tokens"`
	Keys        int    `json:"keys"`
}

func mkRobot(t *testing.T, ts *httptest.Server, body map[string]any) robotOut {
	t.Helper()
	code, raw := req(t, ts, "POST", "/api/v1/robots", adminTok, body)
	if code != http.StatusCreated {
		t.Fatalf("create robot: %d %s", code, raw)
	}
	var r robotOut
	mustJSON(t, raw, &r)
	return r
}

type tokenOut struct {
	ID        int64     `json:"id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func mkRobotToken(t *testing.T, ts *httptest.Server, id int64, body map[string]any) tokenOut {
	t.Helper()
	code, raw := req(t, ts, "POST", fmt.Sprintf("/api/v1/robots/%d/tokens", id), adminTok, body)
	if code != http.StatusCreated {
		t.Fatalf("create token: %d %s", code, raw)
	}
	var o tokenOut
	mustJSON(t, raw, &o)
	return o
}

// Full CRUD with stable IDs (IaC guardrail, #50), the viewer default,
// validation, admins only, audited, humans never reachable.
func TestAPI_RobotsCRUD(t *testing.T) {
	ts, _, buf := newRobotAPI(t)
	_, revTok := mkUser(t, ts, "rita", "reviewer", "human")
	if code, _ := req(t, ts, "GET", "/api/v1/robots", revTok, nil); code != http.StatusForbidden {
		t.Errorf("reviewer list: %d", code)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/robots", revTok, map[string]any{"name": "x"}); code != http.StatusForbidden {
		t.Errorf("reviewer create: %d", code)
	}
	r := mkRobot(t, ts, map[string]any{"name": "ci-main", "description": "ops team, builds main"})
	if r.ID == 0 || r.Role != "viewer" || r.Disabled || r.Description != "ops team, builds main" {
		t.Fatalf("create: %+v (want viewer by default)", r)
	}
	path := fmt.Sprintf("/api/v1/robots/%d", r.ID)
	if code, _ := req(t, ts, "POST", "/api/v1/robots", adminTok, map[string]any{"name": "ci-main"}); code != http.StatusConflict {
		t.Errorf("duplicate name: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"no name":      {"role": "viewer"},
		"bad role":     {"name": "b", "role": "root"},
		"control char": {"name": "b\x00"},
		"long desc":    {"name": "b", "description": strings.Repeat("x", 501)},
		"unknown":      {"name": "b", "email": "x@y"},
	} {
		if code, _ := req(t, ts, "POST", "/api/v1/robots", adminTok, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	put := map[string]any{"name": "ci-main", "description": "moved to platform", "role": "reviewer", "disabled": true}
	code, raw := req(t, ts, "PUT", path, adminTok, put)
	var got robotOut
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Role != "reviewer" || !got.Disabled || got.Description != "moved to platform" || got.ID != r.ID {
		t.Errorf("put: %d %s", code, raw)
	}
	if code, raw := req(t, ts, "GET", path, adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), `"disabled":true`) {
		t.Errorf("get: %d %s", code, raw)
	}
	// PUT replaces: disabled omitted = enabled.
	if code, raw := req(t, ts, "PUT", path, adminTok, map[string]any{"name": "ci-main", "role": "viewer"}); code != http.StatusOK || !strings.Contains(string(raw), `"disabled":false`) {
		t.Errorf("put enable: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "PUT", "/api/v1/robots/999", adminTok, put); code != http.StatusNotFound {
		t.Errorf("put missing: %d", code)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/robots", adminTok, nil); code != http.StatusOK {
		t.Errorf("list: %d", code)
	}

	// A human's id is not a robot.
	humanID, _ := mkUser(t, ts, "hugo", "admin", "human")
	hp := fmt.Sprintf("/api/v1/robots/%d", humanID)
	for _, c := range []struct{ m, p string }{{"GET", hp}, {"PUT", hp}, {"DELETE", hp}, {"GET", hp + "/tokens"}, {"POST", hp + "/tokens"}, {"GET", hp + "/keys"}} {
		var body any
		if c.m == "PUT" {
			body = map[string]any{"name": "pwned"}
		} else if c.m == "POST" {
			body = map[string]any{"name": "t", "scopes": []string{"api"}}
		}
		if code, _ := req(t, ts, c.m, c.p, adminTok, body); code != http.StatusNotFound {
			t.Errorf("%s %s on a human = %d, want 404", c.m, c.p, code)
		}
	}

	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete: %d", code)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("get after delete: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete twice: %d", code)
	}
	for _, a := range []string{"robot-create", "robot-update", "robot-delete"} {
		if !strings.Contains(buf.String(), `"event.action":"`+a+`"`) {
			t.Errorf("no audit %s", a)
		}
	}
}

// Admin only with an explicit confirmation, on create and on every update
// that keeps admin, on /api/v1/robots and on the older /api/v1/users path.
func TestAPI_RobotAdminNeedsConfirmation(t *testing.T) {
	ts, _, buf := newRobotAPI(t)
	if code, raw := req(t, ts, "POST", "/api/v1/robots", adminTok, map[string]any{"name": "iac", "role": "admin"}); code != http.StatusBadRequest ||
		!strings.Contains(string(raw), "confirm_admin") {
		t.Errorf("admin without confirmation: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"name": "iac2", "role": "admin", "kind": "robot"}); code != http.StatusBadRequest {
		t.Errorf("admin robot via /api/v1/users without confirmation: %d", code)
	}
	r := mkRobot(t, ts, map[string]any{"name": "iac", "role": "admin", "confirm_admin": true})
	if r.Role != "admin" {
		t.Fatalf("confirmed admin: %+v", r)
	}
	if !strings.Contains(buf.String(), `"tulli.robot.admin":true`) {
		t.Error("the audit record does not flag the admin robot")
	}
	path := fmt.Sprintf("/api/v1/robots/%d", r.ID)
	if code, _ := req(t, ts, "PUT", path, adminTok, map[string]any{"name": "iac", "role": "admin", "description": "x"}); code != http.StatusBadRequest {
		t.Errorf("keeping admin without confirmation: %d", code)
	}
	v := mkRobot(t, ts, map[string]any{"name": "ci"})
	if code, _ := req(t, ts, "PUT", fmt.Sprintf("/api/v1/robots/%d", v.ID), adminTok, map[string]any{"name": "ci", "role": "admin"}); code != http.StatusBadRequest {
		t.Errorf("promoting to admin without confirmation: %d", code)
	}
	// /api/v1/users without a role: a robot defaults to viewer, a person does not.
	if code, raw := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"name": "ci2", "kind": "robot"}); code != http.StatusCreated {
		t.Errorf("robot without role via /api/v1/users: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"email": "p@x.example", "kind": "human"}); code != http.StatusBadRequest {
		t.Errorf("person without role: %d", code)
	}
}

// Robot tokens always expire within 1..365 days (default 90), on every
// path; a person's token may still live forever.
func TestAPI_RobotTokensMustExpire(t *testing.T) {
	ts, _, _ := newRobotAPI(t)
	r := mkRobot(t, ts, map[string]any{"name": "ci"})
	tk := mkRobotToken(t, ts, r.ID, map[string]any{"name": "build", "scopes": []string{"git"}})
	if d := time.Until(tk.ExpiresAt); d < 89*24*time.Hour || d > 91*24*time.Hour {
		t.Errorf("default expiry in %v, want 90 days", d)
	}
	for _, days := range []int{-1, 366, 3650} {
		for _, p := range []string{fmt.Sprintf("/api/v1/robots/%d/tokens", r.ID), fmt.Sprintf("/api/v1/users/%d/tokens", r.ID)} {
			if code, _ := req(t, ts, "POST", p, adminTok, map[string]any{"name": "x", "scopes": []string{"git"}, "expires_in_days": days}); code != http.StatusBadRequest {
				t.Errorf("%s with %d days = %d, want 400", p, days, code)
			}
		}
	}
	// The old /api/v1/users path without a body still works, with an expiry.
	code, raw := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/tokens", r.ID), adminTok, nil)
	if code != http.StatusCreated {
		t.Fatalf("legacy token: %d %s", code, raw)
	}
	_, raw = req(t, ts, "GET", fmt.Sprintf("/api/v1/robots/%d/tokens", r.ID), adminTok, nil)
	var toks []struct {
		ExpiresAt    *time.Time `json:"expires_at"`
		LifetimeDays int        `json:"lifetime_days"`
	}
	mustJSON(t, items(t, raw), &toks)
	for _, x := range toks {
		if x.ExpiresAt == nil || x.LifetimeDays == 0 {
			t.Errorf("a robot token without expiry: %s", raw)
		}
	}
	// A person's token: never is still allowed.
	hid, _ := mkUser(t, ts, "hanna", "viewer", "human")
	if code, raw := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/tokens", hid), adminTok, map[string]any{"name": "x", "scopes": []string{"git"}, "expires_in_days": 0}); code != http.StatusCreated ||
		!strings.Contains(string(raw), `"expires_at":null`) {
		t.Errorf("person token without expiry: %d %s", code, raw)
	}
}

// Rotation: same name and scopes, the new token works, the old one for the
// grace period only, once; grace 0 cuts it off; audited.
func TestAPI_RobotTokenRotation(t *testing.T) {
	ts, _, buf := newRobotAPI(t)
	r := mkRobot(t, ts, map[string]any{"name": "ci"})
	old := mkRobotToken(t, ts, r.ID, map[string]any{"name": "build", "scopes": []string{"git", "api:read"}, "expires_in_days": 30})
	rot := fmt.Sprintf("/api/v1/robots/%d/tokens/%d/rotate", r.ID, old.ID)
	code, raw := req(t, ts, "POST", rot, adminTok, map[string]any{"grace_hours": 2})
	var nt tokenOut
	mustJSON(t, raw, &nt)
	if code != http.StatusCreated || nt.Token == "" || nt.Token == old.Token || nt.ID == old.ID {
		t.Fatalf("rotate: %d %s", code, raw)
	}
	// Both work now (api:read lets the robot list repos).
	for _, tok := range []string{old.Token, nt.Token} {
		if code, _ := req(t, ts, "GET", "/api/v1/repos", tok, nil); code != http.StatusOK {
			t.Errorf("token after rotation: %d", code)
		}
	}
	_, raw = req(t, ts, "GET", fmt.Sprintf("/api/v1/robots/%d/tokens", r.ID), adminTok, nil)
	var toks []struct {
		ID           int64      `json:"id"`
		Name         string     `json:"name"`
		Scopes       []string   `json:"scopes"`
		ExpiresAt    *time.Time `json:"expires_at"`
		LifetimeDays int        `json:"lifetime_days"`
		RotatedTo    int64      `json:"rotated_to"`
	}
	mustJSON(t, items(t, raw), &toks)
	for _, x := range toks {
		switch x.ID {
		case old.ID:
			if x.RotatedTo != nt.ID || x.ExpiresAt == nil || time.Until(*x.ExpiresAt) > 2*time.Hour+time.Minute {
				t.Errorf("old token: %+v", x)
			}
		case nt.ID:
			if x.Name != "build" || strings.Join(x.Scopes, ",") != "git,api:read" || x.LifetimeDays != 30 ||
				x.ExpiresAt == nil || time.Until(*x.ExpiresAt) < 29*24*time.Hour {
				t.Errorf("new token: %+v", x)
			}
		}
	}
	if code, _ := req(t, ts, "POST", rot, adminTok, nil); code != http.StatusConflict {
		t.Errorf("second rotation: %d, want 409", code)
	}
	for _, g := range []int{-1, 169} {
		if code, _ := req(t, ts, "POST", fmt.Sprintf("/api/v1/robots/%d/tokens/%d/rotate", r.ID, nt.ID), adminTok, map[string]any{"grace_hours": g}); code != http.StatusBadRequest {
			t.Errorf("grace %d: %d", g, code)
		}
	}
	// Grace 0: the old one stops at once.
	code, raw = req(t, ts, "POST", fmt.Sprintf("/api/v1/robots/%d/tokens/%d/rotate", r.ID, nt.ID), adminTok, map[string]any{"grace_hours": 0})
	if code != http.StatusCreated {
		t.Fatalf("rotate grace 0: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", nt.Token, nil); code != http.StatusUnauthorized {
		t.Errorf("token rotated with grace 0 still works: %d", code)
	}
	if code, _ := req(t, ts, "POST", fmt.Sprintf("/api/v1/robots/%d/tokens/999/rotate", r.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("rotate unknown: %d", code)
	}
	if !strings.Contains(buf.String(), `"event.action":"token-rotate"`) || !strings.Contains(buf.String(), `"tulli.token.grace_hours":2`) {
		t.Error("rotation not audited with its grace")
	}
	if strings.Contains(buf.String(), nt.Token) || strings.Contains(buf.String(), old.Token) {
		t.Error("a token secret is in the log")
	}
}

const robotKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ci@example"

// SSH keys: add, list, delete (own only), audited.
func TestAPI_RobotKeys(t *testing.T) {
	ts, mem, buf := newRobotAPI(t)
	r := mkRobot(t, ts, map[string]any{"name": "mirror"})
	other := mkRobot(t, ts, map[string]any{"name": "other"})
	kp := fmt.Sprintf("/api/v1/robots/%d/keys", r.ID)
	if code, _ := req(t, ts, "POST", kp, adminTok, map[string]any{"public_key": "not a key"}); code != http.StatusBadRequest {
		t.Errorf("bad key: %d", code)
	}
	code, raw := req(t, ts, "POST", kp, adminTok, map[string]any{"public_key": robotKey})
	var k struct {
		ID          int64  `json:"id"`
		Fingerprint string `json:"fingerprint"`
	}
	mustJSON(t, raw, &k)
	if code != http.StatusCreated || k.ID == 0 || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("add key: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "POST", kp, adminTok, map[string]any{"public_key": robotKey}); code != http.StatusConflict {
		t.Errorf("same key twice: %d", code)
	}
	if code, raw := req(t, ts, "GET", kp, adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), k.Fingerprint) {
		t.Errorf("list keys: %d %s", code, raw)
	}
	if id, ok, _ := mem.UserByFingerprint(t.Context(), k.Fingerprint); !ok || id.UserID != r.ID {
		t.Error("the key does not authenticate the robot")
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("/api/v1/robots/%d/keys/%d", other.ID, k.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete through another robot: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("%s/%d", kp, k.ID), adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete key: %d", code)
	}
	if _, ok, _ := mem.UserByFingerprint(t.Context(), k.Fingerprint); ok {
		t.Error("a deleted key still authenticates")
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("%s/%d", kp, k.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete twice: %d", code)
	}
	for _, a := range []string{"ssh-key-add", "ssh-key-delete"} {
		if !strings.Contains(buf.String(), `"event.action":"`+a+`"`) {
			t.Errorf("no audit %s", a)
		}
	}
}

// Disabling stops a robot's tokens at once, enabling restores them;
// deleting removes them for good.
func TestAPI_RobotDisableAndDelete(t *testing.T) {
	ts, _, _ := newRobotAPI(t)
	r := mkRobot(t, ts, map[string]any{"name": "ci"})
	tk := mkRobotToken(t, ts, r.ID, map[string]any{"name": "b", "scopes": []string{"api:read"}})
	path := fmt.Sprintf("/api/v1/robots/%d", r.ID)
	if code, _ := req(t, ts, "PUT", path, adminTok, map[string]any{"name": "ci", "disabled": true}); code != http.StatusOK {
		t.Fatal("disable failed")
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tk.Token, nil); code != http.StatusUnauthorized {
		t.Errorf("disabled robot's token: %d", code)
	}
	_, _ = req(t, ts, "PUT", path, adminTok, map[string]any{"name": "ci"})
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tk.Token, nil); code != http.StatusOK {
		t.Errorf("enabled robot's token: %d", code)
	}
	_, _ = req(t, ts, "DELETE", path, adminTok, nil)
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tk.Token, nil); code != http.StatusUnauthorized {
		t.Errorf("deleted robot's token: %d", code)
	}
}

// A robot never gets a web session: not with its token in the bootstrap
// field, not with its token as a password, not with its name.
func TestUI_RobotNeverSignsIn(t *testing.T) {
	ts, _, _ := newRobotAPI(t)
	r := mkRobot(t, ts, map[string]any{"name": "ci", "role": "admin", "confirm_admin": true})
	tk := mkRobotToken(t, ts, r.ID, map[string]any{"name": "b", "scopes": []string{"api"}})
	for name, v := range map[string]url.Values{
		"token field":       {"token": {tk.Token}},
		"token as password": {"login": {"ci"}, "password": {tk.Token}},
	} {
		code, body := postFormBody(t, newJar(), ts.URL+"/login", v)
		if code == http.StatusSeeOther || code == http.StatusOK && !strings.Contains(body, "banner err") {
			t.Errorf("%s: %d, a robot must not sign in", name, code)
		}
	}
	// And a bearer token never sets a session cookie.
	resp, err := http.Get(ts.URL + "/api/v1/repos")
	if err == nil {
		resp.Body.Close()
	}
	r2, _ := http.NewRequest("GET", ts.URL+"/", nil)
	r2.Header.Set("Authorization", "Bearer "+tk.Token)
	resp, err = noRedirect(nil).Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "session") && c.Value != "" {
			t.Errorf("a robot token got a session cookie %s", c.Name)
		}
	}
}

// The pages: list with the admin flag, create, edit (admin needs the box),
// tokens with rotate and the "never" option absent, keys, delete.
func TestUI_RobotPages(t *testing.T) {
	ts, _, _ := newRobotAPI(t)
	c := browserLogin(t, ts, adminTok)
	resp, err := postForm(t, c, ts, "/robots", url.Values{"name": {"iac"}, "role": {"admin"}, "description": {"terraform"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("admin robot without the box: %d", resp.StatusCode)
	}
	resp, err = postForm(t, c, ts, "/robots", url.Values{"name": {"iac"}, "role": {"admin"}, "description": {"terraform"}, "confirm_admin": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	_, list := getBody(t, c, ts.URL+"/robots")
	if !strings.Contains(list, "admin robot") || !strings.Contains(list, "terraform") {
		t.Errorf("list misses the admin flag or description")
	}
	_, page := getBody(t, c, ts.URL+"/robots/1")
	if !strings.Contains(page, "Robot iac") || !strings.Contains(page, `name="expires_in_days" value="90"`) || !strings.Contains(page, `max="365"`) {
		t.Errorf("robot page: %s", page)
	}
	// Saving the admin robot without the box again is refused.
	resp, _ = postForm(t, c, ts, "/robots/1", url.Values{"name": {"iac"}, "role": {"admin"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("save admin without the box: %d", resp.StatusCode)
	}
	resp, _ = postForm(t, c, ts, "/robots/1/tokens", url.Values{"name": {"plan"}, "scope": {"api"}, "expires_in_days": {"30"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("create token: %d", resp.StatusCode)
	}
	resp, _ = postForm(t, c, ts, "/robots/1/tokens", url.Values{"name": {"forever"}, "scope": {"git"}, "expires_in_days": {"0"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK { // 0 = the default, never "never"
		t.Errorf("token with 0 days: %d", resp.StatusCode)
	}
	resp, _ = postForm(t, c, ts, "/robots/1/tokens/1/rotate", url.Values{"grace_hours": {"24"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("rotate: %d", resp.StatusCode)
	}
	_, page = getBody(t, c, ts.URL+"/robots/1")
	if !strings.Contains(page, "rotated, valid until") {
		t.Errorf("token states on the page")
	}
	// The generic tokens page offers a robot no "never".
	if _, tp := getBody(t, c, ts.URL+"/users/1/tokens"); strings.Contains(tp, `<option value="0">never</option>`) {
		t.Error("the tokens page offers a robot a token that never expires")
	}
	resp, _ = postForm(t, c, ts, "/robots/1/keys", url.Values{"public_key": {robotKey}})
	resp.Body.Close()
	_, page = getBody(t, c, ts.URL+"/robots/1")
	if !strings.Contains(page, "SHA256:") {
		t.Error("key not listed")
	}
	// The users page links robots and no longer edits them.
	_, users := getBody(t, c, ts.URL+"/users")
	if !strings.Contains(users, `href="/robots/1"`) || strings.Contains(users, `action="/users/1/profile"`) {
		t.Error("users page still edits the robot")
	}
	resp, _ = postForm(t, c, ts, "/users/1/profile", url.Values{"name": {"renamed"}, "role": {"viewer"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("profile edit of a robot: %d", resp.StatusCode)
	}
	if _, page := getBody(t, c, ts.URL+"/robots/1"); !strings.Contains(page, "Robot iac") {
		t.Error("the users page renamed the robot")
	}
	resp, _ = postForm(t, c, ts, "/robots/1/delete", nil)
	resp.Body.Close()
	if code, _ := getBody(t, c, ts.URL+"/robots/1"); code != http.StatusNotFound {
		t.Errorf("robot page after delete: %d", code)
	}
}
