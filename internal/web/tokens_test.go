package web_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var secretRe = regexp.MustCompile(`<code id="secret">([0-9a-f]+)</code>`)

func createTokenViaPage(t *testing.T, c *http.Client, base, page, name string, scopes ...string) string {
	t.Helper()
	v := url.Values{"csrf": {csrfOn(t, c, base+page)}, "name": {name}, "expires_in_days": {"90"}}
	for _, s := range scopes {
		v.Add("scope", s)
	}
	code, body := postFormBody(t, c, base+page, v)
	m := secretRe.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil {
		t.Fatalf("create token on %s: %d, secret shown %v", page, code, m != nil)
	}
	return m[1]
}

func csrfOn(t *testing.T, c *http.Client, page string) string {
	t.Helper()
	_, body := getBody(t, c, page)
	i := strings.Index(body, `name="csrf" value="`)
	if i < 0 {
		t.Fatalf("no csrf field on %s", page)
	}
	rest := body[i+len(`name="csrf" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

func TestTokens_ScopesEnforcedOnAPI(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "ivy", "reviewer", "human")
	c := browserLogin(t, ts, tok)

	gitTok := createTokenViaPage(t, c, ts.URL, "/account/tokens", "laptop", "git")
	readTok := createTokenViaPage(t, c, ts.URL, "/account/tokens", "dashboard", "api:read")
	apiTok := createTokenViaPage(t, c, ts.URL, "/account/tokens", "tullictl", "api")

	cases := []struct {
		tok, method, path string
		want              int
	}{
		{gitTok, "GET", "/api/v1/repos", http.StatusForbidden},
		{readTok, "GET", "/api/v1/repos", http.StatusOK},
		{readTok, "POST", "/api/v1/tokens", http.StatusForbidden},
		{apiTok, "GET", "/api/v1/repos", http.StatusOK}, // api implies api:read
		{apiTok, "GET", "/api/v1/tokens", http.StatusOK},
		{gitTok, "GET", "/account/tokens", http.StatusForbidden}, // HTML pages via bearer too
	}
	for _, c := range cases {
		code, body := req(t, ts, c.method, c.path, c.tok, map[string]any{"name": "x", "scopes": []string{"git"}})
		if c.method == "GET" {
			code, body = req(t, ts, c.method, c.path, c.tok, nil)
		}
		if code != c.want {
			t.Errorf("%s %s with %s-token: %d %s, want %d", c.method, c.path, c.tok[:6], code, body, c.want)
		}
	}

	// The list shows all, with names and scopes, never secrets.
	code, body := req(t, ts, "GET", "/api/v1/tokens", apiTok, nil)
	var list []struct {
		ID         int64
		Name       string
		Scopes     []string
		LastUsedAt *string `json:"last_used_at"`
	}
	if err := json.Unmarshal(items(t, body), &list); code != http.StatusOK || err != nil {
		t.Fatalf("list: %d %v", code, err)
	}
	if len(list) != 4 || list[1].Name != "laptop" || strings.Join(list[3].Scopes, ",") != "api" {
		t.Errorf("token list = %+v", list)
	}
	if list[3].LastUsedAt == nil {
		t.Error("last_used_at not recorded for the token just used")
	}
	for _, s := range []string{gitTok, readTok, apiTok} {
		if strings.Contains(string(body), s) {
			t.Error("token list leaks a secret")
		}
	}
}

func TestTokens_RevokeOwnOnly(t *testing.T) {
	ts, _ := newAPI(t)
	_, tokA := mkUser(t, ts, "jan", "viewer", "human")
	_, tokB := mkUser(t, ts, "kim", "viewer", "human")
	a := browserLogin(t, ts, tokA)
	b := browserLogin(t, ts, tokB)
	secret := createTokenViaPage(t, a, ts.URL, "/account/tokens", "box", "api:read")

	var list []struct{ ID int64 }
	_, body := req(t, ts, "GET", "/api/v1/tokens", secret, nil)
	mustJSON(t, items(t, body), &list)
	tid := list[len(list)-1].ID

	// Kim tries to revoke Jan's token by id: nothing happens.
	code, _ := postFormBody(t, b, fmt.Sprintf("%s/account/tokens/%d/revoke", ts.URL, tid), url.Values{"csrf": {csrfOn(t, b, ts.URL+"/account/tokens")}})
	if code != http.StatusNotFound {
		t.Errorf("foreign revoke = %d, want 404", code)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", secret, nil); code != http.StatusOK {
		t.Fatalf("token dead after a foreign revoke attempt (%d)", code)
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("/api/v1/tokens/%d", tid), tokB, nil); code != http.StatusNotFound {
		t.Errorf("foreign API revoke = %d, want 404", code)
	}

	code, _ = postFormBody(t, a, fmt.Sprintf("%s/account/tokens/%d/revoke", ts.URL, tid), url.Values{"csrf": {csrfOn(t, a, ts.URL+"/account/tokens")}})
	if code != http.StatusSeeOther {
		t.Fatalf("own revoke = %d", code)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", secret, nil); code != http.StatusUnauthorized {
		t.Errorf("revoked token = %d, want 401", code)
	}
}

func TestTokens_ValidationAndAdmin(t *testing.T) {
	ts, _ := newAPI(t)
	_, viewerTok := mkUser(t, ts, "lou", "viewer", "human")
	robot, _ := mkUser(t, ts, "ci", "reviewer", "robot")

	bad := []map[string]any{
		{"name": "", "scopes": []string{"git"}},
		{"name": "x", "scopes": []string{}},
		{"name": "x", "scopes": []string{"admin"}},
		{"name": "x", "scopes": []string{"git"}, "expires_in_days": -1},
	}
	for _, b := range bad {
		if code, _ := req(t, ts, "POST", "/api/v1/tokens", viewerTok, b); code != http.StatusBadRequest {
			t.Errorf("bad token request %v = %d, want 400", b, code)
		}
	}

	// Admin creates a robot token with a chosen scope; viewers can't.
	code, body := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/tokens", robot), adminTok, map[string]any{"name": "runner-1", "scopes": []string{"git"}})
	if code != http.StatusCreated {
		t.Fatalf("admin robot token: %d %s", code, body)
	}
	var tk struct{ Token string }
	mustJSON(t, body, &tk)
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tk.Token, nil); code != http.StatusForbidden {
		t.Errorf("robot git token on the API = %d, want 403", code)
	}
	if code, _ := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/tokens", robot), viewerTok, map[string]any{"name": "x", "scopes": []string{"api"}}); code != http.StatusForbidden {
		t.Errorf("viewer minting for a robot = %d, want 403", code)
	}
	admin := browserLogin(t, ts, adminTok)
	if code, body := getBody(t, admin, fmt.Sprintf("%s/users/%d/tokens", ts.URL, robot)); code != http.StatusOK || !strings.Contains(body, "runner-1") {
		t.Errorf("admin token page for robot: %d", code)
	}
}

func TestSetup_MintsGitTokenAndLoginRedirect(t *testing.T) {
	ts, _ := newAPI(t)
	code, body := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"email": "mo@test.example", "role": "viewer", "kind": "human"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var u struct{ ID int64 }
	mustJSON(t, body, &u)
	setPasswordViaLink(t, ts, u.ID, "mo's long password")

	// No token, no key: sign-in lands on the setup page.
	c := newJar()
	resp, err := c.PostForm(ts.URL+"/login", url.Values{"login": {"mo@test.example"}, "password": {"mo's long password"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/setup" {
		t.Errorf("first sign-in goes to %q, want /setup", loc)
	}

	v := url.Values{"csrf": {csrfOn(t, c, ts.URL+"/setup")}, "name": {"workstation"}, "transport": {"https"}}
	code, page := postFormBody(t, c, ts.URL+"/setup/token", v)
	m := regexp.MustCompile(`password=([0-9a-f]{20,})`).FindStringSubmatch(page)
	if code != http.StatusOK || m == nil {
		t.Fatalf("setup token: %d, token in snippet %v", code, m != nil)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", m[1], nil); code != http.StatusForbidden {
		t.Errorf("setup token on the API = %d, want 403 (git scope only)", code)
	}

	// Now with a token: sign-in goes to the repos page.
	resp, _ = newJar().PostForm(ts.URL+"/login", url.Values{"login": {"mo@test.example"}, "password": {"mo's long password"}})
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("later sign-in goes to %q, want /", loc)
	}
}
