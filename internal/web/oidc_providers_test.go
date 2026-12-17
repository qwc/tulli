package web_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

type providerResp struct {
	ID             int64               `json:"id"`
	Slug           string              `json:"slug"`
	Type           string              `json:"type"`
	Name           string              `json:"name"`
	Issuer         string              `json:"issuer"`
	GroupsClaim    string              `json:"groups_claim"`
	Allowed        []string            `json:"allowed"`
	RoleMap        map[string][]string `json:"role_map"`
	MaxSignInAge   string              `json:"max_signin_age"`
	Enabled        bool                `json:"enabled"`
	SecretRef      string              `json:"secret_ref"`
	SecretStatus   string              `json:"secret_status"`
	CallbackURL    string              `json:"callback_url"`
	LinkedAccounts int                 `json:"linked_accounts"`
}

func newOIDCAPI(t *testing.T, secretsDir string) (*httptest.Server, *store.Mem, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, log).WithOIDCSecrets(secretsDir)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, buf
}

func entraBody() map[string]any {
	return map[string]any{
		"slug": "contoso", "name": "Contoso", "type": "entra",
		"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-1",
		"secret_ref": "file:contoso", "allowed": []string{"tulli.user"},
		"role_map":              map[string][]string{"admin": {"tulli.admin"}},
		"trusted_email_domains": []string{"contoso.com"},
	}
}

// Full CRUD by stable ID (#50); the defaults of the type are filled in and
// returned; the secret is reported, never returned.
func TestOIDCProvidersAPI_CRUD(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "contoso"), []byte("s3cret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts, _, _ := newOIDCAPI(t, dir)

	code, body := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, entraBody())
	var p providerResp
	mustJSON(t, body, &p)
	if code != http.StatusCreated || p.ID == 0 {
		t.Fatalf("create = %d %s", code, body)
	}
	if p.Issuer != "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0" ||
		p.GroupsClaim != "roles" || p.MaxSignInAge != "720h0m0s" || !p.Enabled {
		t.Errorf("defaults not filled in: %+v", p)
	}
	if p.SecretStatus != "ok" || p.CallbackURL != ts.URL+"/login/oidc/contoso/callback" {
		t.Errorf("secret status %q, callback %q", p.SecretStatus, p.CallbackURL)
	}
	if strings.Contains(string(body), "s3cret-value") {
		t.Fatal("the resolved secret was returned")
	}

	path := fmt.Sprintf("/api/v1/oidc-providers/%d", p.ID)
	upd := entraBody()
	upd["name"], upd["enabled"], upd["max_signin_age"] = "Contoso SSO", false, "0s"
	code, body = req(t, ts, "PUT", path, adminTok, upd)
	var u providerResp
	mustJSON(t, body, &u)
	if code != http.StatusOK || u.Name != "Contoso SSO" || u.Enabled || u.MaxSignInAge != "0s" {
		t.Fatalf("PUT = %d %s", code, body)
	}
	_, body = req(t, ts, "GET", path, adminTok, nil)
	var g providerResp
	mustJSON(t, body, &g)
	if g.Name != "Contoso SSO" || g.Enabled {
		t.Errorf("GET after PUT = %s", body)
	}
	code, body = req(t, ts, "GET", "/api/v1/oidc-providers", adminTok, nil)
	var list []providerResp
	mustJSON(t, items(t, body), &list)
	if code != http.StatusOK || len(list) != 1 {
		t.Errorf("list = %d %s", code, body)
	}

	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE = %d", code)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("GET after DELETE = %d, want 404", code)
	}
	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("DELETE again = %d, want 404", code)
	}
}

func TestOIDCProvidersAPI_Rules(t *testing.T) {
	ts, mem, _ := newOIDCAPI(t, t.TempDir())
	code, body := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, entraBody())
	var p providerResp
	mustJSON(t, body, &p)
	if code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, body)
	}
	if p.SecretStatus == "ok" {
		t.Error("a missing secret file reported ok")
	}
	path := fmt.Sprintf("/api/v1/oidc-providers/%d", p.ID)

	if code, _ := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, entraBody()); code != http.StatusConflict {
		t.Errorf("duplicate slug = %d, want 409", code)
	}
	for field, val := range map[string]any{"slug": "renamed", "type": "oidc"} {
		b := entraBody()
		b[field] = val
		if code, body := req(t, ts, "PUT", path, adminTok, b); code != http.StatusBadRequest || !strings.Contains(string(body), "cannot change") {
			t.Errorf("PUT changing %s = %d %s", field, code, body)
		}
	}
	// A body without slug and type keeps them.
	b := entraBody()
	delete(b, "slug")
	delete(b, "type")
	if code, body := req(t, ts, "PUT", path, adminTok, b); code != http.StatusOK {
		t.Errorf("PUT without slug/type = %d %s", code, body)
	}

	for name, mut := range map[string]func(map[string]any){
		"google without domains": func(b map[string]any) {
			b["slug"], b["type"], b["allowed"], b["tenant_id"] = "g", "google", []string{}, ""
		},
		"github without orgs": func(b map[string]any) { b["slug"], b["type"], b["allowed"], b["tenant_id"] = "gh", "github", nil, "" },
		"session secret":      func(b map[string]any) { b["slug"], b["secret_ref"] = "x1", "env:TULLI_SESSION_SECRET" },
		"common tenant":       func(b map[string]any) { b["slug"], b["tenant_id"] = "x2", "common" },
		"bad window":          func(b map[string]any) { b["slug"], b["max_signin_age"] = "x3", "a month" },
	} {
		b := entraBody()
		mut(b)
		if code, body := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, b); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, body)
		}
	}

	// Linked accounts: delete refused (409), the count is shown.
	uid, _ := mem.InsertUser(context.Background(), "pat", auth.RoleViewer, auth.KindHuman)
	if err := mem.LinkExternalID(context.Background(), uid, "oidc:contoso", "oid-1"); err != nil {
		t.Fatal(err)
	}
	if code, body := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusConflict {
		t.Errorf("DELETE with a linked account = %d %s, want 409", code, body)
	}
	_, body = req(t, ts, "GET", path, adminTok, nil)
	mustJSON(t, body, &p)
	if p.LinkedAccounts != 1 {
		t.Errorf("linked_accounts = %d", p.LinkedAccounts)
	}
}

func TestOIDCProvidersAPI_AdminOnly(t *testing.T) {
	ts, mem, _ := newOIDCAPI(t, t.TempDir())
	_, reviewer := mkUser(t, ts, "rev", "reviewer", "robot")
	for _, tok := range []string{reviewer, ""} {
		for _, c := range []struct{ method, path string }{
			{"GET", "/api/v1/oidc-providers"}, {"POST", "/api/v1/oidc-providers"},
			{"GET", "/api/v1/oidc-providers/1"}, {"PUT", "/api/v1/oidc-providers/1"}, {"DELETE", "/api/v1/oidc-providers/1"},
		} {
			if code, _ := req(t, ts, c.method, c.path, tok, entraBody()); code != http.StatusForbidden && code != http.StatusUnauthorized {
				t.Errorf("%s %s as non-admin = %d", c.method, c.path, code)
			}
		}
	}
	if list, _ := mem.ListOIDCProviders(context.Background()); len(list) != 0 {
		t.Error("a non-admin created a provider")
	}
}

func TestOIDCProvidersAPI_Audit(t *testing.T) {
	ts, _, buf := newOIDCAPI(t, t.TempDir())
	_, body := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, entraBody())
	var p providerResp
	mustJSON(t, body, &p)
	req(t, ts, "PUT", fmt.Sprintf("/api/v1/oidc-providers/%d", p.ID), adminTok, entraBody())
	req(t, ts, "DELETE", fmt.Sprintf("/api/v1/oidc-providers/%d", p.ID), adminTok, nil)
	seen := map[string]bool{}
	for _, l := range auditLines(t, buf.String()) {
		seen[l["event.action"].(string)] = true
		if l["event.action"] == "oidc-provider-create" && l["tulli.oidc.slug"] != "contoso" {
			t.Errorf("create audit = %v", l)
		}
	}
	for _, a := range []string{"oidc-provider-create", "oidc-provider-update", "oidc-provider-delete"} {
		if !seen[a] {
			t.Errorf("no %s audit", a)
		}
	}
}

// The admin pages create, edit and delete through the same code path; the
// edit page shows the redirect URI to register.
func TestOIDCProvidersUI(t *testing.T) {
	ts, mem, _ := newOIDCAPI(t, t.TempDir())
	c := browserLogin(t, ts, adminTok)
	if code, body := getBody(t, c, ts.URL+"/oidc-providers"); code != http.StatusOK || !strings.Contains(body, "No providers yet") {
		t.Fatalf("GET /oidc-providers = %d", code)
	}
	form := url.Values{"slug": {"forgejo"}, "name": {"Sign in with Forgejo"}, "type": {"oidc"},
		"issuer": {"https://git.example.org"}, "client_id": {"tulli"}, "secret_ref": {"env:TULLI_OIDC_SECRET_FORGEJO"},
		"scopes": {"groups"}, "allowed": {"acme\nacme:reviewers"}, "reviewers": {"acme:reviewers"},
		"max_signin_age": {"720h"}, "enabled": {"on"}}
	resp, err := postForm(t, c, ts, "/oidc-providers", form)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	list, _ := mem.ListOIDCProviders(context.Background())
	if len(list) != 1 || list[0].Slug != "forgejo" || len(list[0].Allowed) != 2 || list[0].RoleMap["reviewer"][0] != "acme:reviewers" {
		t.Fatalf("create via form: %+v\n%s", list, page)
	}
	_, edit := getBody(t, c, fmt.Sprintf("%s/oidc-providers/%d", ts.URL, list[0].ID))
	if !strings.Contains(edit, "/login/oidc/forgejo/callback") || !strings.Contains(edit, "does not resolve") {
		t.Error("the edit page does not show the redirect URI")
	}

	// A bad edit keeps the form and says why.
	form.Set("issuer", "http://not-loopback.example")
	resp, _ = postForm(t, c, ts, fmt.Sprintf("/oidc-providers/%d", list[0].ID), form)
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(page), "must be https") {
		t.Errorf("bad edit: %d", resp.StatusCode)
	}

	resp, _ = postForm(t, c, ts, fmt.Sprintf("/oidc-providers/%d/delete", list[0].ID), nil)
	resp.Body.Close()
	if list, _ := mem.ListOIDCProviders(context.Background()); len(list) != 0 {
		t.Error("delete via the page did not delete")
	}
}
