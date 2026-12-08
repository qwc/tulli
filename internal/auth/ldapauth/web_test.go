package ldapauth

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/web"
)

// TestLDAP_WebSignIn signs in through the real login form with the chain main
// builds (local, then LDAP).
func TestLDAP_WebSignIn(t *testing.T) {
	f := newFixture(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := web.New(f.st, auth.NewDBProvider(f.st), "bootstrap-token-for-tests", []byte("k"), false, log).
		WithPasswordProviders(auth.Chain{auth.Local{Store: f.st}, f.p})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post := func(login, pw string) int {
		resp, err := c.PostForm(ts.URL+"/login", url.Values{"login": {login}, "password": {pw}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	get := func(p string) (int, string) {
		resp, err := c.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code := post("alice", "wrong"); code != http.StatusUnauthorized {
		t.Errorf("wrong directory password = %d, want 401", code)
	}
	if code := post("alice", "alice password"); code != http.StatusSeeOther {
		t.Fatalf("directory sign-in = %d, want 303", code)
	}
	code, body := get("/account")
	if code != http.StatusOK || !strings.Contains(body, "Alice Admin") || !strings.Contains(body, "managed by the company directory") {
		t.Errorf("/account after LDAP sign-in: %d", code)
	}
	if strings.Contains(body, `action="/account/password"`) {
		t.Error("LDAP account offered a local password change")
	}
	// Admin via the directory group: the Users page lists the account as LDAP.
	code, body = get("/users")
	if code != http.StatusOK || !strings.Contains(body, "directory (LDAP)") {
		t.Errorf("/users for directory admin: %d", code)
	}
	if strings.Contains(body, "/password-link") {
		t.Error("Users page offers a set-password link for a directory account")
	}
}
