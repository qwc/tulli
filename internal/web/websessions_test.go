package web_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Server-side sessions (spec §5.1, #7): the properties that matter for
// security, each as a test that fails when the property breaks.

// sessionCookie is the client's session cookie value.
func sessionCookie(t *testing.T, c *http.Client, base string) string {
	t.Helper()
	u, _ := url.Parse(base)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == "tulli_session" {
			return ck.Value
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// withCookie is a fresh client carrying only the given session cookie: a
// stolen copy of it.
func withCookie(t *testing.T, base, value string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(base)
	jar.SetCookies(u, []*http.Cookie{{Name: "tulli_session", Value: value, Path: "/"}})
	return noRedirect(jar)
}

// browserSignedIn reports whether the client gets the account page (not a redirect
// to /login).
func browserSignedIn(t *testing.T, c *http.Client, base string) bool {
	t.Helper()
	code, _ := getBody(t, c, base+"/account")
	return code == http.StatusOK
}

// freshUser is mkUser without the session its set-password link started.
func freshUser(t *testing.T, ts *httptest.Server, name string) (int64, string) {
	t.Helper()
	id, tok := mkUser(t, ts, name, "viewer", "human")
	if code, raw := req(t, ts, "DELETE", "/api/v1/users/"+strconv.FormatInt(id, 10)+"/sessions", adminTok, nil); code != http.StatusOK {
		t.Fatalf("clearing setup sessions: %d %s", code, raw)
	}
	return id, tok
}

type sessionOut struct {
	ID        int64  `json:"id"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Current   bool   `json:"current"`
}

// apiWithCookie calls the API with the client's cookie (and its CSRF token
// for writes).
func apiWithCookie(t *testing.T, c *http.Client, base, method, path string) (int, []byte) {
	t.Helper()
	r, _ := http.NewRequest(method, base+path, nil)
	if method != http.MethodGet {
		_, body := getBody(t, c, base+"/account")
		m := csrfInput.FindStringSubmatch(body)
		if m == nil {
			t.Fatal("no CSRF token on /account")
		}
		r.Header.Set("X-CSRF-Token", m[1])
	}
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestSessions_SignOutEndsCopiedCookie(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "sid", "viewer", "human")
	c := browserLogin(t, ts, tok)
	stolen := withCookie(t, ts.URL, sessionCookie(t, c, ts.URL))
	if !browserSignedIn(t, stolen, ts.URL) {
		t.Fatal("a copy of a live cookie does not work (test setup)")
	}
	resp, err := postForm(t, c, ts, "/logout", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if browserSignedIn(t, stolen, ts.URL) {
		t.Fatal("a copied cookie still works after sign out")
	}
}

func TestSessions_BootstrapSignOutEndsCopiedCookie(t *testing.T) {
	ts, _ := newAPI(t)
	c := browserLogin(t, ts, adminTok)
	stolen := withCookie(t, ts.URL, sessionCookie(t, c, ts.URL))
	resp, err := postForm(t, c, ts, "/logout", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if code, _ := getBody(t, stolen, ts.URL+"/users"); code == http.StatusOK {
		t.Fatal("a copied bootstrap-admin cookie still works after sign out")
	}
}

func TestSessions_EndOneSessionFromAnother(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := freshUser(t, ts, "multi")
	laptop := browserLogin(t, ts, tok)
	phone := browserLogin(t, ts, tok)

	code, raw := apiWithCookie(t, laptop, ts.URL, "GET", "/api/v1/sessions")
	var list []sessionOut
	if code != http.StatusOK || json.Unmarshal(items(t, raw), &list) != nil || len(list) != 2 {
		t.Fatalf("GET /api/v1/sessions = %d %s, want two sessions", code, raw)
	}
	var phoneID int64
	current := 0
	for _, s := range list {
		if s.Current {
			current++
		} else {
			phoneID = s.ID
		}
		if s.IP == "" {
			t.Errorf("session %d has no IP", s.ID)
		}
	}
	if current != 1 || phoneID == 0 {
		t.Fatalf("want exactly one current session, got %+v", list)
	}
	if !strings.Contains(string(raw), `"user_agent"`) || strings.Contains(string(raw), sessionCookie(t, laptop, ts.URL)) {
		t.Errorf("session list leaks the cookie or lacks fields: %s", raw)
	}

	// The account page lists both and marks this browser.
	_, body := getBody(t, laptop, ts.URL+"/account")
	if !strings.Contains(body, "this browser") || !strings.Contains(body, "/account/sessions/"+strconv.FormatInt(phoneID, 10)+"/revoke") {
		t.Errorf("account page does not list the sessions")
	}

	resp, err := postForm(t, laptop, ts, "/account/sessions/"+strconv.FormatInt(phoneID, 10)+"/revoke", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if browserSignedIn(t, phone, ts.URL) {
		t.Fatal("an ended session still works")
	}
	if !browserSignedIn(t, laptop, ts.URL) {
		t.Fatal("ending another session signed this browser out")
	}
	if code, _ := apiWithCookie(t, laptop, ts.URL, "DELETE", "/api/v1/sessions/"+strconv.FormatInt(phoneID, 10)); code != http.StatusNotFound {
		t.Errorf("deleting a gone session = %d, want 404", code)
	}
}

func TestSessions_SignOutEverywhereEndsOlderCookies(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "evr", "viewer", "human")
	a := browserLogin(t, ts, tok)
	b := browserLogin(t, ts, tok)
	stolen := withCookie(t, ts.URL, sessionCookie(t, b, ts.URL))
	resp, err := postForm(t, a, ts, "/account/signout-all", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for name, c := range map[string]*http.Client{"this browser": a, "other browser": b, "copied cookie": stolen} {
		if browserSignedIn(t, c, ts.URL) {
			t.Errorf("%s still signed in after sign out everywhere", name)
		}
	}
}

func TestSessions_OtherUsersSessionsAre404(t *testing.T) {
	ts, _ := newAPI(t)
	victimID, vtok := freshUser(t, ts, "vic")
	_, atok := mkUser(t, ts, "att", "viewer", "human")
	victim := browserLogin(t, ts, vtok)
	attacker := browserLogin(t, ts, atok)

	code, raw := apiWithCookie(t, victim, ts.URL, "GET", "/api/v1/sessions")
	var list []sessionOut
	if code != http.StatusOK || json.Unmarshal(items(t, raw), &list) != nil || len(list) != 1 {
		t.Fatalf("victim sessions = %d %s", code, raw)
	}
	sid := strconv.FormatInt(list[0].ID, 10)

	if code, _ := apiWithCookie(t, attacker, ts.URL, "DELETE", "/api/v1/sessions/"+sid); code != http.StatusNotFound {
		t.Errorf("another user's session: DELETE = %d, want 404", code)
	}
	resp, err := postForm(t, attacker, ts, "/account/sessions/"+sid+"/revoke", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("another user's session: form revoke = %d, want 404", resp.StatusCode)
	}
	if !browserSignedIn(t, victim, ts.URL) {
		t.Fatal("another user ended the victim's session")
	}
	// A viewer cannot use the admin endpoints.
	if code, _ := apiWithCookie(t, attacker, ts.URL, "GET", "/api/v1/users/"+strconv.FormatInt(victimID, 10)+"/sessions"); code != http.StatusForbidden {
		t.Errorf("viewer GET /api/v1/users/{id}/sessions = %d, want 403", code)
	}

	// An admin can list and end them.
	uid := strconv.FormatInt(victimID, 10)
	if code, raw := req(t, ts, "GET", "/api/v1/users/"+uid+"/sessions", adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), `"id":`+sid) {
		t.Fatalf("admin list = %d %s", code, raw)
	}
	if code, raw := req(t, ts, "DELETE", "/api/v1/users/"+uid+"/sessions", adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), `"ended":1`) {
		t.Fatalf("admin end all = %d %s", code, raw)
	}
	if browserSignedIn(t, victim, ts.URL) {
		t.Fatal("the victim is still signed in after an admin ended their sessions")
	}
	if code, _ := req(t, ts, "DELETE", "/api/v1/users/"+uid+"/sessions/"+sid, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("admin delete of a gone session = %d, want 404", code)
	}
}

func TestSessions_AdminEndsSessionsFromUsersPage(t *testing.T) {
	ts, _ := newAPI(t)
	uid, tok := freshUser(t, ts, "ppl")
	user := browserLogin(t, ts, tok)
	admin := browserLogin(t, ts, adminTok)
	_, body := getBody(t, admin, ts.URL+"/users")
	if !strings.Contains(body, "End 1 session") {
		t.Fatalf("users page does not offer to end the session")
	}
	resp, err := postForm(t, admin, ts, "/users/"+strconv.FormatInt(uid, 10)+"/sessions/revoke", url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if browserSignedIn(t, user, ts.URL) {
		t.Fatal("the user is still signed in")
	}
}

// The store keeps a hash of the cookie, never the cookie itself.
func TestSessions_StoreHoldsOnlyAHash(t *testing.T) {
	ts, mem := newAPI(t)
	_, tok := mkUser(t, ts, "hsh", "viewer", "human")
	c := browserLogin(t, ts, tok)
	value := sessionCookie(t, c, ts.URL)
	ctx := context.Background()
	if _, ok, _ := mem.WebSessionByHash(ctx, value, time.Now()); ok {
		t.Fatal("the raw cookie value is a key in the store")
	}
	sum := sha256.Sum256([]byte(value))
	if _, ok, _ := mem.WebSessionByHash(ctx, hex.EncodeToString(sum[:]), time.Now()); !ok {
		t.Fatal("the session is not stored under the cookie's SHA-256")
	}
}

// A forged or old-style cookie (the pre-#7 signed format) is refused.
func TestSessions_UnknownCookieRefused(t *testing.T) {
	ts, _ := newAPI(t)
	for _, v := range []string{"7:0:9999999999:bm9uY2U.c2ln", "x", strings.Repeat("A", 43)} {
		if browserSignedIn(t, withCookie(t, ts.URL, v), ts.URL) {
			t.Errorf("cookie %q signed in", v)
		}
	}
}
