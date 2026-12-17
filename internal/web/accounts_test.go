package web_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func postFormBody(t *testing.T, c *http.Client, u string, v url.Values) (int, string) {
	t.Helper()
	resp, err := c.PostForm(u, v)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func newJar() *http.Client {
	jar, _ := cookiejar.New(nil)
	return noRedirect(jar)
}

func TestLogin_PersonalTokenNoLongerSignsIn(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "alice", "admin", "human")
	code, body := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"token": {tok}})
	if code != http.StatusUnauthorized || !strings.Contains(body, "Personal tokens are for git and the API") {
		t.Errorf("personal token login = %d, want 401 with an explanation", code)
	}
	// ...but it still works on the API.
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tok, nil); code != http.StatusOK {
		t.Errorf("API with personal token = %d, want 200", code)
	}
	// The bootstrap token still signs in.
	browserLogin(t, ts, adminTok)
}

func TestLogin_PasswordAndGenericFailure(t *testing.T) {
	ts, _ := newAPI(t)
	mkUser(t, ts, "bob", "viewer", "human")
	c := newJar()
	code, wrong := postFormBody(t, c, ts.URL+"/login", url.Values{"login": {"bob@test.example"}, "password": {"not the password"}})
	_, unknown := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"login": {"nobody@test.example"}, "password": {"not the password"}})
	if code != http.StatusUnauthorized {
		t.Errorf("wrong password = %d, want 401", code)
	}
	for _, b := range []string{wrong, unknown} {
		if !strings.Contains(b, "Wrong email/username or password.") {
			t.Errorf("failure message differs between known and unknown accounts")
		}
	}
	// Case-insensitive email.
	code, _ = postFormBody(t, c, ts.URL+"/login", url.Values{"login": {"BOB@Test.Example"}, "password": {"pw for bob 123456"}})
	if code != http.StatusSeeOther {
		t.Errorf("right password = %d, want 303", code)
	}
	if code, _ := getBody(t, c, ts.URL+"/"); code != http.StatusOK {
		t.Errorf("after login GET / = %d", code)
	}
}

func TestLogin_RateLimitPerAccount(t *testing.T) {
	ts, _ := newAPI(t)
	mkUser(t, ts, "carol", "viewer", "human")
	for i := 0; i < 5; i++ {
		postFormBody(t, newJar(), ts.URL+"/login", url.Values{"login": {"carol@test.example"}, "password": {"guess number " + fmt.Sprint(i)}})
	}
	code, body := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"login": {"carol@test.example"}, "password": {"pw for carol 123456"}})
	if code != http.StatusTooManyRequests || !strings.Contains(body, "Too many failed attempts") {
		t.Errorf("6th attempt (right password) = %d, want 429", code)
	}
	// The bootstrap token is not rate-limited with the account.
	browserLogin(t, ts, adminTok)
}

func TestLogin_RobotCannotSignIn(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "ci", "admin", "robot")
	if code, _ := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"token": {tok}}); code != http.StatusUnauthorized {
		t.Errorf("robot token login = %d, want 401", code)
	}
	// Robots get no set-password link.
	if code, _ := req(t, ts, "POST", "/api/v1/users/1/password-link", adminTok, nil); code != http.StatusBadRequest {
		t.Errorf("password link for a robot = %d, want 400", code)
	}
}

func TestSetPasswordLink_OneTimeAndReplaced(t *testing.T) {
	ts, _ := newAPI(t)
	code, body := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"email": "dora@test.example", "role": "viewer", "kind": "human"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	link := func() string {
		_, b := req(t, ts, "POST", "/api/v1/users/1/password-link", adminTok, nil)
		var l struct{ Link string }
		mustJSON(t, b, &l)
		u, _ := url.Parse(l.Link)
		if !strings.HasPrefix(l.Link, ts.URL+"/set-password?t=") {
			t.Errorf("link = %s, want it on the request's host", l.Link)
		}
		return u.Query().Get("t")
	}
	first := link()
	second := link() // replaces the first
	pw := url.Values{"new": {"a fine long password"}, "confirm": {"a fine long password"}}

	if code, _ := getBody(t, newJar(), ts.URL+"/set-password?t="+url.QueryEscape(first)); code != http.StatusNotFound {
		t.Errorf("replaced link GET = %d, want 404", code)
	}
	resp, err := newJar().Get(ts.URL + "/set-password?t=" + url.QueryEscape(second))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("valid link GET = %d, Referrer-Policy %q", resp.StatusCode, resp.Header.Get("Referrer-Policy"))
	}

	short := url.Values{"t": {second}, "new": {"short"}, "confirm": {"short"}}
	if code, b := postFormBody(t, newJar(), ts.URL+"/set-password", short); code != http.StatusBadRequest || !strings.Contains(b, "at least 12") {
		t.Errorf("weak password = %d, want 400", code)
	}
	mismatch := url.Values{"t": {second}, "new": {"a fine long password"}, "confirm": {"a different password"}}
	if code, _ := postFormBody(t, newJar(), ts.URL+"/set-password", mismatch); code != http.StatusBadRequest {
		t.Errorf("mismatch = %d, want 400", code)
	}

	pw.Set("t", second)
	c := newJar()
	if code, _ := postFormBody(t, c, ts.URL+"/set-password", pw); code != http.StatusSeeOther {
		t.Fatalf("set password = %d, want 303", code)
	}
	if code, _ := getBody(t, c, ts.URL+"/account"); code != http.StatusOK {
		t.Errorf("signed in after setting the password? GET /account = %d", code)
	}
	if code, _ := postFormBody(t, newJar(), ts.URL+"/set-password", pw); code != http.StatusNotFound {
		t.Errorf("reused link = %d, want 404", code)
	}
	if code, _ := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"login": {"dora@test.example"}, "password": {"a fine long password"}}); code != http.StatusSeeOther {
		t.Errorf("login with the new password = %d", code)
	}
}

func csrfFor(t *testing.T, c *http.Client, ts string) string {
	t.Helper()
	_, body := getBody(t, c, ts+"/account")
	i := strings.Index(body, `name="csrf" value="`)
	if i < 0 {
		t.Fatal("no csrf field on /account")
	}
	rest := body[i+len(`name="csrf" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

func TestChangePassword_SignsOutOtherSessions(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "erin", "viewer", "human")
	here := browserLogin(t, ts, tok)
	other := browserLogin(t, ts, tok)

	wrong := url.Values{"csrf": {csrfFor(t, here, ts.URL)}, "current": {"nope"}, "new": {"a brand new password"}, "confirm": {"a brand new password"}}
	if code, _ := postFormBody(t, here, ts.URL+"/account/password", wrong); code != http.StatusBadRequest {
		t.Errorf("wrong current password = %d, want 400", code)
	}
	ok := url.Values{"csrf": {csrfFor(t, here, ts.URL)}, "current": {"pw for erin 123456"}, "new": {"a brand new password"}, "confirm": {"a brand new password"}}
	if code, _ := postFormBody(t, here, ts.URL+"/account/password", ok); code != http.StatusSeeOther {
		t.Fatalf("change password = %d, want 303", code)
	}
	if code, _ := getBody(t, here, ts.URL+"/account"); code != http.StatusOK {
		t.Errorf("this session after changing = %d, want 200", code)
	}
	if code, _ := getBody(t, other, ts.URL+"/account"); code != http.StatusSeeOther {
		t.Errorf("other session after changing = %d, want 303 to login", code)
	}
	if code, _ := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"login": {"erin@test.example"}, "password": {"pw for erin 123456"}}); code == http.StatusSeeOther {
		t.Error("old password still signs in")
	}
}

func TestSignOutEverywhere(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "finn", "viewer", "human")
	a := browserLogin(t, ts, tok)
	b := browserLogin(t, ts, tok)
	if code, _ := postFormBody(t, a, ts.URL+"/account/signout-all", url.Values{"csrf": {csrfFor(t, a, ts.URL)}}); code != http.StatusSeeOther {
		t.Fatalf("sign out everywhere = %d", code)
	}
	for name, c := range map[string]*http.Client{"a": a, "b": b} {
		if code, _ := getBody(t, c, ts.URL+"/account"); code != http.StatusSeeOther {
			t.Errorf("session %s still valid (%d)", name, code)
		}
	}
}

func TestUsersPage_CreatePersonShowsLink(t *testing.T) {
	ts, _ := newAPI(t)
	admin := browserLogin(t, ts, adminTok)
	_, body := getBody(t, admin, ts.URL+"/users")
	i := strings.Index(body, `name="csrf" value="`)
	csrf := body[i+19 : i+19+strings.Index(body[i+19:], `"`)]
	code, page := postFormBody(t, admin, ts.URL+"/users", url.Values{"csrf": {csrf}, "email": {"gil@test.example"}, "name": {"Gil"}, "role": {"viewer"}, "kind": {"human"}})
	if code != http.StatusOK || !strings.Contains(page, "/set-password?t=") || !strings.Contains(page, "no password yet") {
		t.Errorf("create person: %d, link shown %v", code, strings.Contains(page, "/set-password?t="))
	}
	code, page = postFormBody(t, admin, ts.URL+"/users", url.Values{"csrf": {csrf}, "name": {"nameless"}, "role": {"viewer"}, "kind": {"human"}})
	if code != http.StatusBadRequest || !strings.Contains(page, "valid email") {
		t.Errorf("person without email: %d", code)
	}
}

func TestDisableUser_EndsEverything(t *testing.T) {
	ts, _ := newAPI(t)
	uid, tok := mkUser(t, ts, "gus", "reviewer", "human")
	session := browserLogin(t, ts, tok)

	if code, body := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/disable", uid), adminTok, nil); code != http.StatusOK {
		t.Fatalf("disable: %d %s", code, body)
	}
	if code, _ := getBody(t, session, ts.URL+"/account"); code != http.StatusSeeOther {
		t.Errorf("session after disable = %d, want 303 to login", code)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tok, nil); code != http.StatusUnauthorized {
		t.Errorf("API token after disable = %d, want 401", code)
	}
	if code, _ := postFormBody(t, newJar(), ts.URL+"/login", url.Values{"login": {"gus@test.example"}, "password": {"pw for gus 123456"}}); code == http.StatusSeeOther {
		t.Error("disabled user signed in")
	}

	if code, _ := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/enable", uid), adminTok, nil); code != http.StatusOK {
		t.Fatalf("enable failed")
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tok, nil); code != http.StatusOK {
		t.Errorf("API token after enable = %d, want 200", code)
	}
	browserLogin(t, ts, tok)
}

func TestDisableUser_NotYourself(t *testing.T) {
	ts, _ := newAPI(t)
	uid, tok := mkUser(t, ts, "hal", "admin", "human")
	if code, body := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/disable", uid), tok, nil); code != http.StatusBadRequest || !strings.Contains(string(body), "your own account") {
		t.Errorf("self-disable = %d %s, want 400", code, body)
	}
	if code, _ := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/disable", uid), "", nil); code != http.StatusUnauthorized {
		t.Errorf("anonymous disable = %d", code)
	}
}
