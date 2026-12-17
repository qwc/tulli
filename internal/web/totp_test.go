package web_test

import (
	"bytes"
	"encoding/base32"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/totp"
	"codeberg.org/qwc/tulli/internal/web"
)

// TOTP second factor (spec §5.5).

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) step()          { c.mu.Lock(); c.t = c.t.Add(totp.Step); c.mu.Unlock() }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type totpEnv struct {
	ts    *httptest.Server
	mem   *store.Mem
	clock *testClock
}

func newTOTPEnv(t *testing.T) *totpEnv { return newTOTPEnvWith(t, nil) }

// newTOTPEnvWith runs the server with runtime settings (start values as
// given) when start is not nil.
func newTOTPEnvWith(t *testing.T, start settings.Start) *totpEnv {
	t.Helper()
	key, err := totp.LoadOrCreateKey(filepath.Join(t.TempDir(), "totp.key"))
	if err != nil {
		t.Fatal(err)
	}
	box, _ := totp.NewBox(key)
	mem := store.NewMem()
	clock := &testClock{t: time.Now()}
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger()).
		WithTOTP(box).WithClock(clock.now)
	if start != nil {
		l, err := settings.NewLayered(mem, start, false, discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		srv.WithSettings(l)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &totpEnv{ts: ts, mem: mem, clock: clock}
}

// code is the TOTP code for the clock's current step.
func (e *totpEnv) code(secret []byte) string { return totp.Code(secret, totp.StepAt(e.clock.now())) }

func between(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	rest := s[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

// setupForm opens the setup page and returns its CSRF, sealed token and the
// secret it shows.
func (e *totpEnv) setupForm(t *testing.T, c *http.Client) (csrf, token string, secret []byte) {
	t.Helper()
	code, body := getBody(t, c, e.ts.URL+"/account/totp")
	if code != http.StatusOK {
		t.Fatalf("GET /account/totp = %d", code)
	}
	if !strings.Contains(body, `src="data:image/png;base64,`) {
		t.Error("no QR code on the setup page")
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(between(body, "by hand: <code>", "</code>"))
	if err != nil || len(secret) != totp.SecretLen {
		t.Fatalf("secret on the page: %v", err)
	}
	return between(body, `name="csrf" value="`, `"`), between(body, `name="token" value="`, `"`), secret
}

// enroll turns TOTP on for the signed-in client and returns the secret and
// the recovery codes.
func (e *totpEnv) enroll(t *testing.T, c *http.Client) ([]byte, []string) {
	t.Helper()
	csrf, token, secret := e.setupForm(t, c)
	code, body := postFormBody(t, c, e.ts.URL+"/account/totp", url.Values{"csrf": {csrf}, "token": {token}, "code": {e.code(secret)}})
	if code != http.StatusOK {
		t.Fatalf("confirm setup = %d\n%s", code, body)
	}
	codes := strings.Fields(between(body, "<pre>", "</pre>"))
	if len(codes) != totp.RecoveryCodes {
		t.Fatalf("got %d recovery codes", len(codes))
	}
	e.clock.step() // the setup used this step
	return secret, codes
}

// password signs in with the password and returns the client and where the
// sign-in sent it.
func (e *totpEnv) password(t *testing.T, email, pw string) (*http.Client, int, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := noRedirect(jar)
	resp, err := c.PostForm(e.ts.URL+"/login", url.Values{"login": {email}, "password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return c, resp.StatusCode, resp.Header.Get("Location")
}

func (e *totpEnv) secondStep(t *testing.T, c *http.Client, code string) (int, string) {
	t.Helper()
	resp, err := c.PostForm(e.ts.URL+"/login/totp", url.Values{"code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func signedIn(t *testing.T, c *http.Client, ts *httptest.Server) bool {
	t.Helper()
	code, _ := getBody(t, c, ts.URL+"/account")
	return code == http.StatusOK
}

func pendingCookie(c *http.Client, ts *httptest.Server) *http.Cookie {
	u, _ := url.Parse(ts.URL + "/login/totp")
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == "tulli_2fa" {
			return ck
		}
	}
	return nil
}

func TestTOTP_SetupAndSignIn(t *testing.T) {
	e := newTOTPEnv(t)
	_, tok := mkUser(t, e.ts, "erin", "viewer", "human")
	here := browserLogin(t, e.ts, tok)
	other := browserLogin(t, e.ts, tok)
	secret, _ := e.enroll(t, here)
	if !signedIn(t, here, e.ts) {
		t.Error("the session that set TOTP up was signed out")
	}
	if signedIn(t, other, e.ts) {
		t.Error("another session survived turning TOTP on")
	}

	// The password alone issues no session.
	c, code, loc := e.password(t, "erin@test.example", "pw for erin 123456")
	if code != http.StatusSeeOther || loc != "/login/totp" {
		t.Fatalf("password step = %d → %q, want 303 → /login/totp", code, loc)
	}
	if signedIn(t, c, e.ts) {
		t.Fatal("signed in with the password alone")
	}
	if code, body := getBody(t, c, e.ts.URL+"/login/totp"); code != http.StatusOK || !strings.Contains(body, `name="code"`) {
		t.Errorf("code form = %d", code)
	}
	if code, _ := e.secondStep(t, c, "000000"); code != http.StatusUnauthorized {
		t.Errorf("wrong code = %d, want 401", code)
	}
	// The setup's step is used up: replaying that code fails.
	e.clock.add(-totp.Step)
	if code, _ := e.secondStep(t, c, e.code(secret)); code != http.StatusUnauthorized {
		t.Errorf("replayed setup code = %d, want 401", code)
	}
	e.clock.step()
	if code, loc := e.secondStep(t, c, e.code(secret)); code != http.StatusSeeOther || (loc != "/" && loc != "/setup") {
		t.Fatalf("right code = %d → %q", code, loc)
	}
	if !signedIn(t, c, e.ts) {
		t.Fatal("not signed in after the code")
	}
	if pendingCookie(c, e.ts) != nil {
		t.Error("the pending cookie stayed after signing in")
	}
	// The same code a second time (another browser, same step): refused.
	c2, _, _ := e.password(t, "erin@test.example", "pw for erin 123456")
	if code, _ := e.secondStep(t, c2, e.code(secret)); code != http.StatusUnauthorized {
		t.Errorf("same code twice = %d, want 401", code)
	}
	// A code from 2 steps away: refused.
	e.clock.add(2 * totp.Step)
	if code, _ := e.secondStep(t, c2, totp.Code(secret, totp.StepAt(e.clock.now())-2)); code != http.StatusUnauthorized {
		t.Errorf("code 2 steps old = %d, want 401", code)
	}
}

// The pending cookie opens nothing but the code form: it is not a session,
// it is bound to its account and epoch, and it is short-lived.
func TestTOTP_PendingCookie(t *testing.T) {
	e := newTOTPEnv(t)
	uid, tok := mkUser(t, e.ts, "pia", "admin", "human")
	secret, _ := e.enroll(t, browserLogin(t, e.ts, tok))

	c, _, _ := e.password(t, "pia@test.example", "pw for pia 123456")
	pc := pendingCookie(c, e.ts)
	if pc == nil {
		t.Fatal("no pending cookie")
	}
	// Max-Age is not kept by the jar; check the header on a fresh request.
	resp, _ := noRedirect(nil).PostForm(e.ts.URL+"/login", url.Values{"login": {"pia@test.example"}, "password": {"pw for pia 123456"}})
	resp.Body.Close()
	sc := resp.Header.Get("Set-Cookie")
	if !strings.Contains(sc, "tulli_2fa=") || !strings.Contains(sc, "Path=/login") || !strings.Contains(sc, "HttpOnly") {
		t.Errorf("pending cookie attributes: %s", sc)
	}
	if exp := resp.Cookies()[0].Expires; exp.Before(time.Now().Add(4*time.Minute)) || exp.After(time.Now().Add(6*time.Minute)) {
		t.Errorf("pending cookie expires %v, want in about 5 minutes", exp)
	}

	// As a session cookie it is nothing.
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(e.ts.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "tulli_session", Value: pc.Value, Path: "/"}})
	if signedIn(t, noRedirect(jar), e.ts) {
		t.Fatal("the pending cookie works as a session cookie")
	}
	r, _ := http.NewRequest("GET", e.ts.URL+"/api/v1/repos", nil)
	r.AddCookie(&http.Cookie{Name: "tulli_session", Value: pc.Value})
	if resp, _ := http.DefaultClient.Do(r); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("pending cookie on the API = %d", resp.StatusCode)
	}

	// A forged one sends back to the sign-in.
	fj, _ := cookiejar.New(nil)
	lu, _ := url.Parse(e.ts.URL + "/login")
	fj.SetCookies(lu, []*http.Cookie{{Name: "tulli_2fa", Value: strings.Replace(pc.Value, "1", "2", 1), Path: "/login"}})
	forged := noRedirect(fj)
	if code, loc := e.secondStep(t, forged, e.code(secret)); code != http.StatusSeeOther || loc != "/login" {
		t.Errorf("forged pending cookie = %d → %q", code, loc)
	}
	if signedIn(t, forged, e.ts) {
		t.Error("forged pending cookie signed in")
	}

	// An epoch bump (sign out everywhere, password change, reset) voids it.
	if err := e.mem.BumpSessionEpoch(t.Context(), uid); err != nil {
		t.Fatal(err)
	}
	if code, loc := e.secondStep(t, c, e.code(secret)); code != http.StatusSeeOther || loc != "/login" {
		t.Errorf("pending cookie after an epoch bump = %d → %q", code, loc)
	}
	if signedIn(t, c, e.ts) {
		t.Error("signed in on a voided pending cookie")
	}
}

func TestTOTP_WrongCodesHitTheLimiter(t *testing.T) {
	e := newTOTPEnv(t)
	_, tok := mkUser(t, e.ts, "gus", "viewer", "human")
	secret, _ := e.enroll(t, browserLogin(t, e.ts, tok))
	c, _, _ := e.password(t, "gus@test.example", "pw for gus 123456")
	for i := range 5 {
		if code, _ := e.secondStep(t, c, fmt.Sprintf("%06d", i)); code != http.StatusUnauthorized {
			t.Fatalf("wrong code %d = %d", i, code)
		}
	}
	if code, _ := e.secondStep(t, c, e.code(secret)); code != http.StatusTooManyRequests {
		t.Errorf("right code after 5 wrong ones = %d, want 429", code)
	}
	// A fresh password sign-in does not get around it.
	_, code, _ := e.password(t, "gus@test.example", "pw for gus 123456")
	if code != http.StatusTooManyRequests {
		t.Errorf("new password sign-in = %d, want 429", code)
	}
}

func TestTOTP_RecoveryCodes(t *testing.T) {
	e := newTOTPEnv(t)
	_, tok := mkUser(t, e.ts, "ria", "viewer", "human")
	secret, codes := e.enroll(t, browserLogin(t, e.ts, tok))

	c, _, _ := e.password(t, "ria@test.example", "pw for ria 123456")
	if code, _ := e.secondStep(t, c, strings.ToUpper(codes[0])); code != http.StatusSeeOther || !signedIn(t, c, e.ts) {
		t.Fatalf("recovery code sign-in = %d", code)
	}
	if _, body := getBody(t, c, e.ts.URL+"/account"); !strings.Contains(body, "<strong>9</strong> recovery codes left") {
		t.Error("account page does not show 9 codes left")
	}
	c2, _, _ := e.password(t, "ria@test.example", "pw for ria 123456")
	if code, _ := e.secondStep(t, c2, codes[0]); code != http.StatusUnauthorized {
		t.Errorf("a used recovery code = %d, want 401", code)
	}

	// New codes need a code and void the old ones.
	csrf := csrfFor(t, c, e.ts.URL)
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp/recovery-codes", url.Values{"csrf": {csrf}, "code": {"123456"}}); code != http.StatusBadRequest {
		t.Errorf("new codes with a wrong code = %d, want 400", code)
	}
	code, body := postFormBody(t, c, e.ts.URL+"/account/totp/recovery-codes", url.Values{"csrf": {csrf}, "code": {e.code(secret)}})
	fresh := strings.Fields(between(body, "<pre>", "</pre>"))
	if code != http.StatusOK || len(fresh) != totp.RecoveryCodes {
		t.Fatalf("new codes = %d, %d codes", code, len(fresh))
	}
	if code, _ := e.secondStep(t, c2, codes[1]); code != http.StatusUnauthorized {
		t.Errorf("an old unused code after regenerating = %d, want 401", code)
	}
	if code, _ := e.secondStep(t, c2, fresh[0]); code != http.StatusSeeOther {
		t.Errorf("a new code = %d, want 303", code)
	}
}

func TestTOTP_SetupNeedsACorrectCode(t *testing.T) {
	e := newTOTPEnv(t)
	_, tok := mkUser(t, e.ts, "sam", "viewer", "human")
	c := browserLogin(t, e.ts, tok)
	csrf, token, secret := e.setupForm(t, c)
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp", url.Values{"csrf": {csrf}, "token": {token}, "code": {"000000"}}); code != http.StatusBadRequest {
		t.Errorf("wrong code = %d, want 400", code)
	}
	// Another user's setup token is refused too.
	_, tok2 := mkUser(t, e.ts, "tom", "viewer", "human")
	c2 := browserLogin(t, e.ts, tok2)
	if code, _ := postFormBody(t, c2, e.ts.URL+"/account/totp", url.Values{"csrf": {csrfFor(t, c2, e.ts.URL)}, "token": {token}, "code": {e.code(secret)}}); code != http.StatusBadRequest {
		t.Errorf("someone else's setup token = %d, want 400", code)
	}
	// Expired after 15 minutes.
	e.clock.add(totp.SetupTTL)
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp", url.Values{"csrf": {csrf}, "token": {token}, "code": {e.code(secret)}}); code != http.StatusBadRequest {
		t.Errorf("expired setup = %d, want 400", code)
	}
	// Still off: the password signs in alone.
	if _, code, loc := e.password(t, "sam@test.example", "pw for sam 123456"); code != http.StatusSeeOther || loc == "/login/totp" {
		t.Errorf("TOTP turned on without a correct code (%d → %s)", code, loc)
	}
}

// Replacing the authenticator (a new phone) needs a code from the current
// one: a stolen session alone cannot swap the second factor.
func TestTOTP_ReplaceNeedsTheCurrentCode(t *testing.T) {
	e := newTOTPEnv(t)
	_, tok := mkUser(t, e.ts, "uma", "viewer", "human")
	c := browserLogin(t, e.ts, tok)
	oldSecret, _ := e.enroll(t, c)
	csrf, token, newSecret := e.setupForm(t, c)
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp", url.Values{"csrf": {csrf}, "token": {token}, "code": {e.code(newSecret)}}); code != http.StatusBadRequest {
		t.Errorf("replace without the current code = %d, want 400", code)
	}
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp", url.Values{"csrf": {csrf}, "token": {token}, "code": {e.code(newSecret)}, "current": {e.code(oldSecret)}}); code != http.StatusOK {
		t.Fatalf("replace with the current code = %d", code)
	}
	e.clock.step()
	p, _, _ := e.password(t, "uma@test.example", "pw for uma 123456")
	if code, _ := e.secondStep(t, p, e.code(oldSecret)); code != http.StatusUnauthorized {
		t.Errorf("old authenticator after replacing = %d, want 401", code)
	}
	if code, _ := e.secondStep(t, p, e.code(newSecret)); code != http.StatusSeeOther {
		t.Errorf("new authenticator = %d, want 303", code)
	}
}

func TestTOTP_TurnOffNeedsACode(t *testing.T) {
	e := newTOTPEnv(t)
	uid, tok := mkUser(t, e.ts, "val", "viewer", "human")
	c := browserLogin(t, e.ts, tok)
	secret, codes := e.enroll(t, c)
	csrf := csrfFor(t, c, e.ts.URL)
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp/disable", url.Values{"csrf": {csrf}, "code": {"999999"}}); code != http.StatusBadRequest {
		t.Errorf("turn off with a wrong code = %d, want 400", code)
	}
	if _, on, _ := e.mem.TOTPByUser(t.Context(), uid); !on {
		t.Fatal("turned off with a wrong code")
	}
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp/disable", url.Values{"csrf": {csrf}, "code": {e.code(secret)}}); code != http.StatusSeeOther {
		t.Fatalf("turn off = %d", code)
	}
	if n, _ := e.mem.RecoveryCodesLeft(t.Context(), uid); n != 0 {
		t.Errorf("%d recovery codes left after turning off", n)
	}
	if _, code, loc := e.password(t, "val@test.example", "pw for val 123456"); code != http.StatusSeeOther || loc == "/login/totp" {
		t.Errorf("after turning off: %d → %s", code, loc)
	}
	_ = codes
}

// A set-password link sets the password but does not skip the code.
func TestTOTP_SetPasswordLinkDoesNotSkipTheCode(t *testing.T) {
	e := newTOTPEnv(t)
	uid, tok := mkUser(t, e.ts, "wes", "viewer", "human")
	secret, _ := e.enroll(t, browserLogin(t, e.ts, tok))
	_, body := req(t, e.ts, "POST", fmt.Sprintf("/api/v1/users/%d/password-link", uid), adminTok, nil)
	var l struct{ Link string }
	mustJSON(t, body, &l)
	lu, _ := url.Parse(l.Link)
	c := newJar()
	resp, err := c.PostForm(e.ts.URL+"/set-password", url.Values{"t": {lu.Query().Get("t")}, "new": {"another long password"}, "confirm": {"another long password"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login/totp" {
		t.Fatalf("set password = %d → %q, want → /login/totp", resp.StatusCode, resp.Header.Get("Location"))
	}
	if signedIn(t, c, e.ts) {
		t.Fatal("the link signed in without the code")
	}
	if code, _ := e.secondStep(t, c, e.code(secret)); code != http.StatusSeeOther || !signedIn(t, c, e.ts) {
		t.Errorf("code after the link = %d", code)
	}
}

func TestTOTP_AdminReset(t *testing.T) {
	e := newTOTPEnv(t)
	adminID, adminTokUser := mkUser(t, e.ts, "ada", "admin", "human")
	uid, tok := mkUser(t, e.ts, "xia", "viewer", "human")
	_, viewerTok := mkUser(t, e.ts, "yan", "viewer", "human")
	xc := browserLogin(t, e.ts, tok)
	e.enroll(t, xc)
	e.enroll(t, browserLogin(t, e.ts, adminTokUser))

	var v struct {
		UserID            int64      `json:"user_id"`
		Enabled           bool       `json:"enabled"`
		EnabledAt         *time.Time `json:"enabled_at"`
		RecoveryCodesLeft int        `json:"recovery_codes_left"`
	}
	path := fmt.Sprintf("/api/v1/users/%d/totp", uid)
	code, body := req(t, e.ts, "GET", path, adminTok, nil)
	mustJSON(t, body, &v)
	if code != http.StatusOK || !v.Enabled || v.EnabledAt == nil || v.RecoveryCodesLeft != 10 || v.UserID != uid {
		t.Fatalf("GET totp = %d %s", code, body)
	}
	if code, _ := req(t, e.ts, "GET", path, viewerTok, nil); code != http.StatusForbidden {
		t.Errorf("GET by a viewer = %d, want 403", code)
	}
	if code, _ := req(t, e.ts, "DELETE", path, viewerTok, nil); code != http.StatusForbidden {
		t.Errorf("DELETE by a viewer = %d, want 403", code)
	}
	// Not one's own.
	if code, _ := req(t, e.ts, "DELETE", fmt.Sprintf("/api/v1/users/%d/totp", adminID), adminTokUser, nil); code != http.StatusForbidden {
		t.Errorf("admin resetting their own = %d, want 403", code)
	}
	if code, _ := req(t, e.ts, "DELETE", "/api/v1/users/9999/totp", adminTok, nil); code != http.StatusNotFound {
		t.Errorf("unknown user = %d, want 404", code)
	}
	if code, _ := req(t, e.ts, "GET", "/api/v1/users/9999/totp", adminTok, nil); code != http.StatusNotFound {
		t.Errorf("GET unknown user = %d, want 404", code)
	}

	// The users page offers it (for others, not oneself).
	ac := browserLogin(t, e.ts, adminTok)
	_, page := getBody(t, ac, e.ts.URL+"/users")
	if !strings.Contains(page, fmt.Sprintf(`action="/users/%d/totp/reset"`, uid)) {
		t.Error("no reset button on the users page")
	}

	if code, _ := req(t, e.ts, "DELETE", path, adminTokUser, nil); code != http.StatusNoContent {
		t.Fatalf("reset = %d", code)
	}
	if signedIn(t, xc, e.ts) {
		t.Error("the user's session survived the reset")
	}
	if n, _ := e.mem.RecoveryCodesLeft(t.Context(), uid); n != 0 {
		t.Errorf("%d recovery codes left after the reset", n)
	}
	if _, code, loc := e.password(t, "xia@test.example", "pw for xia 123456"); code != http.StatusSeeOther || loc == "/login/totp" {
		t.Errorf("after the reset: %d → %s", code, loc)
	}
	if code, _ := req(t, e.ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("second reset = %d, want 204 (idempotent)", code)
	}
	code, body = req(t, e.ts, "GET", path, adminTok, nil)
	v = struct {
		UserID            int64      `json:"user_id"`
		Enabled           bool       `json:"enabled"`
		EnabledAt         *time.Time `json:"enabled_at"`
		RecoveryCodesLeft int        `json:"recovery_codes_left"`
	}{}
	mustJSON(t, body, &v)
	if code != http.StatusOK || v.Enabled {
		t.Errorf("after reset GET = %d %s", code, body)
	}
}

// The secret is stored sealed and never shown again after setup.
func TestTOTP_SecretStaysSecret(t *testing.T) {
	e := newTOTPEnv(t)
	uid, tok := mkUser(t, e.ts, "zoe", "viewer", "human")
	c := browserLogin(t, e.ts, tok)
	secret, _ := e.enroll(t, c)
	rec, _, _ := e.mem.TOTPByUser(t.Context(), uid)
	if bytes.Contains(rec.SecretEnc, secret) {
		t.Error("the stored secret is not encrypted")
	}
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	_, account := getBody(t, c, e.ts.URL+"/account")
	_, api := req(t, e.ts, "GET", fmt.Sprintf("/api/v1/users/%d/totp", uid), adminTok, nil)
	for name, s := range map[string]string{"account page": account, "API": string(api)} {
		if strings.Contains(s, b32) {
			t.Errorf("the secret shows on the %s", name)
		}
	}
}

// A server without the key (misconfigured) still asks for the second step;
// only recovery codes then work. Never a password-only sign-in.
func TestTOTP_WithoutKeyFailsClosed(t *testing.T) {
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger())
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	uid, _ := mkUser(t, ts, "kim", "viewer", "human")
	codes, hashes := totp.NewRecoveryCodes(2)
	if err := mem.EnableTOTP(t.Context(), uid, []byte("sealed under a lost key"), 0, hashes, time.Now()); err != nil {
		t.Fatal(err)
	}
	e := &totpEnv{ts: ts, mem: mem, clock: &testClock{t: time.Now()}}
	c, code, loc := e.password(t, "kim@test.example", "pw for kim 123456")
	if code != http.StatusSeeOther || loc != "/login/totp" {
		t.Fatalf("password step = %d → %q", code, loc)
	}
	if code, _ := e.secondStep(t, c, "123456"); code != http.StatusUnauthorized {
		t.Errorf("a TOTP code without the key = %d, want 401", code)
	}
	if code, _ := e.secondStep(t, c, codes[0]); code != http.StatusSeeOther {
		t.Errorf("recovery code without the key = %d, want 303", code)
	}
	// And the account page offers no setup without a key.
	if code, _ := getBody(t, c, ts.URL+"/account/totp"); code != http.StatusBadRequest {
		t.Errorf("setup without a key = %d, want 400", code)
	}
}
