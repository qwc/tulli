package web_test

import (
	"encoding/base32"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/totp"
)

// The totp_required policy (spec §5.5): whoever it covers sets TOTP up right
// after the password and gets a session only then.

// forcedSetupForm reads the forced setup page of a pending sign-in.
func (e *totpEnv) forcedSetupForm(t *testing.T, c *http.Client) (token string, secret []byte) {
	t.Helper()
	code, body := getBody(t, c, e.ts.URL+"/login/totp/setup")
	if code != http.StatusOK || !strings.Contains(body, "Your account needs two-factor sign-in") ||
		!strings.Contains(body, `action="/login/totp/setup"`) {
		t.Fatalf("forced setup page = %d", code)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(between(body, "by hand: <code>", "</code>"))
	if err != nil {
		t.Fatal(err)
	}
	return between(body, `name="token" value="`, `"`), secret
}

func (e *totpEnv) postForcedSetup(t *testing.T, c *http.Client, token, code string) (int, string) {
	t.Helper()
	return postFormBody(t, c, e.ts.URL+"/login/totp/setup", url.Values{"token": {token}, "code": {code}})
}

func TestTOTPPolicy_EveryoneSetsUpBeforeASession(t *testing.T) {
	e := newTOTPEnvWith(t, settings.Start{})
	_, tok := mkUser(t, e.ts, "ann", "viewer", "human")
	before := browserLogin(t, e.ts, tok) // a session from before the policy

	// The policy is an ordinary setting: on through the API, at once.
	if code, body := req(t, e.ts, "PUT", "/api/v1/settings/totp_required", adminTok, map[string]any{"value": "sometimes"}); code != http.StatusBadRequest {
		t.Errorf("bad value = %d %s", code, body)
	}
	if code, body := req(t, e.ts, "PUT", "/api/v1/settings/totp_required", adminTok, map[string]any{"value": "everyone"}); code != http.StatusOK {
		t.Fatalf("PUT totp_required = %d %s", code, body)
	}

	c, code, loc := e.password(t, "ann@test.example", "pw for ann 123456")
	if code != http.StatusSeeOther || loc != "/login/totp/setup" {
		t.Fatalf("password step = %d → %q, want → /login/totp/setup", code, loc)
	}
	if signedIn(t, c, e.ts) {
		t.Fatal("signed in without setting TOTP up")
	}
	// The pending cookie is for the setup, not the code form.
	if code, _ := e.secondStep(t, c, "123456"); code != http.StatusSeeOther {
		t.Errorf("code form at the setup step = %d, want a redirect", code)
	}
	token, secret := e.forcedSetupForm(t, c)
	if code, _ := e.postForcedSetup(t, c, token, "000000"); code != http.StatusBadRequest || signedIn(t, c, e.ts) {
		t.Errorf("wrong setup code = %d", code)
	}
	code, body := e.postForcedSetup(t, c, token, e.code(secret))
	if code != http.StatusOK || len(strings.Fields(between(body, "<pre>", "</pre>"))) != totp.RecoveryCodes {
		t.Fatalf("forced setup = %d", code)
	}
	if !signedIn(t, c, e.ts) {
		t.Fatal("not signed in after the forced setup")
	}
	if pendingCookie(c, e.ts) != nil {
		t.Error("the pending cookie stayed")
	}
	if signedIn(t, before, e.ts) {
		t.Error("a session from before the policy survived the setup")
	}
	// From now on: the code step.
	e.clock.step()
	c2, _, loc := e.password(t, "ann@test.example", "pw for ann 123456")
	if loc != "/login/totp" {
		t.Errorf("next sign-in → %q, want /login/totp", loc)
	}
	if code, _ := e.secondStep(t, c2, e.code(secret)); code != http.StatusSeeOther {
		t.Errorf("code = %d", code)
	}
}

func TestTOTPPolicy_AdminsOnly(t *testing.T) {
	e := newTOTPEnvWith(t, settings.Start{settings.KeyTOTPRequired: "admins"})
	mkUser(t, e.ts, "vic", "viewer", "human")
	mkUser(t, e.ts, "rex", "reviewer", "human")
	mkUser(t, e.ts, "ada", "admin", "human")
	for _, who := range []string{"vic", "rex"} {
		if _, code, loc := e.password(t, who+"@test.example", "pw for "+who+" 123456"); code != http.StatusSeeOther || loc == "/login/totp/setup" {
			t.Errorf("%s: %d → %q, want a plain sign-in", who, code, loc)
		}
	}
	if _, _, loc := e.password(t, "ada@test.example", "pw for ada 123456"); loc != "/login/totp/setup" {
		t.Errorf("admin → %q, want the forced setup", loc)
	}
	// The bootstrap token is not a password account.
	browserLogin(t, e.ts, adminTok)
}

func TestTOTPPolicy_CannotTurnOffWhileRequired(t *testing.T) {
	e := newTOTPEnvWith(t, settings.Start{})
	uid, tok := mkUser(t, e.ts, "ben", "viewer", "human")
	c := browserLogin(t, e.ts, tok)
	secret, _ := e.enroll(t, c)
	if code, _ := req(t, e.ts, "PUT", "/api/v1/settings/totp_required", adminTok, map[string]any{"value": "everyone"}); code != http.StatusOK {
		t.Fatal("PUT setting")
	}
	_, page := getBody(t, c, e.ts.URL+"/account")
	if strings.Contains(page, `action="/account/totp/disable"`) || !strings.Contains(page, "Required for your account") {
		t.Error("account page still offers turning it off")
	}
	code, _ := postFormBody(t, c, e.ts.URL+"/account/totp/disable", url.Values{"csrf": {csrfFor(t, c, e.ts.URL)}, "code": {e.code(secret)}})
	if code != http.StatusBadRequest {
		t.Errorf("turn off while required = %d, want 400", code)
	}
	if _, on, _ := e.mem.TOTPByUser(t.Context(), uid); !on {
		t.Fatal("turned off while required")
	}
	// Moving to a new phone still works.
	csrf, token, newSecret := e.setupForm(t, c)
	if code, _ := postFormBody(t, c, e.ts.URL+"/account/totp", url.Values{"csrf": {csrf}, "token": {token}, "code": {e.code(newSecret)}, "current": {e.code(secret)}}); code != http.StatusOK {
		t.Errorf("replace while required = %d", code)
	}
}

func TestTOTPPolicy_SetPasswordLinkGoesToSetup(t *testing.T) {
	e := newTOTPEnvWith(t, settings.Start{settings.KeyTOTPRequired: "everyone"})
	code, body := req(t, e.ts, "POST", "/api/v1/users", adminTok, map[string]any{"email": "new@test.example", "role": "viewer", "kind": "human"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var u struct{ ID int64 }
	mustJSON(t, body, &u)
	_, body = req(t, e.ts, "POST", fmt.Sprintf("/api/v1/users/%d/password-link", u.ID), adminTok, nil)
	var l struct{ Link string }
	mustJSON(t, body, &l)
	lu, _ := url.Parse(l.Link)
	c := newJar()
	resp, err := c.PostForm(e.ts.URL+"/set-password", url.Values{"t": {lu.Query().Get("t")}, "new": {"a first long password"}, "confirm": {"a first long password"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login/totp/setup" {
		t.Fatalf("set password → %d %q, want → /login/totp/setup", resp.StatusCode, resp.Header.Get("Location"))
	}
	if signedIn(t, c, e.ts) {
		t.Fatal("the link signed in without the required setup")
	}
	token, secret := e.forcedSetupForm(t, c)
	if code, _ := e.postForcedSetup(t, c, token, e.code(secret)); code != http.StatusOK || !signedIn(t, c, e.ts) {
		t.Errorf("forced setup after the link = %d", code)
	}
}

// After an admin reset, a person the policy covers sets TOTP up again at the
// next sign-in.
func TestTOTPPolicy_ResetThenSetupAgain(t *testing.T) {
	e := newTOTPEnvWith(t, settings.Start{settings.KeyTOTPRequired: "everyone"})
	uid, _ := mkUser(t, e.ts, "cy", "viewer", "human")
	c, _, _ := e.password(t, "cy@test.example", "pw for cy 123456")
	token, secret := e.forcedSetupForm(t, c)
	e.postForcedSetup(t, c, token, e.code(secret))
	if code, _ := req(t, e.ts, "DELETE", fmt.Sprintf("/api/v1/users/%d/totp", uid), adminTok, nil); code != http.StatusNoContent {
		t.Fatal("reset")
	}
	if _, _, loc := e.password(t, "cy@test.example", "pw for cy 123456"); loc != "/login/totp/setup" {
		t.Errorf("after the reset → %q, want the forced setup", loc)
	}
}

// Required but no key to set it up with: nobody it covers gets a session.
func TestTOTPPolicy_WithoutKeyFailsClosed(t *testing.T) {
	ts, mem, l, _ := newSettingsAPI(t, settings.Start{settings.KeyTOTPRequired: "everyone"}, false)
	_ = l
	mkUser(t, ts, "dee", "viewer", "human")
	e := &totpEnv{ts: ts, mem: mem, clock: &testClock{}}
	c, _, loc := e.password(t, "dee@test.example", "pw for dee 123456")
	if loc != "/login/totp/setup" {
		t.Fatalf("→ %q", loc)
	}
	if code, body := getBody(t, c, ts.URL+"/login/totp/setup"); code != http.StatusServiceUnavailable || !strings.Contains(body, "Ask an admin") {
		t.Errorf("setup without a key = %d", code)
	}
	if signedIn(t, c, ts) {
		t.Error("signed in although the required TOTP cannot be set up")
	}
}

// With TOTP on, the password alone must not reach the forced setup: that
// would let a password thief enroll their own authenticator.
func TestTOTPPolicy_SetupStepIsOnlyForThoseWithout(t *testing.T) {
	e := newTOTPEnvWith(t, settings.Start{settings.KeyTOTPRequired: "everyone"})
	_, tok := mkUser(t, e.ts, "eve", "viewer", "human")
	_ = tok
	c, _, _ := e.password(t, "eve@test.example", "pw for eve 123456")
	token, secret := e.forcedSetupForm(t, c)
	e.postForcedSetup(t, c, token, e.code(secret))
	e.clock.step()

	thief, _, loc := e.password(t, "eve@test.example", "pw for eve 123456")
	if loc != "/login/totp" {
		t.Fatalf("→ %q", loc)
	}
	resp, err := thief.Get(e.ts.URL + "/login/totp/setup")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login/totp" {
		t.Errorf("setup page with TOTP on = %d → %q, want → /login/totp", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Even with a setup token from a real setup page, posting does nothing.
	if code, _ := e.postForcedSetup(t, thief, token, e.code(secret)); code != http.StatusSeeOther || signedIn(t, thief, e.ts) {
		t.Errorf("forced setup with TOTP on = %d, signed in = %v", code, signedIn(t, thief, e.ts))
	}
}
