package web_test

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// fakeIdP is an in-process OpenID provider: discovery, JWKS and a token
// endpoint that checks the client secret and PKCE. Codes are single use.
type fakeIdP struct {
	*httptest.Server
	key, other *rsa.PrivateKey
	mu         sync.Mutex
	codes      map[string]fakeCode
}

type fakeCode struct {
	challenge string
	idToken   string
}

const fakeClientSecret = "client-secret-value"

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	idp := &fakeIdP{codes: map[string]fakeCode{}}
	idp.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	idp.other, _ = rsa.GenerateKey(rand.Reader, 2048)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token",
			"jwks_uri": idp.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := idp.key.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.FormValue("client_id"), r.FormValue("client_secret")
		}
		idp.mu.Lock()
		c, found := idp.codes[r.FormValue("code")]
		delete(idp.codes, r.FormValue("code"))
		idp.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !found || id != "tulli" || secret != fakeClientSecret || b64(sum[:]) != c.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": c.idToken})
	})
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	return idp
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwtSign(header, claims map[string]any, sign func(input []byte) []byte) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	return input + "." + b64(sign([]byte(input)))
}

func rs256(key *rsa.PrivateKey) func([]byte) []byte {
	return func(in []byte) []byte {
		sum := sha256.Sum256(in)
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		return sig
	}
}

// signin is one browser sign-in attempt; tok builds the ID token from the
// default claims (mutate them, or sign differently).
type signin struct {
	t      *testing.T
	ts     *httptest.Server
	idp    *fakeIdP
	client *http.Client
}

func newSignin(t *testing.T, ts *httptest.Server, idp *fakeIdP) *signin {
	jar, _ := cookiejar.New(nil)
	return &signin{t: t, ts: ts, idp: idp, client: noRedirect(jar)}
}

func (s *signin) defaultClaims(nonce string) map[string]any {
	now := time.Now()
	return map[string]any{"iss": s.idp.URL, "aud": "tulli", "sub": "user-42", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce, "email": "pat@example.org", "email_verified": true,
		"name": "Pat", "groups": []string{"acme"}}
}

// start follows GET /login/oidc/{slug} and returns the IdP's authorize
// parameters.
func (s *signin) start(path string) url.Values {
	s.t.Helper()
	resp, err := s.client.Get(s.ts.URL + path)
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		s.t.Fatalf("start %s = %d", path, resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if !strings.HasPrefix(loc.String(), s.idp.URL+"/authorize") {
		s.t.Fatalf("redirected to %s", loc)
	}
	return loc.Query()
}

// finish plays the IdP: issues a code for an ID token and calls back.
func (s *signin) finish(q url.Values, state string, tok func(claims map[string]any) string) *http.Response {
	s.t.Helper()
	claims := s.defaultClaims(q.Get("nonce"))
	code := fmt.Sprintf("code-%d", time.Now().UnixNano())
	s.idp.mu.Lock()
	s.idp.codes[code] = fakeCode{challenge: q.Get("code_challenge"), idToken: tok(claims)}
	s.idp.mu.Unlock()
	resp, err := s.client.Get(q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {state}}.Encode())
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (s *signin) run(mut func(map[string]any)) *http.Response {
	q := s.start("/login/oidc/forgejo")
	return s.finish(q, q.Get("state"), func(c map[string]any) string {
		if mut != nil {
			mut(c)
		}
		return jwtSign(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}, c, rs256(s.idp.key))
	})
}

func hasSession(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == "tulli_session" && c.Value != "" {
			return true
		}
	}
	return false
}

func newOIDCLogin(t *testing.T) (*httptest.Server, *store.Mem, *fakeIdP, oidc.Provider, *syncBuf) {
	t.Helper()
	idp := newFakeIdP(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "forgejo"), []byte(fakeClientSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	p, err := oidc.Normalize(oidc.Provider{Slug: "forgejo", Name: "Sign in with Forgejo", Type: oidc.TypeOIDC,
		Issuer: idp.URL, ClientID: "tulli", SecretRef: "file:forgejo", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err = mem.CreateOIDCProvider(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, log).WithOIDCSecrets(dir)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, idp, p, buf
}

func TestOIDCLogin_HappyPath(t *testing.T) {
	ts, mem, idp, _, buf := newOIDCLogin(t)
	if _, body := getBody(t, http.DefaultClient, ts.URL+"/login"); !strings.Contains(body, `href="/login/oidc/forgejo"`) {
		t.Fatal("no provider button on the sign-in page")
	}
	s := newSignin(t, ts, idp)
	resp := s.run(nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/setup" || !hasSession(resp) {
		t.Fatalf("callback = %d %s session=%v", resp.StatusCode, resp.Header.Get("Location"), hasSession(resp))
	}
	cleared := false
	for _, c := range resp.Cookies() {
		cleared = cleared || (c.Name == "tulli_oidc" && c.MaxAge < 0)
	}
	if !cleared {
		t.Error("the callback did not clear the flow cookie")
	}
	if code, _ := getBody(t, s.client, ts.URL+"/account"); code != http.StatusOK {
		t.Errorf("signed-in /account = %d", code)
	}
	a, ok, _ := mem.AccountByEmail(context.Background(), "pat@example.org")
	if !ok || a.Source != auth.SourceOIDC || a.Name != "Pat" {
		t.Errorf("account = %+v", a)
	}
	list, _ := mem.ListExternalUsers(context.Background(), "oidc:forgejo")
	if len(list) != 1 || list[0].Subject != "user-42" || list[0].LastLoginAt.IsZero() {
		t.Errorf("identity = %+v", list)
	}
	found := false
	for _, l := range auditLines(t, buf.String()) {
		if l["event.action"] == "login" && l["event.outcome"] == "success" && l["provider"] == "oidc:forgejo" {
			found = true
		}
	}
	if !found {
		t.Error("no login audit")
	}

	// The callback cannot be replayed: the flow cookie is gone.
	again, _ := s.client.Get(ts.URL + "/login/oidc/forgejo/callback?code=x&state=y")
	again.Body.Close()
	if again.StatusCode != http.StatusForbidden || hasSession(again) {
		t.Errorf("replayed callback = %d", again.StatusCode)
	}
}

func TestOIDCLogin_ReturnPathStaysOnSite(t *testing.T) {
	ts, _, idp, _, _ := newOIDCLogin(t)
	for ret, want := range map[string]string{"/repos": "/repos", "//evil.example/x": "/setup",
		"https://evil.example/": "/setup", "/\\evil.example": "/setup"} {
		s := newSignin(t, ts, idp)
		q := s.start("/login/oidc/forgejo?return=" + url.QueryEscape(ret))
		resp := s.finish(q, q.Get("state"), func(c map[string]any) string {
			return jwtSign(map[string]any{"alg": "RS256", "kid": "k1"}, c, rs256(idp.key))
		})
		if got := resp.Header.Get("Location"); got != want {
			t.Errorf("return %q → %q, want %q", ret, got, want)
		}
	}
}

// Every refusal ends with 403, no session, and no account.
func TestOIDCLogin_Refusals(t *testing.T) {
	ts, mem, idp, _, _ := newOIDCLogin(t)
	pubDER, _ := x509.MarshalPKIXPublicKey(&idp.key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	header := map[string]any{"alg": "RS256", "kid": "k1"}
	signWith := func(h map[string]any, sign func([]byte) []byte) func(map[string]any) string {
		return func(c map[string]any) string { return jwtSign(h, c, sign) }
	}
	good := signWith(header, rs256(idp.key))
	claim := func(k string, v any) func(map[string]any) string {
		return func(c map[string]any) string { c[k] = v; return good(c) }
	}
	cases := map[string]struct {
		state func(q url.Values) string
		tok   func(map[string]any) string
	}{
		"wrong state":   {state: func(url.Values) string { return "forged" }, tok: good},
		"missing state": {state: func(url.Values) string { return "" }, tok: good},
		"wrong nonce":   {tok: claim("nonce", "other")},
		"wrong iss":     {tok: claim("iss", "https://evil.example")},
		"wrong aud":     {tok: claim("aud", "someone-else")},
		"expired":       {tok: claim("exp", time.Now().Add(-time.Hour).Unix())},
		"alg none": {tok: func(c map[string]any) string {
			h, _ := json.Marshal(map[string]any{"alg": "none"})
			p, _ := json.Marshal(c)
			return b64(h) + "." + b64(p) + "."
		}},
		"HS256 with the public key": {tok: signWith(map[string]any{"alg": "HS256", "kid": "k1"}, func(in []byte) []byte {
			m := hmac.New(sha256.New, pubPEM)
			m.Write(in)
			return m.Sum(nil)
		})},
		"unknown key id": {tok: signWith(map[string]any{"alg": "RS256", "kid": "k2"}, rs256(idp.other))},
		"wrong key":      {tok: signWith(header, rs256(idp.other))},
		"no subject":     {tok: claim("sub", "")},
	}
	for name, c := range cases {
		s := newSignin(t, ts, idp)
		q := s.start("/login/oidc/forgejo")
		state := q.Get("state")
		if c.state != nil {
			state = c.state(q)
		}
		resp := s.finish(q, state, c.tok)
		if resp.StatusCode != http.StatusForbidden || hasSession(resp) {
			t.Errorf("%s: %d session=%v", name, resp.StatusCode, hasSession(resp))
		}
	}
	// No flow cookie at all (a callback opened in another browser).
	s := newSignin(t, ts, idp)
	q := s.start("/login/oidc/forgejo")
	s.client.Jar, _ = cookiejar.New(nil)
	if resp := s.finish(q, q.Get("state"), good); resp.StatusCode != http.StatusForbidden || hasSession(resp) {
		t.Errorf("no cookie: %d", resp.StatusCode)
	}
	if _, ok, _ := mem.AccountByEmail(context.Background(), "pat@example.org"); ok {
		t.Error("a refused sign-in created an account")
	}
}

func TestOIDCLogin_ProviderRules(t *testing.T) {
	ts, mem, idp, p, _ := newOIDCLogin(t)
	ctx := context.Background()

	p.Allowed = []string{"other-org"}
	if _, _, err := mem.UpdateOIDCProvider(ctx, p); err != nil {
		t.Fatal(err)
	}
	if resp := newSignin(t, ts, idp).run(nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("outside allowed groups: %d", resp.StatusCode)
	}
	p.Allowed, p.RequireMFA = nil, true
	_, _, _ = mem.UpdateOIDCProvider(ctx, p)
	if resp := newSignin(t, ts, idp).run(nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("without mfa: %d", resp.StatusCode)
	}
	if resp := newSignin(t, ts, idp).run(func(c map[string]any) { c["amr"] = []string{"pwd", "mfa"} }); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("with mfa: %d", resp.StatusCode)
	}

	p.Enabled = false
	_, _, _ = mem.UpdateOIDCProvider(ctx, p)
	resp, _ := http.Get(ts.URL + "/login/oidc/forgejo")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("disabled provider start = %d", resp.StatusCode)
	}
	if _, body := getBody(t, http.DefaultClient, ts.URL+"/login"); strings.Contains(body, "/login/oidc/forgejo") {
		t.Error("a disabled provider still has a button")
	}
}

// Admin-only SSO conversion, end to end: the mark through the API, the
// sign-in that converts, the password gone.
func TestOIDCLogin_SSOConversion(t *testing.T) {
	ts, mem, idp, p, buf := newOIDCLogin(t)
	ctx := context.Background()
	uid, _ := mem.CreateUser(ctx, auth.NewUser{Name: "Pat", Email: "pat@example.org", Role: auth.RoleReviewer, Kind: auth.KindHuman})
	hash, _ := auth.HashPassword("correct horse battery staple")
	_ = mem.SetPasswordHash(ctx, uid, hash)

	if resp := newSignin(t, ts, idp).run(nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sign-in without a mark = %d", resp.StatusCode)
	}

	path := fmt.Sprintf("/api/v1/users/%d/sso-link", uid)
	_, reviewer := mkUser(t, ts, "rev", "reviewer", "robot")
	if code, _ := req(t, ts, "PUT", path, reviewer, map[string]any{"provider_id": p.ID}); code != http.StatusForbidden {
		t.Errorf("reviewer PUT = %d", code)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("GET before = %d", code)
	}
	code, body := req(t, ts, "PUT", path, adminTok, map[string]any{"provider_id": p.ID})
	if code != http.StatusOK || !strings.Contains(string(body), `"provider_slug":"forgejo"`) {
		t.Fatalf("PUT = %d %s", code, body)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusOK {
		t.Errorf("GET = %d", code)
	}
	robotPath := "/api/v1/users/" + mustUserID(t, mem, "rev") + "/sso-link"
	if code, _ := req(t, ts, "PUT", robotPath, adminTok, map[string]any{"provider_id": p.ID}); code != http.StatusBadRequest {
		t.Errorf("mark a robot = %d", code)
	}

	resp := newSignin(t, ts, idp).run(nil)
	if resp.StatusCode != http.StatusSeeOther || !hasSession(resp) {
		t.Fatalf("converting sign-in = %d", resp.StatusCode)
	}
	a, _, _ := mem.AccountByID(ctx, uid)
	if a.PasswordHash != "" || a.Source != auth.SourceOIDC || a.Role != auth.RoleReviewer {
		t.Errorf("after conversion: %+v", a)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("mark still there: %d", code)
	}
	seen := map[string]bool{}
	for _, l := range auditLines(t, buf.String()) {
		seen[l["event.action"].(string)] = true
	}
	if !seen["user-sso-link"] || !seen["user-sso-linked"] {
		t.Errorf("audit actions = %v", seen)
	}
}

func mustUserID(t *testing.T, mem *store.Mem, name string) string {
	t.Helper()
	ids, _ := mem.ListUsers(context.Background())
	for _, id := range ids {
		if id.Login == name {
			return fmt.Sprint(id.UserID)
		}
	}
	t.Fatalf("no user %q", name)
	return ""
}

func TestOIDCProviders_ProductionNeedsPublicURL(t *testing.T) {
	mem := store.NewMem()
	log, _, _ := logging.New(&syncBuf{}, logging.Config{Format: "json"})
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, log).WithProduction(true)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	code, body := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, entraBody())
	if code != http.StatusBadRequest || !strings.Contains(string(body), "public_web_url") {
		t.Errorf("enabled without public_web_url in production = %d %s", code, body)
	}
	b := entraBody()
	b["enabled"] = false
	if code, body := req(t, ts, "POST", "/api/v1/oidc-providers", adminTok, b); code != http.StatusCreated {
		t.Errorf("disabled = %d %s", code, body)
	}
}
