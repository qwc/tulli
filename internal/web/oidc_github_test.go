package web_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// fakeGitHub plays github.com and its REST API on one host: the OAuth2 token
// endpoint (client secret and PKCE checked, codes single use, errors as 200
// with an error field like GitHub) and the endpoints tulli reads.
type fakeGitHub struct {
	*httptest.Server
	mu    sync.Mutex
	codes map[string]string // code → PKCE challenge
	who   ghPerson          // whoever the next code signs in
	// tokens issued → the person, so the API answers for the right one
	tokens map[string]ghPerson
	// denyOrgs makes the membership endpoint answer 403 (token without
	// read:org, or an org restricting OAuth apps).
	denyOrgs bool
	paths    []string // API paths requested
}

type ghPerson struct {
	ID       int64
	Login    string
	Name     string
	Email    string // primary
	Verified bool
	Orgs     []string
	Teams    []string // org/slug
	Pending  []string // orgs with an open invitation only
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	gh := &fakeGitHub{codes: map[string]string{}, tokens: map[string]ghPerson{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gh.mu.Lock()
		challenge, found := gh.codes[r.FormValue("code")]
		delete(gh.codes, r.FormValue("code"))
		who := gh.who
		gh.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		w.Header().Set("Content-Type", "application/json")
		if !found || r.FormValue("client_id") != "tulli-gh" || r.FormValue("client_secret") != fakeClientSecret || b64(sum[:]) != challenge {
			_, _ = w.Write([]byte(`{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}`))
			return
		}
		tok := fmt.Sprintf("gho_%d", time.Now().UnixNano())
		gh.mu.Lock()
		gh.tokens[tok] = who
		gh.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "bearer", "scope": "read:org,read:user,user:email"})
	})
	api := func(h func(w http.ResponseWriter, r *http.Request, p ghPerson)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			gh.mu.Lock()
			p, ok := gh.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
			gh.paths = append(gh.paths, r.URL.Path)
			gh.mu.Unlock()
			if !ok {
				http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			h(w, r, p)
		}
	}
	page := func(r *http.Request, all []map[string]any) []map[string]any {
		n, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if n < 1 {
			n = 1
		}
		if size < 1 {
			size = 30
		}
		lo, hi := (n-1)*size, n*size
		lo, hi = min(lo, len(all)), min(hi, len(all))
		return all[lo:hi]
	}
	mux.HandleFunc("GET /user", api(func(w http.ResponseWriter, r *http.Request, p ghPerson) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": p.ID, "login": p.Login, "name": p.Name, "email": nil})
	}))
	mux.HandleFunc("GET /user/emails", api(func(w http.ResponseWriter, r *http.Request, p ghPerson) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"email": p.Login + "@users.noreply.github.com", "primary": false, "verified": true},
			{"email": p.Email, "primary": true, "verified": p.Verified},
		})
	}))
	mux.HandleFunc("GET /user/memberships/orgs", api(func(w http.ResponseWriter, r *http.Request, p ghPerson) {
		gh.mu.Lock()
		deny := gh.denyOrgs
		gh.mu.Unlock()
		if deny {
			http.Error(w, `{"message":"Resource not accessible"}`, http.StatusForbidden)
			return
		}
		var all []map[string]any
		for _, o := range p.Orgs {
			all = append(all, map[string]any{"state": "active", "organization": map[string]any{"login": o}})
		}
		for _, o := range p.Pending {
			all = append(all, map[string]any{"state": "pending", "organization": map[string]any{"login": o}})
		}
		_ = json.NewEncoder(w).Encode(page(r, all))
	}))
	mux.HandleFunc("GET /user/teams", api(func(w http.ResponseWriter, r *http.Request, p ghPerson) {
		var all []map[string]any
		for _, t := range p.Teams {
			org, slug, _ := strings.Cut(t, "/")
			all = append(all, map[string]any{"slug": slug, "organization": map[string]any{"login": org}})
		}
		_ = json.NewEncoder(w).Encode(page(r, all))
	}))
	gh.Server = httptest.NewServer(mux)
	t.Cleanup(gh.Close)
	return gh
}

func (gh *fakeGitHub) set(p ghPerson) {
	gh.mu.Lock()
	gh.who = p
	gh.mu.Unlock()
}

var pat = ghPerson{ID: 4242, Login: "pat-gh", Email: "pat@example.org", Verified: true, Orgs: []string{"Acme"}}

func newGitHubLogin(t *testing.T, edit func(*oidc.Provider)) (*httptest.Server, *store.Mem, *fakeGitHub, *syncBuf) {
	t.Helper()
	gh := newFakeGitHub(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "github"), []byte(fakeClientSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	p := oidc.Provider{Slug: "github", Name: "Sign in with GitHub", Type: oidc.TypeGitHub,
		Issuer: gh.URL, ClientID: "tulli-gh", SecretRef: "file:github", Allowed: []string{"acme"}, Enabled: true}
	if edit != nil {
		edit(&p)
	}
	p, err := oidc.Normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mem.CreateOIDCProvider(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, log).WithOIDCSecrets(dir)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, gh, buf
}

// ghSignin runs one browser sign-in as who; mutState may forge the state.
func ghSignin(t *testing.T, ts *httptest.Server, gh *fakeGitHub, who ghPerson, mutState func(string) string) (*http.Response, *http.Client) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := noRedirect(jar)
	resp, err := client.Get(ts.URL + "/login/oidc/github")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), gh.URL+"/login/oauth/authorize?") {
		t.Fatalf("start = %d → %s", resp.StatusCode, loc)
	}
	q := loc.Query()
	gh.set(who)
	code := fmt.Sprintf("c%d", time.Now().UnixNano())
	gh.mu.Lock()
	gh.codes[code] = q.Get("code_challenge")
	gh.mu.Unlock()
	state := q.Get("state")
	if mutState != nil {
		state = mutState(state)
	}
	cb, err := client.Get(q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {state}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	cb.Body.Close()
	return cb, client
}

func TestGitHubLogin_HappyPath(t *testing.T) {
	ts, mem, gh, buf := newGitHubLogin(t, nil)
	if _, body := getBody(t, http.DefaultClient, ts.URL+"/login"); !strings.Contains(body, `href="/login/oidc/github"`) {
		t.Fatal("no GitHub button on the sign-in page")
	}

	// The authorize request: GitHub's scopes, PKCE, no nonce.
	jar, _ := cookiejar.New(nil)
	resp, _ := noRedirect(jar).Get(ts.URL + "/login/oidc/github")
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	if q.Get("scope") != "read:user user:email read:org" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Has("nonce") || q.Get("client_id") != "tulli-gh" {
		t.Errorf("authorize parameters = %v", q)
	}

	cb, client := ghSignin(t, ts, gh, pat, nil)
	if cb.StatusCode != http.StatusSeeOther || !hasSession(cb) {
		t.Fatalf("callback = %d session=%v", cb.StatusCode, hasSession(cb))
	}
	if code, _ := getBody(t, client, ts.URL+"/account"); code != http.StatusOK {
		t.Errorf("signed-in /account = %d", code)
	}
	a, ok, _ := mem.AccountByEmail(context.Background(), "pat@example.org")
	if !ok || a.Source != auth.SourceOIDC || a.Name != "pat-gh" || a.Role != auth.RoleViewer {
		t.Errorf("account = %+v", a)
	}
	list, _ := mem.ListExternalUsers(context.Background(), "oidc:github")
	if len(list) != 1 || list[0].Subject != "4242" || list[0].LastLoginAt.IsZero() {
		t.Errorf("identity = %+v (subject must be the numeric id)", list)
	}
	found := false
	for _, l := range auditLines(t, buf.String()) {
		found = found || (l["event.action"] == "login" && l["event.outcome"] == "success" && l["provider"] == "oidc:github")
	}
	if !found {
		t.Error("no login audit")
	}
	for _, p := range gh.paths {
		if p == "/user/teams" {
			t.Error("read the team list though no rule names a team")
		}
	}

	// A renamed login is the same person: the subject is the numeric id.
	renamed := pat
	renamed.Login, renamed.Name = "pat-renamed", "Pat Doe"
	if cb, _ := ghSignin(t, ts, gh, renamed, nil); !hasSession(cb) {
		t.Fatalf("renamed: %d", cb.StatusCode)
	}
	if list, _ := mem.ListExternalUsers(context.Background(), "oidc:github"); len(list) != 1 {
		t.Errorf("renaming created another identity: %+v", list)
	}
	if a, _, _ := mem.AccountByEmail(context.Background(), "pat@example.org"); a.Name != "Pat Doe" {
		t.Errorf("name not synced: %q", a.Name)
	}
}

func TestGitHubLogin_Refusals(t *testing.T) {
	ts, mem, gh, buf := newGitHubLogin(t, nil)
	outsider := pat
	outsider.ID, outsider.Email, outsider.Orgs = 7, "out@example.org", []string{"other"}
	pending := pat
	pending.ID, pending.Email, pending.Orgs, pending.Pending = 8, "pend@example.org", nil, []string{"acme"}

	for name, c := range map[string]struct {
		who   ghPerson
		state func(string) string
	}{
		"not in an allowed org":   {who: outsider},
		"pending invitation only": {who: pending},
		"wrong state":             {who: pat, state: func(string) string { return "forged" }},
	} {
		cb, _ := ghSignin(t, ts, gh, c.who, c.state)
		if cb.StatusCode != http.StatusForbidden || hasSession(cb) {
			t.Errorf("%s: %d session=%v", name, cb.StatusCode, hasSession(cb))
		}
	}

	// A token the membership endpoint refuses (no read:org, or the org
	// restricts OAuth apps) is a refusal, not an outage.
	gh.mu.Lock()
	gh.denyOrgs = true
	gh.mu.Unlock()
	if cb, _ := ghSignin(t, ts, gh, pat, nil); cb.StatusCode != http.StatusForbidden || hasSession(cb) {
		t.Errorf("membership 403: %d", cb.StatusCode)
	}
	gh.mu.Lock()
	gh.denyOrgs = false
	gh.mu.Unlock()

	// A wrong PKCE verifier / used code: GitHub answers 200 with an error.
	jar, _ := cookiejar.New(nil)
	client := noRedirect(jar)
	resp, _ := client.Get(ts.URL + "/login/oidc/github")
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	gh.mu.Lock()
	gh.codes["c1"] = "not-the-challenge"
	gh.mu.Unlock()
	cb, _ := client.Get(loc.Query().Get("redirect_uri") + "?code=c1&state=" + url.QueryEscape(loc.Query().Get("state")))
	cb.Body.Close()
	if cb.StatusCode != http.StatusForbidden || hasSession(cb) {
		t.Errorf("bad verification code: %d", cb.StatusCode)
	}

	for _, e := range []string{"pat@example.org", "out@example.org", "pend@example.org"} {
		if _, ok, _ := mem.AccountByEmail(context.Background(), e); ok {
			t.Errorf("a refused sign-in created %s", e)
		}
	}
	if !strings.Contains(buf.String(), "not in an allowed org or team") {
		t.Error("the refusal reason is not audited")
	}
}

// Only GitHub's primary *verified* email links to an existing account.
func TestGitHubLogin_LinkingNeedsVerifiedEmail(t *testing.T) {
	ts, mem, gh, _ := newGitHubLogin(t, nil)
	ctx := context.Background()
	uid, err := mem.CreateUser(ctx, auth.NewUser{Name: "Pat", Email: "pat@example.org", Role: auth.RoleReviewer,
		Kind: auth.KindHuman, Source: auth.SourceLocal}) // pre-created by an admin, no password
	if err != nil {
		t.Fatal(err)
	}
	unverified := pat
	unverified.Verified = false
	if cb, _ := ghSignin(t, ts, gh, unverified, nil); cb.StatusCode != http.StatusForbidden || hasSession(cb) {
		t.Fatalf("unverified email linked: %d", cb.StatusCode)
	}
	if cb, _ := ghSignin(t, ts, gh, pat, nil); !hasSession(cb) {
		t.Fatalf("verified email did not link: %d", cb.StatusCode)
	}
	got, known, _ := mem.UserByExternalID(ctx, "oidc:github", "4242")
	if !known || got != uid {
		t.Errorf("linked to %d (known=%v), want %d", got, known, uid)
	}
	if a, _, _ := mem.AccountByID(ctx, uid); a.Role != auth.RoleReviewer {
		t.Errorf("role changed without a role_map: %s", a.Role)
	}
}

// Teams: allowed and role_map may name org/team; membership is read across
// pages, case-insensitively.
func TestGitHubLogin_TeamsAndRoles(t *testing.T) {
	ts, mem, gh, _ := newGitHubLogin(t, func(p *oidc.Provider) {
		p.Allowed = []string{"acme/devs", "acme/admins"}
		p.RoleMap = map[string][]string{oidc.RoleAdmin: {"acme/admins"}, oidc.RoleReviewer: {"acme/devs"}}
	})
	orgOnly := pat // in the org, in no allowed team
	if cb, _ := ghSignin(t, ts, gh, orgOnly, nil); cb.StatusCode != http.StatusForbidden {
		t.Errorf("org member outside the teams: %d", cb.StatusCode)
	}

	admin := pat
	admin.ID, admin.Email = 9, "boss@example.org"
	for i := range 150 { // the team that counts is on the second page
		admin.Teams = append(admin.Teams, fmt.Sprintf("acme/t%03d", i))
	}
	admin.Teams = append(admin.Teams, "ACME/admins")
	if cb, _ := ghSignin(t, ts, gh, admin, nil); !hasSession(cb) {
		t.Fatalf("admin team member: %d", cb.StatusCode)
	}
	if a, _, _ := mem.AccountByEmail(context.Background(), "boss@example.org"); a.Role != auth.RoleAdmin {
		t.Errorf("role = %s, want admin", a.Role)
	}

	dev := pat
	dev.ID, dev.Email, dev.Teams = 10, "dev@example.org", []string{"acme/devs"}
	if cb, _ := ghSignin(t, ts, gh, dev, nil); !hasSession(cb) {
		t.Fatalf("dev team member: %d", cb.StatusCode)
	}
	if a, _, _ := mem.AccountByEmail(context.Background(), "dev@example.org"); a.Role != auth.RoleReviewer {
		t.Errorf("role = %s, want reviewer", a.Role)
	}
}

// More memberships than tulli reads is an error, never a truncated list
// that could decide a role.
func TestGitHubLogin_TooManyTeamsRefused(t *testing.T) {
	ts, _, gh, _ := newGitHubLogin(t, func(p *oidc.Provider) { p.Allowed = []string{"acme/devs"} })
	many := pat
	many.Teams = []string{"acme/devs"} // on the first page: a truncated list would let them in
	for i := range 1000 {
		many.Teams = append(many.Teams, fmt.Sprintf("acme/t%04d", i))
	}
	if cb, _ := ghSignin(t, ts, gh, many, nil); hasSession(cb) || cb.StatusCode == http.StatusSeeOther {
		t.Errorf("a truncated team list signed in: %d", cb.StatusCode)
	}
}

// A tulli team naming a GitHub org/team (spec §5.7): the team list is read
// for it although no access rule names a team, and membership follows it,
// case-insensitively.
func TestGitHubLogin_TeamMembership(t *testing.T) {
	ts, mem, gh, buf := newGitHubLogin(t, nil)
	ctx := context.Background()
	plat, _ := mem.CreateTeam(ctx, access.Team{Name: "platform", OIDCGroups: []string{"github:acme/platform"}})
	org, _ := mem.CreateTeam(ctx, access.Team{Name: "everyone", OIDCGroups: []string{"github:ACME"}})
	who := pat
	who.Teams = []string{"Acme/Platform"}
	if cb, _ := ghSignin(t, ts, gh, who, nil); !hasSession(cb) {
		t.Fatalf("sign-in: %d", cb.StatusCode)
	}
	a, _, _ := mem.AccountByEmail(ctx, "pat@example.org")
	if ids, _ := mem.TeamsOfUser(ctx, a.UserID); !reflect.DeepEqual(ids, []int64{plat.ID, org.ID}) {
		t.Errorf("teams = %v, want platform (org/team) and everyone (org)", ids)
	}
	if countAudit(t, buf, "team-membership-sync") != 1 {
		t.Error("no team-membership-sync audit")
	}
	who.Teams = nil
	_, _ = ghSignin(t, ts, gh, who, nil)
	if ids, _ := mem.TeamsOfUser(ctx, a.UserID); !reflect.DeepEqual(ids, []int64{org.ID}) {
		t.Errorf("after leaving the GitHub team: %v", ids)
	}
}
