package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// lookupGraph is a bare repo: c1 ─ c2 (main before) and c1 ─ e (the secret),
// m = merge of c2 and e (main after).
func lookupGraph(t *testing.T) (string, map[string]string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := filepath.Join(t.TempDir(), "r.git")
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(cmd.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q", "--bare", repo)
	g := func(args ...string) string { return run(append([]string{"--git-dir", repo}, args...)...) }
	tree := g("hash-object", "-t", "tree", "-w", "--stdin")
	c := map[string]string{}
	c["c1"] = g("commit-tree", "-m", "c1", tree)
	c["c2"] = g("commit-tree", "-m", "c2", "-p", c["c1"], tree)
	c["e"] = g("commit-tree", "-m", "secret", "-p", c["c1"], tree)
	c["m"] = g("commit-tree", "-m", "merge", "-p", c["c2"], "-p", c["e"], tree)
	return repo, c
}

type lookupEnv struct {
	ts      *httptest.Server
	mem     *store.Mem
	records atomic.Value
	mb      *mailbox
	log     *syncBuf
}

func newLookupEnv(t *testing.T) *lookupEnv {
	t.Helper()
	e := &lookupEnv{mem: store.NewMem(), mb: &mailbox{}, log: &syncBuf{}}
	e.records.Store("notify")
	log, _, _ := logging.New(e.log, logging.Config{Format: "json"})
	srv := web.New(e.mem, auth.NewDBProvider(e.mem), adminTok, []byte("test-secret"), false, log).
		WithMailer(e.mb).
		WithFetchLookup(web.FetchLookup{
			Records:   func() string { return e.records.Load().(string) },
			Notify:    func() []string { return []string{"works-council@corp.example"} },
			Retention: func() time.Duration { return 365 * 24 * time.Hour },
		})
	e.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(e.ts.Close)
	return e
}

type fetchItem struct {
	ID       int64   `json:"id"`
	RepoID   int64   `json:"repo_id"`
	UserID   *int64  `json:"user_id"`
	User     string  `json:"user"`
	SourceIP *string `json:"source_ip"`
	Ref      string  `json:"ref"`
	Commit   string  `json:"commit_sha"`
}

// Fetch lookups (spec §5.9): only with investigate, only admins and security
// officers (people), only with a reason and a filter; each audited and
// mailed to fetch_read_notify, without the results.
func TestFetchLookup(t *testing.T) {
	e := newLookupEnv(t)
	ts, ctx := e.ts, context.Background()
	repoPath, c := lookupGraph(t)
	repo, _ := e.mem.UpsertRepo(ctx, "https://h/o/r", repoPath)
	ann, annTok := mkUser(t, ts, "ann", "viewer", "human")
	bob, _ := mkUser(t, ts, "bob", "viewer", "human")
	olga, olgaTok := mkUser(t, ts, "olga", "viewer", "human")
	_, botTok := mkUser(t, ts, "bot", "admin", "robot")
	rec := func(uid int64, ip, ref, commit string) {
		if err := e.mem.RecordFetch(ctx, core.Fetch{RepoID: repo, UserID: uid, SourceIP: ip,
			Items: []core.FetchedItem{{Ref: ref, Commit: commit}}}); err != nil {
			t.Fatal(err)
		}
	}
	rec(ann, "", "refs/heads/main", c["m"])
	rec(bob, "", "refs/heads/main", c["c2"])
	rec(0, "192.0.2.7", "refs/heads/feature", c["e"])

	reason := url.QueryEscape("leak in repo r, ticket SEC-123")
	byAnn := fmt.Sprintf("/api/v1/fetches?reason=%s&user_id=%d", reason, ann)
	status := func(path, tok string) int {
		t.Helper()
		code, _ := req(t, ts, "GET", path, tok, nil)
		return code
	}

	// notify: nobody reads, admins included.
	if code := status(byAnn, adminTok); code != http.StatusForbidden {
		t.Errorf("lookup under notify = %d, want 403", code)
	}
	e.records.Store("investigate")
	for name, tok := range map[string]string{"viewer": annTok, "robot admin": botTok, "olga before the flag": olgaTok} {
		if code := status(byAnn, tok); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, code)
		}
	}

	// An admin makes olga security officer: audited, shown on the user.
	if code, raw := req(t, ts, "PUT", fmt.Sprintf("/api/v1/users/%d", olga), adminTok,
		map[string]any{"name": "olga", "email": "olga@test.example", "role": "viewer", "disabled": false, "security_officer": true}); code != http.StatusOK ||
		!strings.Contains(string(raw), `"security_officer":true`) {
		t.Fatalf("make officer: %d %s", code, raw)
	}
	if code, raw := req(t, ts, "PUT", fmt.Sprintf("/api/v1/users/%d", olga), adminTok,
		map[string]any{"name": "olga", "email": "olga@test.example", "role": "viewer", "disabled": false}); code != http.StatusBadRequest {
		t.Errorf("PUT without security_officer = %d %s, want 400", code, raw)
	}

	// Reason and filter are required.
	for path, field := range map[string]string{
		fmt.Sprintf("/api/v1/fetches?user_id=%d", ann):                                       "reason",
		fmt.Sprintf("/api/v1/fetches?reason=short&user_id=%d", ann):                          "reason",
		"/api/v1/fetches?reason=" + reason:                                                   "user_id",
		fmt.Sprintf("/api/v1/fetches?reason=%s&user_id=%d&contains=%s", reason, ann, c["e"]): "contains",
	} {
		code, raw := req(t, ts, "GET", path, olgaTok, nil)
		if code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), `"field":"`+field+`"`) {
			t.Errorf("%s: %d %s, want 422 naming %s", path, code, raw, field)
		}
	}

	items := func(path, tok string) ([]fetchItem, *string) {
		t.Helper()
		code, raw := req(t, ts, "GET", path, tok, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, raw)
		}
		var page struct {
			Items      []fetchItem `json:"items"`
			NextCursor *string     `json:"next_cursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatal(err)
		}
		return page.Items, page.NextCursor
	}
	// The officer (a viewer) looks up a person.
	if got, _ := items(byAnn, olgaTok); len(got) != 1 || got[0].User != "ann" || got[0].Commit != c["m"] {
		t.Errorf("by person = %+v", got)
	}
	// An admin: who has the secret commit? ann through main, the anonymous
	// fetch of feature; not bob (main before the merge).
	got, _ := items(fmt.Sprintf("/api/v1/fetches?reason=%s&repo_id=%d&contains=%s", reason, repo, c["e"]), adminTok)
	if len(got) != 2 || got[0].User != "ann" || got[1].UserID != nil || got[1].SourceIP == nil || *got[1].SourceIP != "192.0.2.7" {
		t.Errorf("contains = %+v", got)
	}
	// Paging: the next page is audited but not mailed again.
	first, next := items(fmt.Sprintf("/api/v1/fetches?reason=%s&repo_id=%d&limit=2", reason, repo), adminTok)
	if len(first) != 2 || next == nil {
		t.Fatalf("page 1 = %+v, next %v", first, next)
	}
	if rest, _ := items(fmt.Sprintf("/api/v1/fetches?reason=%s&repo_id=%d&limit=2&cursor=%s", reason, repo, *next), adminTok); len(rest) != 1 {
		t.Errorf("page 2 = %+v", rest)
	}

	// Audit: officer flag and every lookup, with reason and filter, never
	// the data.
	var reads int
	var flagged bool
	for _, l := range auditLines(t, e.log.String()) {
		switch l["event.action"] {
		case "user.security_officer":
			flagged = l["event.outcome"] == "success" && l["security_officer"] == true
		case "fetches.read":
			if l["event.outcome"] != "success" {
				continue
			}
			reads++
			if l["event.reason"] != "leak in repo r, ticket SEC-123" || !strings.Contains(fmt.Sprint(l["tulli.fetches.filter"]), "#") {
				t.Errorf("fetches.read = %v", l)
			}
		}
	}
	if !flagged || reads != 4 {
		t.Errorf("audit: officer flag %v, %d successful reads, want 4", flagged, reads)
	}
	if strings.Contains(e.log.String(), c["m"]) {
		t.Error("the log holds fetched data")
	}
	// Mail: one per lookup (first pages only), no results.
	e.mb.mu.Lock()
	defer e.mb.mu.Unlock()
	var notices []mail.Message
	for _, m := range e.mb.msgs {
		if m.To[0] == "works-council@corp.example" {
			notices = append(notices, m)
		}
	}
	if len(notices) != 3 {
		t.Fatalf("%d lookup mails, want 3", len(notices))
	}
	m := notices[0]
	if !strings.Contains(m.Text, "olga") ||
		!strings.Contains(m.Text, "Reason: leak in repo r, ticket SEC-123") || !strings.Contains(m.Text, "(ann)") ||
		strings.Contains(m.Text, c["m"]) {
		t.Errorf("mail = %+v", m)
	}
}

// The page: officers look up with a form (the reason stays out of URLs);
// everyone else is refused.
func TestFetchLookup_Page(t *testing.T) {
	e := newLookupEnv(t)
	e.records.Store("investigate")
	ts, ctx := e.ts, context.Background()
	repo, _ := e.mem.UpsertRepo(ctx, "https://h/o/r", "/nonexistent")
	ann, annTok := mkUser(t, ts, "ann", "viewer", "human")
	olga, olgaTok := mkUser(t, ts, "olga", "viewer", "human")
	if ok, err := e.mem.SetSecurityOfficer(ctx, olga, true); !ok || err != nil {
		t.Fatal(ok, err)
	}
	sha := strings.Repeat("ab", 20)
	_ = e.mem.RecordFetch(ctx, core.Fetch{RepoID: repo, UserID: ann, Items: []core.FetchedItem{{Ref: "refs/heads/main", Commit: sha}}})

	if code, _ := getBody(t, browserLogin(t, ts, annTok), ts.URL+"/fetches"); code != http.StatusForbidden {
		t.Errorf("viewer GET /fetches = %d, want 403", code)
	}
	oc := browserLogin(t, ts, olgaTok)
	if code, body := getBody(t, oc, ts.URL+"/fetches"); code != http.StatusOK || !strings.Contains(body, "Reason") {
		t.Fatalf("officer GET /fetches = %d", code)
	}
	resp, err := postForm(t, oc, ts, "/fetches", url.Values{"reason": {"too short"}, "person": {"ann@test.example"}})
	if err != nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("short reason: %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()
	resp, err = postForm(t, oc, ts, "/fetches", url.Values{"reason": {"leak in repo r, ticket SEC-123"}, "person": {"ann@test.example"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	_, _ = io.Copy(&b, resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(b.String(), sha) || !strings.Contains(b.String(), "1 fetch record") {
		t.Errorf("lookup page = %d\n%s", resp.StatusCode, b.String())
	}
}

// Own fetches (spec §5.9, GDPR access right): each person sees theirs, in
// every mode, never anyone else's, without an audit record; the bootstrap
// admin (no account) sees none, not everyone's.
func TestOwnFetches(t *testing.T) {
	e := newLookupEnv(t)
	ts, ctx := e.ts, context.Background()
	repo, _ := e.mem.UpsertRepo(ctx, "https://h/o/r", "/nonexistent")
	ann, annTok := mkUser(t, ts, "ann", "viewer", "human")
	bob, _ := mkUser(t, ts, "bob", "viewer", "human")
	annSHA, bobSHA := strings.Repeat("a1", 20), strings.Repeat("b2", 20)
	for uid, sha := range map[int64]string{ann: annSHA, bob: bobSHA} {
		_ = e.mem.RecordFetch(ctx, core.Fetch{RepoID: repo, UserID: uid, Items: []core.FetchedItem{{Ref: "refs/heads/main", Commit: sha}}})
	}
	_ = e.mem.RecordFetch(ctx, core.Fetch{RepoID: repo, SourceIP: "192.0.2.7", Items: []core.FetchedItem{{Ref: "refs/heads/main", Commit: bobSHA}}})

	for _, mode := range []string{"off", "notify", "investigate"} {
		e.records.Store(mode)
		code, raw := req(t, ts, "GET", "/api/v1/account/fetches", annTok, nil)
		if code != http.StatusOK || !strings.Contains(string(raw), annSHA) || strings.Contains(string(raw), bobSHA) ||
			strings.Contains(string(raw), "192.0.2.7") {
			t.Errorf("%s: ann's own = %d %s", mode, code, raw)
		}
	}
	if code, raw := req(t, ts, "GET", "/api/v1/account/fetches", adminTok, nil); code != http.StatusOK || string(raw) != `{"items":[],"next_cursor":null}`+"\n" &&
		string(raw) != `{"items":[],"next_cursor":null}` {
		t.Errorf("bootstrap admin = %d %q, want an empty list", code, raw)
	}
	if strings.Contains(e.log.String(), "fetches.read") {
		t.Error("reading your own fetches was audited as a lookup")
	}

	// The account page lists them under the transparency text.
	e.records.Store("investigate")
	_, body := getBody(t, browserLogin(t, ts, annTok), ts.URL+"/account")
	for _, want := range []string{`id="own-fetches"`, annSHA, "deleted 365 days after", "security officers", "reported by mail to 1 address"} {
		if !strings.Contains(body, want) {
			t.Errorf("account page lacks %q", want)
		}
	}
	if strings.Contains(body, bobSHA) {
		t.Error("account page shows someone else's fetch")
	}
}

// The setup page states what tulli keeps, from the current settings.
func TestFetchPrivacy_SetupText(t *testing.T) {
	e := newLookupEnv(t)
	_, annTok := mkUser(t, e.ts, "ann", "viewer", "human")
	c := browserLogin(t, e.ts, annTok)
	for mode, want := range map[string]string{
		"off":         "does not keep who fetched what",
		"notify":      "Nobody can read it, admins included.",
		"investigate": "Admins and security officers can also look it up",
	} {
		e.records.Store(mode)
		if _, body := getBody(t, c, e.ts.URL+"/setup"); !strings.Contains(body, want) {
			t.Errorf("%s: setup lacks %q", mode, want)
		}
	}
}
