package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Per-repo scopes (spec §5.7, #3).

type scopeFixture struct {
	ts            *httptest.Server
	mem           *store.Mem
	log           func() string
	k8s, k8sCVE   int64 // in vera's scope (repo, triage item)
	golang, goCVE int64 // outside it
	veraID        int64
	vera, wes     string // tokens: team reviewer, team watcher
	rae, viv      string // tokens: global reviewer, viewer in no team
	platform      int64
}

// newScope: vera (global viewer) is in "platform", which reviews
// github.com/kubernetes/*; wes (viewer) is in "watchers", which only
// watches it; rae is a global reviewer; viv is in no team.
func newScope(t *testing.T) *scopeFixture {
	t.Helper()
	ts, mem, buf := newRobotAPI(t)
	f := &scopeFixture{ts: ts, mem: mem, log: buf.String}
	ctx := context.Background()
	f.k8s, f.k8sCVE = seedCVE(t, mem, "https://github.com/kubernetes/kubernetes", "CVE-2024-0001")
	f.golang, f.goCVE = seedCVE(t, mem, "https://github.com/golang/go", "CVE-2024-0002")
	var wesID int64
	f.veraID, f.vera = mkUser(t, ts, "vera", "viewer", "human")
	wesID, f.wes = mkUser(t, ts, "wes", "viewer", "human")
	_, f.rae = mkUser(t, ts, "rae", "reviewer", "human")
	_, f.viv = mkUser(t, ts, "viv", "viewer", "human")
	plat, err := mem.CreateTeam(ctx, access.Team{Name: "platform", Members: []int64{f.veraID}})
	if err != nil {
		t.Fatal(err)
	}
	w, _ := mem.CreateTeam(ctx, access.Team{Name: "watchers", Members: []int64{wesID}})
	f.platform = plat.ID
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: plat.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleReviewer})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: w.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleWatcher})
	return f
}

func seedCVE(t *testing.T, mem *store.Mem, upstream, cve string) (int64, int64) {
	t.Helper()
	ctx := context.Background()
	repoID, _ := mem.UpsertRepo(ctx, upstream, "/m/"+cve+".git")
	scanID, _ := mem.InsertTreeScan(ctx, repoID, "trivy", "refs/heads/main", "tip-"+cve)
	vulnID, _ := mem.UpsertVulnerability(ctx, "nvd", cve, nil, "CVE", "HIGH", "", "bad")
	compID, _ := mem.UpsertComponent(ctx, repoID, "refs/heads/main", "tip-"+cve, "pkg:golang/x@1.0.0", "direct", scanID)
	matchID, _ := mem.UpsertVulnMatch(ctx, compID, vulnID, scanID, "trivy", "HIGH", "1.0.1")
	_, _ = mem.OpenTriage(ctx, repoID, "refs/heads/main", matchID)
	items, _ := mem.ListPendingTriage(ctx)
	for _, it := range items {
		if it.RepoID == repoID {
			return repoID, it.TriageID
		}
	}
	t.Fatal("seed: no triage item")
	return 0, 0
}

// decisionCalls are every repo-scoped decision endpoint with a body.
func decisionCalls(repo int64) []struct {
	method, path string
	body         any
} {
	p := fmt.Sprintf("/api/v1/repos/%d", repo)
	return []struct {
		method, path string
		body         any
	}{
		{"POST", p + "/block", map[string]any{"ref": "refs/heads/x", "reason": "r"}},
		{"POST", p + "/unblock", map[string]any{"ref": "refs/heads/x", "reason": "r"}},
		{"POST", p + "/overrides", map[string]any{"fingerprint": "abc:f:1", "reason": "r"}},
		{"DELETE", p + "/overrides/1", nil},
		{"POST", p + "/refresh", nil},
		{"POST", p + "/rescan", nil},
		{"POST", p + "/acks", map[string]any{"fingerprint": "abc:f:1", "reason": "r"}},
		{"DELETE", p + "/acks/1", nil},
		{"POST", p + "/updates/1/approve", map[string]any{"reason": "r"}},
		{"POST", p + "/ai-reviews", map[string]any{"fingerprint": "abc:f:1"}},
	}
}

// A team reviewer decides on matching repos only; a watcher and a viewer
// in no team decide nowhere; global reviewers everywhere. Every decision
// endpoint, the API way.
func TestScope_DecisionEndpoints(t *testing.T) {
	f := newScope(t)
	for _, c := range decisionCalls(f.golang) {
		for who, tok := range map[string]string{"team reviewer": f.vera, "watcher": f.wes, "no team": f.viv} {
			code, body := req(t, f.ts, c.method, c.path, tok, c.body)
			if code != http.StatusForbidden {
				t.Errorf("%s %s %s outside scope = %d %s, want 403", who, c.method, c.path, code, body)
			} else if !strings.Contains(string(body), fmt.Sprintf("repo %d", f.golang)) {
				t.Errorf("403 does not name the repo: %s", body)
			}
		}
		if code, _ := req(t, f.ts, c.method, c.path, f.rae, c.body); code == http.StatusForbidden {
			t.Errorf("global reviewer %s %s = 403", c.method, c.path)
		}
	}
	for _, c := range decisionCalls(f.k8s) {
		if code, body := req(t, f.ts, c.method, c.path, f.vera, c.body); code == http.StatusForbidden {
			t.Errorf("team reviewer %s %s in scope = 403 %s", c.method, c.path, body)
		}
		if code, _ := req(t, f.ts, c.method, c.path, f.wes, c.body); code != http.StatusForbidden {
			t.Errorf("watcher %s %s = %d, want 403", c.method, c.path, code)
		}
	}
	// An unknown repo is a 404, not a 403.
	if code, _ := req(t, f.ts, "POST", "/api/v1/repos/999/block", f.vera, map[string]any{"ref": "x", "reason": "r"}); code != http.StatusNotFound {
		t.Errorf("unknown repo = %d, want 404", code)
	}
}

// The block really lands, and the audit says where the permission came from.
func TestScope_AuditRecordsAuthz(t *testing.T) {
	f := newScope(t)
	if code, body := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/repos/%d/block", f.k8s), f.vera, map[string]any{"ref": "refs/heads/x", "reason": "team call"}); code != http.StatusAccepted {
		t.Fatalf("team block: %d %s", code, body)
	}
	if active, _, _ := f.mem.ActiveManualBlock(context.Background(), f.k8s, "refs/heads/x"); !active {
		t.Fatal("the team reviewer's block did not land")
	}
	if code, _ := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/repos/%d/block", f.golang), f.rae, map[string]any{"ref": "refs/heads/y", "reason": "global call"}); code != http.StatusAccepted {
		t.Fatal("global block failed")
	}
	var teamRec, globalRec bool
	for _, line := range strings.Split(f.log(), "\n") {
		if !strings.Contains(line, `"event.action":"repo-block"`) {
			continue
		}
		teamRec = teamRec || strings.Contains(line, `"tulli.authz":"team:platform"`) && strings.Contains(line, "team call")
		globalRec = globalRec || strings.Contains(line, `"tulli.authz":"global"`) && strings.Contains(line, "global call")
	}
	if !teamRec || !globalRec {
		t.Errorf("audit lacks tulli.authz (team %v, global %v):\n%s", teamRec, globalRec, f.log())
	}
}

// Admin-only stays admin-only through a grant; token scopes still apply.
func TestScope_AdminOnlyAndTokenScopes(t *testing.T) {
	f := newScope(t)
	if code, _ := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/repos/%d/updates/1/promote-now", f.k8s), f.vera, map[string]any{"reason": "r"}); code != http.StatusForbidden {
		t.Errorf("promote-now through a grant = %d, want 403", code)
	}
	if code, _ := req(t, f.ts, "DELETE", fmt.Sprintf("/api/v1/repos/%d", f.k8s), f.vera, nil); code != http.StatusForbidden {
		t.Errorf("repo delete through a grant = %d, want 403", code)
	}
	if code, _ := req(t, f.ts, "GET", "/api/v1/teams", f.vera, nil); code != http.StatusForbidden {
		t.Errorf("teams API through a grant = %d", code)
	}
	code, raw := req(t, f.ts, "POST", "/api/v1/tokens", f.vera, map[string]any{"name": "ro", "scopes": []string{"api:read"}})
	if code != http.StatusCreated {
		t.Fatalf("token: %d %s", code, raw)
	}
	var tk struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &tk)
	if code, _ := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/repos/%d/block", f.k8s), tk.Token, map[string]any{"ref": "x", "reason": "r"}); code != http.StatusForbidden {
		t.Errorf("api:read token deciding in scope = %d, want 403", code)
	}
}

// Triage: open to grant holders, showing only their repos; decisions and
// bulk checked per item, bulk refused as a whole.
func TestScope_Triage(t *testing.T) {
	f := newScope(t)
	if code, _ := req(t, f.ts, "GET", "/api/v1/triage", f.viv, nil); code != http.StatusForbidden {
		t.Errorf("viewer in no team: %d", code)
	}
	if code, _ := req(t, f.ts, "GET", "/api/v1/triage", f.wes, nil); code != http.StatusForbidden {
		t.Errorf("watcher only: %d", code)
	}
	code, raw := req(t, f.ts, "GET", "/api/v1/triage", f.vera, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), "kubernetes/kubernetes") || strings.Contains(string(raw), "golang/go\"") && strings.Contains(string(raw), fmt.Sprintf(`"repo_id":%d`, f.golang)) {
		t.Errorf("vera's triage: %d %s", code, raw)
	}
	if _, raw := req(t, f.ts, "GET", "/api/v1/triage", f.rae, nil); !strings.Contains(string(raw), fmt.Sprintf(`"repo_id":%d`, f.golang)) {
		t.Error("the global reviewer misses a repo")
	}
	if code, _ := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/triage/%d", f.goCVE), f.vera, map[string]any{"decision": "accept", "note": "n"}); code != http.StatusForbidden {
		t.Errorf("triage decision outside scope = %d", code)
	}
	bulk := map[string]any{"decision": "accept", "reason": "r", "items": []map[string]any{
		{"kind": "cve", "id": f.k8sCVE}, {"kind": "cve", "id": f.goCVE}}}
	code, raw = req(t, f.ts, "POST", "/api/v1/triage/bulk", f.vera, bulk)
	if code != http.StatusForbidden || !strings.Contains(string(raw), "not in your scope") {
		t.Errorf("mixed bulk = %d %s, want 403", code, raw)
	}
	if items, _ := f.mem.ListPendingTriage(context.Background()); len(items) != 2 {
		t.Errorf("a refused bulk decided something: %d pending", len(items))
	}
	if code, raw := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/triage/%d", f.k8sCVE), f.vera, map[string]any{"decision": "accept", "note": "ours"}); code != http.StatusOK {
		t.Errorf("triage decision in scope = %d %s", code, raw)
	}
}

// The repo detail names the owners and whether the caller may decide.
func TestScope_RepoDetail(t *testing.T) {
	f := newScope(t)
	_, raw := req(t, f.ts, "GET", fmt.Sprintf("/api/v1/repos/%d", f.k8s), f.vera, nil)
	var d struct {
		Owners []struct {
			Team string `json:"team"`
			Role string `json:"role"`
		} `json:"owners"`
		CanDecide bool `json:"can_decide"`
	}
	mustJSON(t, raw, &d)
	if !d.CanDecide || len(d.Owners) != 2 || d.Owners[0].Team != "platform" || d.Owners[0].Role != "reviewer" || d.Owners[1].Role != "watcher" {
		t.Errorf("k8s detail for vera: %+v", d)
	}
	_, raw = req(t, f.ts, "GET", fmt.Sprintf("/api/v1/repos/%d", f.golang), f.vera, nil)
	d.Owners, d.CanDecide = nil, false
	mustJSON(t, raw, &d)
	if d.CanDecide || len(d.Owners) != 0 {
		t.Errorf("go detail for vera: %+v", d)
	}
}

// Full CRUD with stable IDs (#50), validation, admins only, audit, cascade.
func TestAPI_TeamsAndRulesCRUD(t *testing.T) {
	f := newScope(t)
	ts := f.ts
	code, raw := req(t, ts, "POST", "/api/v1/teams", adminTok, map[string]any{"name": "web", "description": "frontend", "members": []int64{f.veraID, f.veraID}})
	var team struct {
		ID      int64   `json:"id"`
		Members []int64 `json:"members"`
	}
	mustJSON(t, raw, &team)
	if code != http.StatusCreated || team.ID == 0 || len(team.Members) != 1 {
		t.Fatalf("create team: %d %s", code, raw)
	}
	for name, body := range map[string]map[string]any{
		"duplicate": {"name": "web"},
		"no name":   {"name": " "},
		"ghost":     {"name": "g", "members": []int64{9999}},
		"comma":     {"name": "a,b"},
	} {
		want := http.StatusBadRequest
		if name == "duplicate" {
			want = http.StatusConflict
		}
		if code, raw := req(t, ts, "POST", "/api/v1/teams", adminTok, body); code != want {
			t.Errorf("%s: %d %s, want %d", name, code, raw, want)
		}
	}
	tp := fmt.Sprintf("/api/v1/teams/%d", team.ID)
	if code, raw := req(t, ts, "PUT", tp, adminTok, map[string]any{"name": "web", "members": []int64{}}); code != http.StatusOK || !strings.Contains(string(raw), `"members":[]`) {
		t.Errorf("put team: %d %s", code, raw)
	}
	code, raw = req(t, ts, "POST", "/api/v1/repo-rules", adminTok, map[string]any{"team_id": team.ID, "pattern": "GitHub.com/Acme/**", "role": "watcher"})
	var rule struct {
		ID      int64  `json:"id"`
		Pattern string `json:"pattern"`
	}
	mustJSON(t, raw, &rule)
	if code != http.StatusCreated || rule.Pattern != "github.com/acme/**" {
		t.Fatalf("create rule: %d %s", code, raw)
	}
	for name, body := range map[string]map[string]any{
		"wild host": {"team_id": team.ID, "pattern": "*/acme/x", "role": "reviewer"},
		"no role":   {"team_id": team.ID, "pattern": "github.com/a/b"},
		"admin":     {"team_id": team.ID, "pattern": "github.com/a/b", "role": "admin"},
		"no team":   {"team_id": 9999, "pattern": "github.com/a/b", "role": "reviewer"},
	} {
		if code, raw := req(t, ts, "POST", "/api/v1/repo-rules", adminTok, body); code != http.StatusBadRequest {
			t.Errorf("rule %s: %d %s", name, code, raw)
		}
	}
	if code, _ := req(t, ts, "POST", "/api/v1/repo-rules", adminTok, map[string]any{"team_id": team.ID, "pattern": "github.com/acme/**", "role": "reviewer"}); code != http.StatusConflict {
		t.Errorf("duplicate rule: %d", code)
	}
	rp := fmt.Sprintf("/api/v1/repo-rules/%d", rule.ID)
	if code, raw := req(t, ts, "PUT", rp, adminTok, map[string]any{"team_id": team.ID, "pattern": "github.com/acme/tool", "role": "reviewer"}); code != http.StatusOK || !strings.Contains(string(raw), `"role":"reviewer"`) {
		t.Errorf("put rule: %d %s", code, raw)
	}
	if code, raw := req(t, ts, "GET", fmt.Sprintf("/api/v1/repo-rules?team=%d", team.ID), adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), "github.com/acme/tool") {
		t.Errorf("list rules: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/teams", f.rae, nil); code != http.StatusForbidden {
		t.Errorf("reviewer reads teams: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", tp, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete team: %d", code)
	}
	if code, _ := req(t, ts, "GET", tp, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("team after delete: %d", code)
	}
	if code, _ := req(t, ts, "GET", rp, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("rule survived its team: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", tp, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete twice: %d", code)
	}
	for _, a := range []string{"team-create", "team-update", "team-delete", "repo-rule-create", "repo-rule-update"} {
		if !strings.Contains(f.log(), `"event.action":"`+a+`"`) {
			t.Errorf("no audit %s", a)
		}
	}
}

// The pages: a scoped person sees Triage, decides on their repo by form,
// gets the forbidden page elsewhere; admins manage teams by email and robot
// name.
func TestUI_ScopePages(t *testing.T) {
	f := newScope(t)
	vc := browserLogin(t, f.ts, f.vera)
	_, home := getBody(t, vc, f.ts.URL+"/")
	if !strings.Contains(home, `href="/triage"`) {
		t.Error("no Triage link for a team reviewer")
	}
	_, page := getBody(t, vc, f.ts.URL+fmt.Sprintf("/repos/%d", f.k8s))
	if !strings.Contains(page, "Owners:") || !strings.Contains(page, "platform") {
		t.Error("repo page does not show the owners")
	}
	resp, _ := postForm(t, vc, f.ts, fmt.Sprintf("/repos/%d/block", f.golang), url.Values{"ref": {"x"}, "reason": {"r"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("form outside scope = %d", resp.StatusCode)
	}
	resp, _ = postForm(t, vc, f.ts, fmt.Sprintf("/repos/%d/block", f.k8s), url.Values{"ref": {"refs/heads/z"}, "reason": {"r"}})
	resp.Body.Close()
	if active, _, _ := f.mem.ActiveManualBlock(context.Background(), f.k8s, "refs/heads/z"); !active {
		t.Errorf("form in scope did not block (%d)", resp.StatusCode)
	}
	if code, body := getBody(t, vc, f.ts.URL+"/triage"); code != http.StatusOK || strings.Contains(body, "golang/go") {
		t.Errorf("vera's triage page: %d", code)
	}
	wc := browserLogin(t, f.ts, f.viv)
	if _, home := getBody(t, wc, f.ts.URL+"/"); strings.Contains(home, `href="/triage"`) {
		t.Error("a viewer in no team sees Triage")
	}

	ac := browserLogin(t, f.ts, adminTok)
	resp, _ = postForm(t, ac, f.ts, "/teams", url.Values{"name": {"sre"}})
	resp.Body.Close()
	teams, _ := f.mem.ListTeams(context.Background())
	var sre int64
	for _, tm := range teams {
		if tm.Name == "sre" {
			sre = tm.ID
		}
	}
	if sre == 0 {
		t.Fatal("team not created")
	}
	_, _ = f.mem.CreateUser(context.Background(), robotUser("ci-bot"))
	resp, _ = postForm(t, ac, f.ts, fmt.Sprintf("/teams/%d", sre), url.Values{"name": {"sre"}, "members": {"VERA@test.example\nci-bot"}})
	resp.Body.Close()
	tm, _, _ := f.mem.TeamByID(context.Background(), sre)
	if len(tm.Members) != 2 {
		t.Errorf("members by email and robot name: %+v", tm.Members)
	}
	resp, _ = postForm(t, ac, f.ts, fmt.Sprintf("/teams/%d", sre), url.Values{"name": {"sre"}, "members": {"nobody@x"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown member: %d", resp.StatusCode)
	}
	resp, _ = postForm(t, ac, f.ts, fmt.Sprintf("/teams/%d/rules", sre), url.Values{"pattern": {"github.com/golang/*"}, "role": {"reviewer"}})
	resp.Body.Close()
	if _, body := getBody(t, ac, f.ts.URL+fmt.Sprintf("/teams/%d", sre)); !strings.Contains(body, "github.com/golang/*") {
		t.Error("rule not on the team page")
	}
	// vera is now in sre too, which reviews golang.
	if code, _ := req(t, f.ts, "POST", fmt.Sprintf("/api/v1/repos/%d/block", f.golang), f.vera, map[string]any{"ref": "y", "reason": "r"}); code != http.StatusAccepted {
		t.Errorf("new rule not effective: %d", code)
	}
}

func robotUser(name string) auth.NewUser {
	return auth.NewUser{Name: name, Role: auth.RoleViewer, Kind: auth.KindRobot}
}

// Secrets in a bulk decision are checked per repo too.
func TestScope_SecretBulk(t *testing.T) {
	f := newScope(t)
	ctx := context.Background()
	for _, r := range []int64{f.k8s, f.golang} {
		scanID, _ := f.mem.InsertScan(ctx, r, "gitleaks", "refs/heads/main", "")
		l := fmt.Sprintf("%032d", r)
		f.mem.InsertFinding(ctx, scanID, r, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: "HIGH",
			RuleID: "r", FilePath: "x", Commit: "c", Fingerprint: "fp-" + l, LeakID: l})
	}
	items := []any{secretItem(f.k8s, fmt.Sprintf("%032d", f.k8s)), secretItem(f.golang, fmt.Sprintf("%032d", f.golang))}
	code, raw := req(t, f.ts, "POST", "/api/v1/triage/bulk", f.vera, map[string]any{"decision": "waive", "reason": "r", "items": items})
	if code != http.StatusForbidden {
		t.Errorf("mixed secret bulk = %d %s", code, raw)
	}
	if ovs, _ := f.mem.OverridesForRepo(ctx, f.k8s); len(ovs) != 0 {
		t.Error("a refused bulk waived the in-scope secret")
	}
	if code, raw := req(t, f.ts, "POST", "/api/v1/triage/bulk", f.vera, map[string]any{"decision": "waive", "reason": "r", "items": items[:1]}); code != http.StatusOK {
		t.Errorf("in-scope secret bulk = %d %s", code, raw)
	}
}

// The AI summary only covers the caller's repos.
func TestScope_AISummary(t *testing.T) {
	ts, mem, repo, leaks, _ := summaryEnv(t, 100)
	ctx := context.Background()
	id, tok := mkUser(t, ts, "tia", "viewer", "human")
	tm, _ := mem.CreateTeam(ctx, access.Team{Name: "elsewhere", Members: []int64{id}})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: tm.ID, Pattern: "github.com/other/*", Role: access.RoleReviewer})
	if code, raw := req(t, ts, "POST", "/api/v1/triage/ai-summary", tok, map[string]any{"items": secretItems(repo, leaks...)}); code != http.StatusForbidden {
		t.Errorf("summary outside scope = %d %s", code, raw)
	}
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: tm.ID, Pattern: "example.org/r", Role: access.RoleReviewer})
	if code, raw := req(t, ts, "POST", "/api/v1/triage/ai-summary", tok, map[string]any{"items": secretItems(repo, leaks...)}); code != http.StatusOK {
		t.Errorf("summary in scope = %d %s", code, raw)
	}
}

// Group fields round-trip through the API and the page; synced members are
// shown read-only (spec §5.7, PR 3).
func TestAPI_TeamGroups(t *testing.T) {
	f := newScope(t)
	body := map[string]any{"name": "dir", "ldap_groups": []string{" CN=Ops,OU=G,DC=corp ", "cn=ops,ou=g,dc=corp"},
		"oidc_groups": []string{"Entra:abc", "github:acme/ops"}}
	code, raw := req(t, f.ts, "POST", "/api/v1/teams", adminTok, body)
	var tm struct {
		ID         int64    `json:"id"`
		LDAPGroups []string `json:"ldap_groups"`
		OIDCGroups []string `json:"oidc_groups"`
		Synced     []struct {
			UserID int64  `json:"user_id"`
			Source string `json:"source"`
		} `json:"synced_members"`
	}
	mustJSON(t, raw, &tm)
	if code != http.StatusCreated || len(tm.LDAPGroups) != 1 || tm.LDAPGroups[0] != "CN=Ops,OU=G,DC=corp" ||
		strings.Join(tm.OIDCGroups, " ") != "entra:abc github:acme/ops" {
		t.Fatalf("create with groups: %d %s", code, raw)
	}
	for name, b := range map[string]map[string]any{
		"not a DN": {"name": "x1", "ldap_groups": []string{"ops"}},
		"no slug":  {"name": "x2", "oidc_groups": []string{"abc"}},
		"bad slug": {"name": "x3", "oidc_groups": []string{"En tra:abc"}},
		"no value": {"name": "x4", "oidc_groups": []string{"entra:"}},
		"newline":  {"name": "x5", "oidc_groups": []string{"entra:a\nb"}},
	} {
		if code, raw := req(t, f.ts, "POST", "/api/v1/teams", adminTok, b); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	_, _, _ = f.mem.SetSyncedTeams(context.Background(), f.veraID, "ldap", []int64{tm.ID})
	_, raw = req(t, f.ts, "GET", fmt.Sprintf("/api/v1/teams/%d", tm.ID), adminTok, nil)
	mustJSON(t, raw, &tm)
	if len(tm.Synced) != 1 || tm.Synced[0].UserID != f.veraID || tm.Synced[0].Source != "ldap" {
		t.Errorf("synced_members = %s", raw)
	}
	// PUT keeps what it accepts; members stays hand-added only.
	code, raw = req(t, f.ts, "PUT", fmt.Sprintf("/api/v1/teams/%d", tm.ID), adminTok,
		map[string]any{"name": "dir", "ldap_groups": []string{"CN=Ops,OU=G,DC=corp"}, "oidc_groups": []string{}})
	if code != http.StatusOK || !strings.Contains(string(raw), `"oidc_groups":[]`) || !strings.Contains(string(raw), `"members":[]`) {
		t.Errorf("put: %d %s", code, raw)
	}

	ac := browserLogin(t, f.ts, adminTok)
	resp, _ := postForm(t, ac, f.ts, fmt.Sprintf("/teams/%d", tm.ID), url.Values{"name": {"dir"},
		"ldap_groups": {"CN=Ops,OU=G,DC=corp\r\nCN=SRE,OU=G,DC=corp"}, "oidc_groups": {"github:acme/sre"}})
	resp.Body.Close()
	got, _, _ := f.mem.TeamByID(context.Background(), tm.ID)
	if len(got.LDAPGroups) != 2 || strings.Join(got.OIDCGroups, "") != "github:acme/sre" {
		t.Errorf("form groups = %+v %+v (a DN's commas must not split it)", got.LDAPGroups, got.OIDCGroups)
	}
	if _, page := getBody(t, ac, f.ts.URL+fmt.Sprintf("/teams/%d", tm.ID)); !strings.Contains(page, "vera@test.example (ldap)") {
		t.Error("synced member not shown on the team page")
	}
}

// mine=1 (spec §5.7): a global reviewer narrows triage to repos where they
// hold any grant, watcher included; the box is offered only to them.
func TestScope_MineFilter(t *testing.T) {
	f := newScope(t)
	ctx := context.Background()
	raeID := int64(0)
	users, _ := f.mem.ListUsers(ctx)
	for _, u := range users {
		if u.Email == "rae@test.example" {
			raeID = u.UserID
		}
	}
	w, _ := f.mem.CreateTeam(ctx, access.Team{Name: "rae-watch", Members: []int64{raeID}})
	_, _ = f.mem.CreateRepoRule(ctx, access.Rule{TeamID: w.ID, Pattern: "github.com/kubernetes/kubernetes", Role: access.RoleWatcher})
	has := func(raw []byte, repo int64) bool {
		return strings.Contains(string(raw), fmt.Sprintf(`"repo_id":%d`, repo))
	}
	_, raw := req(t, f.ts, "GET", "/api/v1/triage", f.rae, nil)
	if !has(raw, f.k8s) || !has(raw, f.golang) {
		t.Fatalf("unfiltered: %s", raw)
	}
	_, raw = req(t, f.ts, "GET", "/api/v1/triage?mine=1", f.rae, nil)
	if !has(raw, f.k8s) || has(raw, f.golang) || !strings.Contains(string(raw), `"mine":true`) {
		t.Errorf("mine=1: %s", raw)
	}
	rc := browserLogin(t, f.ts, f.rae)
	if _, page := getBody(t, rc, f.ts.URL+"/triage"); !strings.Contains(page, `name="mine"`) {
		t.Error("no mine box for a global reviewer")
	}
	vc := browserLogin(t, f.ts, f.vera)
	if _, page := getBody(t, vc, f.ts.URL+"/triage"); strings.Contains(page, `name="mine"`) {
		t.Error("mine box offered to someone who only sees their repos anyway")
	}
}

// The webhook team filter is a writable, validated field (spec §5.7).
func TestAPI_WebhookTeams(t *testing.T) {
	f := newScope(t)
	body := map[string]any{"name": "plat", "format": "ntfy", "url": "https://ntfy.example", "target": "plat",
		"events": []string{"quarantine"}, "teams": []int64{f.platform, f.platform}}
	code, raw := req(t, f.ts, "POST", "/api/v1/webhooks", adminTok, body)
	if code != http.StatusCreated || !strings.Contains(string(raw), fmt.Sprintf(`"teams":[%d]`, f.platform)) {
		t.Fatalf("create: %d %s", code, raw)
	}
	body["name"], body["teams"] = "ghost", []int64{9999}
	if code, raw := req(t, f.ts, "POST", "/api/v1/webhooks", adminTok, body); code != http.StatusBadRequest || !strings.Contains(string(raw), "no team 9999") {
		t.Errorf("unknown team: %d %s", code, raw)
	}
	body["name"], body["teams"] = "every", nil
	if code, raw := req(t, f.ts, "POST", "/api/v1/webhooks", adminTok, body); code != http.StatusCreated || !strings.Contains(string(raw), `"teams":[]`) {
		t.Errorf("no filter: %d %s", code, raw)
	}
	ac := browserLogin(t, f.ts, adminTok)
	if _, page := getBody(t, ac, f.ts.URL+"/webhooks"); !strings.Contains(page, `name="team" value="`) {
		t.Error("no team boxes on the webhook form")
	}
}
