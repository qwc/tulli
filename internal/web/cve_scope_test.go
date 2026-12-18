package web_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
)

// seedScopedCVEs: one repo with a pending CVE in each scope (§8.10).
func seedScopedCVEs(t *testing.T, mem *store.Mem) int64 {
	t.Helper()
	ctx := context.Background()
	repo, _ := mem.UpsertRepo(ctx, "https://github.com/acme/app.git", "/m/app.git")
	scanID, _ := mem.InsertTreeScan(ctx, repo, "trivy", "refs/heads/main", "tip")
	for _, c := range []struct{ purl, scope, cve string }{
		{"pkg:golang/github.com/acme/app@v1.0.0", core.ScopeOwn, "CVE-OWN"},
		{"pkg:golang/golang.org/x/net@v0.7.0", core.ScopeDirect, "CVE-DIRECT"},
		{"pkg:golang/golang.org/x/text@v0.3.0", core.ScopeIndirect, "CVE-INDIRECT"},
		{"pkg:pypi/requests@2.19.0", core.ScopeUnknown, "CVE-UNKNOWN"},
	} {
		vuln, _ := mem.UpsertVulnerability(ctx, "nvd", c.cve, nil, "CVE", "HIGH", "", c.cve)
		comp, _ := mem.UpsertComponent(ctx, repo, "refs/heads/main", "tip", c.purl, c.scope, scanID)
		match, _ := mem.UpsertVulnMatch(ctx, comp, vuln, scanID, "trivy", "HIGH", "")
		if _, err := mem.OpenTriage(ctx, repo, "refs/heads/main", match); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

func TestTriage_DependencyCVETriageSetting(t *testing.T) {
	ts, mem := newFullAPI(t)
	seedScopedCVEs(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")

	queue := func(q string) []string {
		t.Helper()
		code, body := req(t, ts, "GET", "/api/v1/triage"+q, rev, nil)
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/triage%s = %d %s", q, code, body)
		}
		var out struct {
			Items []struct {
				CVEs []struct {
					Scope      string `json:"scope"`
					InTriage   bool   `json:"in_triage"`
					Advisories []struct {
						SourceID string `json:"source_id"`
					} `json:"advisories"`
				} `json:"cves"`
			} `json:"items"`
			Counts struct{ CVEs int } `json:"counts"`
		}
		mustJSON(t, body, &out)
		var got []string
		for _, it := range out.Items {
			for _, p := range it.CVEs {
				if !p.InTriage {
					t.Errorf("queued package with scope %s says in_triage=false", p.Scope)
				}
				for _, a := range p.Advisories {
					got = append(got, a.SourceID)
				}
			}
		}
		if out.Counts.CVEs != len(got) {
			t.Errorf("counts.cves = %d, listed %d", out.Counts.CVEs, len(got))
		}
		slices.Sort(got)
		return got
	}
	set := func(v string) {
		t.Helper()
		if code, body := req(t, ts, "PUT", "/api/v1/settings/dependency_cve_triage", adminTok, map[string]any{"value": v}); code != http.StatusOK {
			t.Fatalf("PUT dependency_cve_triage=%s = %d %s", v, code, body)
		}
	}
	eq := func(got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("queue = %v, want %v", got, want)
		}
	}

	// The default is direct: unknown counts as direct, transitive stays out.
	eq(queue(""), "CVE-DIRECT", "CVE-OWN", "CVE-UNKNOWN")
	set("all")
	eq(queue(""), "CVE-DIRECT", "CVE-INDIRECT", "CVE-OWN", "CVE-UNKNOWN")
	set("off") // the project's own CVEs always reach the queue
	eq(queue(""), "CVE-OWN")
	set("direct") // and back: nothing was lost
	eq(queue(""), "CVE-DIRECT", "CVE-OWN", "CVE-UNKNOWN")

	// scope= narrows within what the setting lets through.
	eq(queue("?scope=direct"), "CVE-DIRECT")
	eq(queue("?scope=indirect"))
	set("all")
	eq(queue("?scope=indirect"), "CVE-INDIRECT")

	if code, _ := req(t, ts, "PUT", "/api/v1/settings/dependency_cve_triage", adminTok, map[string]any{"value": "some"}); code != http.StatusBadRequest {
		t.Errorf("PUT an unknown value = %d, want 400", code)
	}
}

// The repo page lists every CVE: the project's own in their section, the
// dependencies in a collapsed one, with the ones the setting keeps out of
// the queue marked (§8.10).
func TestUI_RepoPageSplitsCVEsByScope(t *testing.T) {
	ts, mem := newFullAPI(t)
	repo := seedScopedCVEs(t, mem)
	c := browserLogin(t, ts, adminTok)
	code, body := getBody(t, c, ts.URL+"/repos/"+itoa(repo))
	if code != http.StatusOK {
		t.Fatalf("repo page = %d", code)
	}
	own := section(t, body, "own-cves")
	deps := section(t, body, "dep-cves")
	if !strings.Contains(own, "CVE-OWN") || strings.Contains(own, "CVE-DIRECT") {
		t.Errorf("own section:\n%s", own)
	}
	for _, cve := range []string{"CVE-DIRECT", "CVE-INDIRECT", "CVE-UNKNOWN"} {
		if !strings.Contains(deps, cve) {
			t.Errorf("dependency section lacks %s", cve)
		}
	}
	if strings.Contains(deps, "CVE-OWN") {
		t.Error("the project's own CVE is listed as a dependency")
	}
	if strings.Contains(body, `<details class="section" id="dep-cves" open`) {
		t.Error("the dependency section should start collapsed")
	}
	// Direct before transitive, and only the transitive one is out of the queue.
	if strings.Index(deps, "golang.org/x/net") > strings.Index(deps, "golang.org/x/text") {
		t.Error("transitive dependency listed before the direct one")
	}
	if n := strings.Count(deps, "not in triage (setting)"); n != 1 {
		t.Errorf("%d packages marked out of triage, want 1 (the transitive one)", n)
	}
	if !strings.Contains(deps, "3 advisories, 2 in direct dependencies") {
		t.Errorf("dependency heading does not count direct ones:\n%s", deps)
	}
}

// section returns the <details class="section"> block with the given id.
func section(t *testing.T, body, id string) string {
	t.Helper()
	i := strings.Index(body, `<details class="section" id="`+id+`"`)
	if i < 0 {
		t.Fatalf("no section %s", id)
	}
	j := strings.Index(body[i:], "</details>\n")
	return body[i : i+j]
}
