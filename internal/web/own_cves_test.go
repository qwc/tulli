package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
)

// seedOwnCVEs: an own-CVE check of v1.9.1 and v1.9.0 (the branch has no
// version), with an advisory on v1.9.0 and one left over on v1.8.0, a tag
// that has since left the newest own_cve_tags (§8.10).
func seedOwnCVEs(t *testing.T, mem *store.Mem) int64 {
	t.Helper()
	ctx := context.Background()
	repo, _ := mem.UpsertRepo(ctx, "https://github.com/gin-gonic/gin.git", "/m/gin.git")
	scanID, _ := mem.InsertTreeScan(ctx, repo, core.OwnCVEScanner, "refs/heads/master", "tip")
	add := func(ref, tip, purl, cve string) {
		vuln, _ := mem.UpsertVulnerability(ctx, "ghsa", cve, nil, "CVE", "HIGH", "", cve)
		comp, _ := mem.UpsertComponent(ctx, repo, ref, tip, purl, core.ScopeOwn, scanID)
		match, _ := mem.UpsertVulnMatch(ctx, comp, vuln, scanID, core.OwnCVEScanner, "HIGH", "1.9.1")
		if _, err := mem.OpenTriage(ctx, repo, ref, match); err != nil {
			t.Fatal(err)
		}
	}
	add("refs/tags/v1.9.0", "c190", "pkg:golang/github.com/gin-gonic/gin@v1.9.0", "GHSA-CURRENT")
	add("refs/tags/v1.8.0", "c180", "pkg:golang/github.com/gin-gonic/gin@v1.8.0", "GHSA-STALE")
	if err := mem.ReplaceOwnCVEChecks(ctx, repo, []core.OwnCheck{
		{Ref: "refs/heads/master", Tip: "tip", Manifest: "go.mod", Note: "no version: go.mod carries none, so the newest tag stands for this branch"},
		{Ref: "refs/tags/v1.9.1", Tip: "c191", Manifest: "go.mod", PURL: "pkg:golang/github.com/gin-gonic/gin@v1.9.1", VersionFrom: "tag"},
		{Ref: "refs/tags/v1.9.0", Tip: "c190", Manifest: "go.mod", PURL: "pkg:golang/github.com/gin-gonic/gin@v1.9.0", VersionFrom: "tag"},
	}); err != nil {
		t.Fatal(err)
	}
	return repo
}

// Own CVEs show only for the refs the last check looked at: the page, the
// API and the triage queue all drop the tag that left the window.
func TestOwnCVEs_WindowAndChecks(t *testing.T) {
	ts, mem := newFullAPI(t)
	repo := seedOwnCVEs(t, mem)

	// API: the checks, and only the current advisory.
	code, body := req(t, ts, "GET", "/api/v1/repos/"+itoa(repo), adminTok, nil)
	if code != http.StatusOK {
		t.Fatalf("GET repo = %d %s", code, body)
	}
	var d struct {
		Vulns []struct {
			SourceID string `json:"source_id"`
		} `json:"vulnerabilities"`
		Checks []struct {
			Ref, PURL, Note string
			VersionFrom     string `json:"version_from"`
		} `json:"own_cve_checks"`
	}
	mustJSON(t, body, &d)
	if len(d.Vulns) != 1 || d.Vulns[0].SourceID != "GHSA-CURRENT" {
		t.Errorf("vulnerabilities = %+v, want only GHSA-CURRENT", d.Vulns)
	}
	if len(d.Checks) != 3 || d.Checks[0].Ref != "refs/heads/master" || d.Checks[0].Note == "" ||
		d.Checks[2].VersionFrom != "tag" {
		t.Errorf("own_cve_checks = %+v", d.Checks)
	}

	// The queue: the stale tag's pending item is not listed.
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	code, body = req(t, ts, "GET", "/api/v1/triage?kind=cve", rev, nil)
	if code != http.StatusOK {
		t.Fatalf("triage = %d", code)
	}
	if !strings.Contains(string(body), "GHSA-CURRENT") || strings.Contains(string(body), "GHSA-STALE") {
		t.Errorf("triage queue:\n%s", body)
	}

	// The page: the checked refs with their reasons, and the current advisory.
	c := browserLogin(t, ts, adminTok)
	code, page := getBody(t, c, ts.URL+"/repos/"+itoa(repo))
	if code != http.StatusOK {
		t.Fatalf("repo page = %d", code)
	}
	own := section(t, page, "own-cves")
	for _, want := range []string{"refs/tags/v1.9.1", "version from the tag", "not checked: no version", "GHSA-CURRENT"} {
		if !strings.Contains(own, want) {
			t.Errorf("own section lacks %q", want)
		}
	}
	if strings.Contains(page, "GHSA-STALE") {
		t.Error("the page shows the advisory of a tag outside the window")
	}
}

// Before the first check the section says so; after a check without hits
// it says nothing was found. Own matches of the deep scan (a workspace
// package) are not subject to the window.
func TestOwnCVEs_SectionStates(t *testing.T) {
	ts, mem := newFullAPI(t)
	ctx := context.Background()
	repo, _ := mem.UpsertRepo(ctx, "https://github.com/acme/app.git", "/m/app.git")
	c := browserLogin(t, ts, adminTok)
	own := func() string {
		t.Helper()
		_, page := getBody(t, c, ts.URL+"/repos/"+itoa(repo))
		return section(t, page, "own-cves")
	}
	if !strings.Contains(own(), "Not checked yet") {
		t.Errorf("unchecked section:\n%s", own())
	}
	_ = mem.ReplaceOwnCVEChecks(ctx, repo, []core.OwnCheck{{Ref: "refs/heads/main", Note: "no package manifest at the root"}})
	if s := own(); !strings.Contains(s, "No advisories against this project") || !strings.Contains(s, "no package manifest at the root") {
		t.Errorf("checked section:\n%s", s)
	}

	scanID, _ := mem.InsertTreeScan(ctx, repo, "trivy", "refs/heads/main", "tip")
	vuln, _ := mem.UpsertVulnerability(ctx, "ghsa", "GHSA-WS", nil, "CVE", "HIGH", "", "workspace")
	comp, _ := mem.UpsertComponent(ctx, repo, "refs/heads/main", "tip", "pkg:npm/app-core@1.0.0", core.ScopeOwn, scanID)
	_, _ = mem.UpsertVulnMatch(ctx, comp, vuln, scanID, "trivy", "HIGH", "")
	if !strings.Contains(own(), "GHSA-WS") {
		t.Error("a workspace package's CVE from the deep scan is hidden")
	}
}
