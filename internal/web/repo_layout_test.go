package web_test

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// The repo page has a jump bar whose every link lands on a collapsible
// section, and every section links back to the top.
func TestUI_RepoPageJumpLinks(t *testing.T) {
	ts, mem := newAPI(t)
	id := seedSecrets(t, mem)
	ctx := context.Background()
	scanID, _ := mem.InsertTreeScan(ctx, id, "trivy", "refs/heads/main", "tip1")
	vulnID, _ := mem.UpsertVulnerability(ctx, "nvd", "CVE-2023-1111", nil, "CVE", "HIGH", "", "SSRF")
	compID, _ := mem.UpsertComponent(ctx, id, "refs/heads/main", "tip1", "pkg:pypi/requests@2.19.0", "direct", scanID)
	if _, err := mem.UpsertVulnMatch(ctx, compID, vulnID, scanID, "trivy", "HIGH", "2.20.0"); err != nil {
		t.Fatal(err)
	}
	c := browserLogin(t, ts, adminTok)
	code, body := getBody(t, c, ts.URL+"/repos/"+itoa(id))
	if code != 200 {
		t.Fatalf("repo page = %d", code)
	}

	nav := regexp.MustCompile(`(?s)<nav class="jump"[^>]*>(.*?)</nav>`).FindStringSubmatch(body)
	if nav == nil {
		t.Fatalf("no jump bar\n%s", body)
	}
	links := regexp.MustCompile(`href="#([a-z-]+)"`).FindAllStringSubmatch(nav[1], -1)
	got := []string{}
	for _, l := range links {
		got = append(got, l[1])
	}
	// The seed has secrets, a waiver and a vulnerability; an admin may manage.
	for _, want := range []string{"secrets", "waivers", "dep-cves", "manage"} {
		if !strings.Contains(" "+strings.Join(got, " ")+" ", " "+want+" ") {
			t.Errorf("jump bar lacks #%s: %v", want, got)
		}
	}
	if !strings.Contains(nav[1], `CVEs in dependencies <span class="count">1</span>`) {
		t.Errorf("jump bar does not count the advisory:\n%s", nav[1])
	}

	sections := regexp.MustCompile(`(?s)<details class="section" id="([a-z-]+)"[^>]*>\s*<summary>(.*?)</summary>`).FindAllStringSubmatch(body, -1)
	have := map[string]bool{}
	for _, s := range sections {
		have[s[1]] = true
		if !strings.Contains(s[2], `href="#top"`) {
			t.Errorf("section %s has no link back to the top", s[1])
		}
	}
	for _, l := range got {
		if !have[l] {
			t.Errorf("jump link #%s has no section", l)
		}
	}
	if !strings.Contains(body, `id="top"`) {
		t.Error("no #top anchor")
	}
}
