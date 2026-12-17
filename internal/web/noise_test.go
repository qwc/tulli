package web_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/verdict"
)

// #57 in the web UI: a placeholder (LOW) is listed on the repo page but kept
// out of the triage queue; a MEDIUM secret in docs is in the queue and hides
// no ref until a reviewer confirms it; the badges say which is which.
func TestNoise_TriageAndRepoPage(t *testing.T) {
	ctx := context.Background()
	ts, mem := newAPI(t)
	id, _ := mem.UpsertRepo(ctx, "https://github.com/acme/noisy.git", "/m/noisy.git")
	scanID, _ := mem.InsertScan(ctx, id, "gitleaks", "RANGE", "")
	const leakDocs, leakPh = "000000000000000000000000000000d0", "000000000000000000000000000000e0"
	for _, f := range []verdict.Finding{
		{Scanner: "gitleaks", Severity: "MEDIUM", Noise: "path:docs", RuleID: "aws-access-token", FilePath: "docs/setup.md",
			Commit: "c1", Fingerprint: "fp-docs", LeakID: leakDocs},
		{Scanner: "gitleaks", Severity: "LOW", Noise: "placeholder:your", RuleID: "github-pat", FilePath: "README.md",
			Commit: "c1", Fingerprint: "fp-ph", LeakID: leakPh},
	} {
		if err := mem.InsertFinding(ctx, scanID, id, "refs/heads/main", f); err != nil {
			t.Fatal(err)
		}
	}
	if err := verdict.RecomputeRepo(ctx, mem, id); err != nil {
		t.Fatal(err)
	}

	var tj triageJSON
	code, body := req(t, ts, "GET", "/api/v1/triage", adminTok, nil)
	mustJSON(t, body, &tj)
	if code != http.StatusOK || len(tj.Repos) != 1 || len(tj.Repos[0].Secrets) != 1 || tj.Repos[0].Secrets[0].LeakID != leakDocs {
		t.Fatalf("triage = %d %s, want only the docs secret", code, body)
	}
	if v, _ := mem.ResolveVerdict(ctx, id); len(v.HiddenRefs) != 0 {
		t.Fatalf("unconfirmed MEDIUM hides %v", v.HiddenRefs)
	}

	c := browserLogin(t, ts, adminTok)
	_, page := getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d", id))
	if !strings.Contains(page, "placeholder: your") || !strings.Contains(page, "docs: triage only") {
		t.Error("repo page lacks the noise badges")
	}
	if strings.Contains(page, "likely example") {
		t.Error("a downgraded finding is called 'likely example', which says it still blocks")
	}

	// Confirming the docs secret takes it out of the queue and makes it block.
	if code, body := req(t, ts, "POST", fmt.Sprintf("/api/v1/repos/%d/acks", id), adminTok,
		map[string]any{"leak_id": leakDocs, "reason": "a real key, rotate it"}); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("confirm = %d %s", code, body)
	}
	if err := verdict.RecomputeRepo(ctx, mem, id); err != nil { // the reconcile sweep does this
		t.Fatal(err)
	}
	if v, _ := mem.ResolveVerdict(ctx, id); len(v.HiddenRefs) != 1 {
		t.Errorf("confirmed MEDIUM hides %v, want refs/heads/main", v.HiddenRefs)
	}
	_, body = req(t, ts, "GET", "/api/v1/triage", adminTok, nil)
	tj = triageJSON{}
	mustJSON(t, body, &tj)
	if len(tj.Repos) != 0 {
		t.Errorf("triage after confirming = %s", body)
	}
	_, page = getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d", id))
	if !strings.Contains(page, "1 open finding") {
		t.Error("hidden ref does not count the confirmed secret")
	}
}

// One secret in docs (MEDIUM) and in code (HIGH), docs scanned first: the
// group is HIGH, blocks, and carries no "triage only" badge.
func TestNoise_WorstOccurrenceWins(t *testing.T) {
	ctx := context.Background()
	ts, mem := newAPI(t)
	id, _ := mem.UpsertRepo(ctx, "https://github.com/acme/mixed.git", "/m/mixed.git")
	scanID, _ := mem.InsertScan(ctx, id, "gitleaks", "RANGE", "")
	const leak = "000000000000000000000000000000f0"
	for _, f := range []verdict.Finding{
		{Scanner: "gitleaks", Severity: "MEDIUM", Noise: "path:docs", RuleID: "aws-access-token", FilePath: "docs/a.md",
			Commit: "c1", Fingerprint: "fp-a", LeakID: leak},
		{Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws-access-token", FilePath: "src/a.go",
			Commit: "c2", Fingerprint: "fp-b", LeakID: leak},
	} {
		if err := mem.InsertFinding(ctx, scanID, id, "refs/heads/main", f); err != nil {
			t.Fatal(err)
		}
	}
	verdict.RecomputeRepo(ctx, mem, id)
	c := browserLogin(t, ts, adminTok)
	_, page := getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d", id))
	if strings.Contains(page, "triage only") {
		t.Error("a secret that is also in code is badged 'triage only'")
	}
	if !strings.Contains(page, "1 open finding") {
		t.Error("the hidden ref does not count it")
	}
}
