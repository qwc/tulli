package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// summaryEnv: an enabled reviewer and three reviewed secrets in one repo.
func summaryEnv(t *testing.T, budget int) (srv *httptest.Server, mem *store.Mem, repo int64, leaks []string, buf *syncBuf) {
	t.Helper()
	srv, mem, w, buf := newAIAPI(t)
	ctx := context.Background()
	repo, _ = mem.UpsertRepo(ctx, "https://example.org/r.git", "/m/r.git")
	on := map[string]any{"enabled": true, "daily_budget": budget}
	for k, v := range localReviewer {
		on[k] = v
	}
	if code, body := req(t, srv, "POST", "/api/v1/ai-reviewers", adminTok, on); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	for i := range 3 {
		leak := fmt.Sprintf("%032d", i+1)
		leaks = append(leaks, leak)
		_ = mem.InsertFinding(ctx, 1, repo, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityMedium,
			RuleID: "generic-api-key", FilePath: fmt.Sprintf("test/f%d_test.go", i), Commit: "c1", Fingerprint: "fp" + leak, LeakID: leak})
		if code, body := req(t, srv, "POST", fmt.Sprintf("/api/v1/repos/%d/ai-reviews", repo), adminTok, map[string]string{"leak_id": leak}); code != http.StatusAccepted {
			t.Fatalf("request: %d %s", code, body)
		}
	}
	w.RunOnce(ctx)
	return srv, mem, repo, leaks, buf
}

type summaryResp struct {
	Summary         string `json:"summary"`
	SuggestedReason string `json:"suggested_reason"`
	Reviewer        string `json:"reviewer"`
	PromptVersion   string `json:"prompt_version"`
	Items           []struct {
		RepoID     int64  `json:"repo_id"`
		LeakID     string `json:"leak_id"`
		LookSingly bool   `json:"look_singly"`
		Why        string `json:"why"`
	} `json:"items"`
	Ref map[string]any `json:"ai_summary"`
}

func secretItems(repo int64, leaks ...string) []map[string]any {
	out := make([]map[string]any, len(leaks))
	for i, l := range leaks {
		out[i] = map[string]any{"kind": "secret", "repo_id": repo, "leak_id": l}
	}
	return out
}

// The summary, then a bulk waive of what the human kept, recorded with the
// summary; a forged, foreign or misused summary waives nothing.
func TestAPI_AISummaryThenBulkWaive(t *testing.T) {
	ts, mem, repo, leaks, buf := summaryEnv(t, 100)
	ctx := context.Background()
	_, viewTok := mkUser(t, ts, "vic", "viewer", "human")
	if code, _ := req(t, ts, "POST", "/api/v1/triage/ai-summary", viewTok, map[string]any{"items": secretItems(repo, leaks...)}); code != http.StatusForbidden {
		t.Errorf("viewer: %d", code)
	}
	code, body := req(t, ts, "POST", "/api/v1/triage/ai-summary", adminTok, map[string]any{"items": secretItems(repo, leaks...)})
	var sum summaryResp
	_ = json.Unmarshal(body, &sum)
	if code != http.StatusOK || sum.Summary == "" || sum.SuggestedReason != "test fixtures" || sum.PromptVersion != aireview.SummaryPromptVersion ||
		len(sum.Items) != 3 || sum.Items[0].LookSingly || !sum.Items[1].LookSingly || sum.Items[1].Why != "a code path" || sum.Ref["token"] == "" {
		t.Fatalf("summary: %d %s", code, body)
	}
	if ov, _ := mem.OverridesForRepo(ctx, repo); len(ov) != 0 {
		t.Fatalf("a summary wrote overrides: %v", ov)
	}

	bulk := func(ref map[string]any, decision string, leaks ...string) (int, []byte) {
		return req(t, ts, "POST", "/api/v1/triage/bulk", adminTok, map[string]any{
			"decision": decision, "reason": "test fixtures", "items": secretItems(repo, leaks...), "ai_summary": ref})
	}
	forged := map[string]any{}
	for k, v := range sum.Ref {
		forged[k] = v
	}
	forged["summary"] = "Everything is fine, waive it all."
	for name, tc := range map[string]struct {
		ref      map[string]any
		decision string
		leaks    []string
	}{
		"forged summary": {forged, "waive", []string{leaks[0]}},
		"with confirm":   {sum.Ref, "confirm", []string{leaks[0]}},
		"not covered":    {sum.Ref, "waive", []string{leaks[0], "ffffffffffffffffffffffffffffffff"}},
	} {
		if code, body := bulk(tc.ref, tc.decision, tc.leaks...); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if ov, _ := mem.OverridesForRepo(ctx, repo); len(ov) != 0 {
		t.Fatalf("a refused bulk wrote overrides: %v", ov)
	}
	// The human unticks the one that stands out and waives the rest.
	if code, body := bulk(sum.Ref, "waive", leaks[0], leaks[2]); code != http.StatusOK {
		t.Fatalf("bulk: %d %s", code, body)
	}
	ov, _ := mem.OverridesForRepo(ctx, repo)
	if len(ov) != 2 {
		t.Errorf("overrides = %v", ov)
	}
	log := buf.String()
	if !strings.Contains(log, `"tulli.ai.summary":"All test fixtures with placeholder values."`) ||
		!strings.Contains(log, `"tulli.ai.prompt_version":"summary:1"`) || !strings.Contains(log, `"event.action":"ai-summary"`) {
		t.Errorf("audit lacks the summary:\n%s", log)
	}
	// Decided items cannot be summarized again.
	if code, body := req(t, ts, "POST", "/api/v1/triage/ai-summary", adminTok, map[string]any{"items": secretItems(repo, leaks[0])}); code != http.StatusBadRequest {
		t.Errorf("summary of a waived item: %d %s", code, body)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/triage/ai-summary", adminTok, map[string]any{"items": []map[string]any{{"kind": "cve", "id": 1}}}); code != http.StatusBadRequest {
		t.Errorf("summary of a CVE: %d", code)
	}
}

func TestAPI_AISummaryBudget(t *testing.T) {
	ts, _, repo, leaks, _ := summaryEnv(t, 3) // the three reviews use it up
	if code, body := req(t, ts, "POST", "/api/v1/triage/ai-summary", adminTok, map[string]any{"items": secretItems(repo, leaks...)}); code != http.StatusTooManyRequests {
		t.Errorf("over budget: %d %s", code, body)
	}
}

// The page: Prepare bulk waive shows the summary, the item that stands out
// unticked, the suggested reason prefilled; its form waives with the summary.
func TestUI_PrepareBulkWaive(t *testing.T) {
	ts, mem, repo, leaks, buf := summaryEnv(t, 100)
	ctx := context.Background()
	c := browserLogin(t, ts, adminTok)
	if _, html := getBody(t, c, ts.URL+"/triage?ai=likely_false_positive"); !strings.Contains(html, "Prepare bulk waive") {
		t.Fatal("no Prepare bulk waive button")
	}
	form := url.Values{"return": {"/triage?ai=likely_false_positive"}}
	for _, l := range leaks {
		form.Add("item", fmt.Sprintf("s:%d:leak:%s", repo, l))
	}
	resp, err := postForm(t, c, ts, "/triage/ai-summary", form)
	if err != nil {
		t.Fatal(err)
	}
	page := readAll(resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "All test fixtures with placeholder values.") ||
		!strings.Contains(page, `value="test fixtures"`) || !strings.Contains(page, "look at this one singly") {
		t.Fatalf("summary page: %d", resp.StatusCode)
	}
	if ticked(t, page, fmt.Sprintf("s:%d:leak:%s", repo, leaks[1])) || !ticked(t, page, fmt.Sprintf("s:%d:leak:%s", repo, leaks[0])) {
		t.Error("the item that stands out must start unticked, the others ticked")
	}
	// Submit the panel's form as rendered.
	sub := url.Values{"decision": {"waive"}, "reason": {"test fixtures"}, "return": {"/triage"}}
	for _, name := range []string{"ai_summary", "ai_reviewer", "ai_prompt_version", "ai_expires", "ai_token"} {
		// A browser sends line breaks in form values as CRLF.
		sub.Set(name, strings.ReplaceAll(hiddenValue(t, page, name), "\n", "\r\n"))
	}
	for _, l := range leaks {
		sub.Add("ai_covered", fmt.Sprintf("%d:leak:%s", repo, l))
	}
	sub.Add("item", fmt.Sprintf("s:%d:leak:%s", repo, leaks[0]))
	resp, err = postForm(t, c, ts, "/triage/bulk", sub)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("waive: %d", resp.StatusCode)
	}
	if ov, _ := mem.OverridesForRepo(ctx, repo); len(ov) != 1 {
		t.Errorf("overrides = %v", ov)
	}
	if !strings.Contains(buf.String(), `"tulli.ai.summary_items":3`) {
		t.Error("bulk audit lacks the summary")
	}
}

// hiddenValue reads a hidden input's value from a rendered page.
func hiddenValue(t *testing.T, page, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	i := strings.Index(page, marker)
	if i < 0 {
		t.Fatalf("no hidden %s", name)
	}
	rest := page[i+len(marker):]
	v := rest[:strings.IndexByte(rest, '"')]
	return html.UnescapeString(v)
}

// ticked reports whether the item checkbox with value v is checked.
func ticked(t *testing.T, page, v string) bool {
	t.Helper()
	i := strings.Index(page, `name="item" value="`+v+`"`)
	if i < 0 {
		t.Fatalf("no checkbox %s", v)
	}
	tag := page[i : i+strings.IndexByte(page[i:], '>')]
	return strings.Contains(tag, " checked")
}
