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

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
	"codeberg.org/qwc/tulli/internal/web"
)

type fakeModelAPI struct{ reply string }

// fakeSummary is the fake model's answer to a batch summary.
const fakeSummary = `{"summary":"All test fixtures\nwith placeholder values.","suggested_reason":"test fixtures",
 "look_singly":[{"item":2,"why":"a code path"}]}`

func (f fakeModelAPI) Complete(_ context.Context, _, _ string, schema aireview.Schema) (string, error) {
	if schema.Name == "summary" {
		return fakeSummary, nil
	}
	return f.reply, nil
}

func newAIAPI(t *testing.T) (*httptest.Server, *store.Mem, *aireview.Worker, *syncBuf) {
	t.Helper()
	return newAIAPIReply(t, `{"suggestion":"likely_false_positive","confidence":0.93,"rationale":"a sample"}`)
}

// newAIAPIReply is newAIAPI with the model's reply given.
func newAIAPIReply(t *testing.T, reply string) (*httptest.Server, *store.Mem, *aireview.Worker, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	w := aireview.NewWorker(mem, mem, nil, log).WithClientFactory(
		func(aireview.Reviewer, string, *http.Client) (aireview.Client, error) {
			return fakeModelAPI{reply}, nil
		}).WithAutoWaive(mem)
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).WithAIReview(mem, w).WithAIAutoWaive(mem)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, w, buf
}

var localReviewer = map[string]any{
	"name": "local", "provider": "openai", "model": "llama3.1:8b", "base_url": "http://ollama:11434/v1/",
}

type reviewerJSON struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	BaseURL       string `json:"base_url"`
	SecretRef     string `json:"secret_ref"`
	Prompt        string `json:"prompt"`
	PromptVersion string `json:"prompt_version"`
	DailyBudget   int    `json:"daily_budget"`
	Enabled       bool   `json:"enabled"`
}

// Full CRUD with stable IDs (IaC guardrail, #50), plus the one-enabled rule.
func TestAPI_AIReviewersCRUD(t *testing.T) {
	ts, _, _, buf := newAIAPI(t)
	code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, localReviewer)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var r reviewerJSON
	mustJSON(t, body, &r)
	if r.ID == 0 || r.BaseURL != "http://ollama:11434/v1" || r.DailyBudget != aireview.DefaultDailyBudget ||
		r.PromptVersion != aireview.BuiltinPromptVersion || r.Enabled {
		t.Fatalf("created = %+v", r)
	}
	path := fmt.Sprintf("/api/v1/ai-reviewers/%d", r.ID)
	if code, body := req(t, ts, "GET", path, adminTok, nil); code != http.StatusOK || !strings.Contains(string(body), `"llama3.1:8b"`) {
		t.Errorf("get: %d %s", code, body)
	}
	upd := map[string]any{"name": "local", "provider": "openai", "model": "qwen3:14b", "base_url": "http://ollama:11434/v1",
		"prompt": "Judge strictly.", "daily_budget": 50, "enabled": true}
	code, body = req(t, ts, "PUT", path, adminTok, upd)
	mustJSON(t, body, &r)
	if code != http.StatusOK || r.Model != "qwen3:14b" || !r.Enabled || r.DailyBudget != 50 || !strings.HasPrefix(r.PromptVersion, "custom:") {
		t.Errorf("put: %d %+v", code, r)
	}
	// A second enabled reviewer: 409.
	claude := map[string]any{"name": "claude", "provider": "anthropic", "secret_ref": "env:TULLI_AI_SECRET_CLAUDE", "enabled": true}
	if code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, claude); code != http.StatusConflict {
		t.Errorf("second enabled: %d %s", code, body)
	}
	claude["enabled"] = false
	code, body = req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, claude)
	var c reviewerJSON
	mustJSON(t, body, &c)
	if code != http.StatusCreated || c.Model != aireview.DefaultAnthropicModel {
		t.Errorf("claude: %d %+v", code, c)
	}
	// Validation errors are 400.
	for _, bad := range []map[string]any{
		{"name": "x", "provider": "anthropic"},
		{"name": "x", "provider": "openai", "model": "m"},
		{"name": "x", "provider": "anthropic", "secret_ref": "env:ANTHROPIC_API_KEY"},
	} {
		if code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d %s", bad, code, body)
		}
	}
	if code, body := req(t, ts, "GET", "/api/v1/ai-reviewers", adminTok, nil); code != http.StatusOK || strings.Count(string(body), `"id"`) != 2 {
		t.Errorf("list: %d %s", code, body)
	}
	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete: %d", code)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("get after delete: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete again: %d", code)
	}
	for _, action := range []string{"ai-reviewer-create", "ai-reviewer-update", "ai-reviewer-delete"} {
		if !strings.Contains(buf.String(), `"event.action":"`+action+`"`) {
			t.Errorf("no audit record %s", action)
		}
	}
}

func TestAPI_AIReviewersAdminOnly(t *testing.T) {
	ts, _, _, _ := newAIAPI(t)
	_, revTok := mkUser(t, ts, "rita", "reviewer", "human")
	for _, m := range []string{"GET", "POST"} {
		if code, _ := req(t, ts, m, "/api/v1/ai-reviewers", revTok, localReviewer); code != http.StatusForbidden {
			t.Errorf("%s by a reviewer: %d", m, code)
		}
	}
}

func TestAPI_AIReviewerTest(t *testing.T) {
	ts, mem, _, _ := newAIAPI(t)
	code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, localReviewer)
	var r reviewerJSON
	mustJSON(t, body, &r)
	code, body = req(t, ts, "POST", fmt.Sprintf("/api/v1/ai-reviewers/%d/test", r.ID), adminTok, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"suggestion":"likely_false_positive"`) ||
		!strings.Contains(string(body), `"sample"`) {
		t.Errorf("test: %d %s", code, body)
	}
	if rs, _ := mem.ListAIReviews(context.Background(), 1); len(rs) != 0 {
		t.Errorf("test stored reviews: %+v", rs)
	}
}

// A person asks for a review; the result is listed; nothing else changes.
func TestAPI_AIReviewRequestAndList(t *testing.T) {
	ts, mem, w, buf := newAIAPI(t)
	ctx := context.Background()
	_, revTok := mkUser(t, ts, "rita", "reviewer", "human")
	_, viewTok := mkUser(t, ts, "vic", "viewer", "human")
	repo, _ := mem.UpsertRepo(ctx, "https://example.org/r.git", "/m/r.git")
	leak := "0123456789abcdef0123456789abcdef"
	_ = mem.InsertFinding(ctx, 1, repo, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh,
		RuleID: "github-pat", FilePath: "a.go", Commit: "c1", Fingerprint: "fp", LeakID: leak})
	path := fmt.Sprintf("/api/v1/repos/%d/ai-reviews", repo)

	// No enabled reviewer: 409.
	if code, body := req(t, ts, "POST", path, revTok, map[string]string{"leak_id": leak}); code != http.StatusConflict {
		t.Errorf("without reviewer: %d %s", code, body)
	}
	on := map[string]any{}
	for k, v := range localReviewer {
		on[k] = v
	}
	on["enabled"] = true
	if code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, on); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, _ := req(t, ts, "POST", path, viewTok, map[string]string{"leak_id": leak}); code != http.StatusForbidden {
		t.Errorf("viewer request: %d", code)
	}
	if code, body := req(t, ts, "POST", path, revTok, map[string]string{"leak_id": "ffffffffffffffffffffffffffffffff"}); code != http.StatusNotFound {
		t.Errorf("unknown leak: %d %s", code, body)
	}
	if code, body := req(t, ts, "POST", path, revTok, map[string]string{"leak_id": leak}); code != http.StatusAccepted {
		t.Fatalf("request: %d %s", code, body)
	}
	w.RunOnce(ctx)
	code, body := req(t, ts, "GET", path, viewTok, nil)
	var got []map[string]any
	_ = json.Unmarshal(items(t, body), &got)
	if code != http.StatusOK || len(got) != 1 || got[0]["key"] != "leak:"+leak || got[0]["suggestion"] != "likely_false_positive" ||
		got[0]["confidence"] != 0.93 || got[0]["reviewer"] != "ai:openai/llama3.1:8b" || got[0]["state"] != "done" {
		t.Errorf("list: %d %s", code, body)
	}
	ov, _ := mem.OverridesForRepo(ctx, repo)
	acks, _ := mem.ListAcks(ctx, repo)
	if len(ov) != 0 || len(acks) != 0 {
		t.Errorf("a suggestion wrote overrides %v or acks %v", ov, acks)
	}
	if !strings.Contains(buf.String(), `"event.action":"ai-review-request"`) {
		t.Error("no audit record for the request")
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos/999/ai-reviews", viewTok, nil); code != http.StatusNotFound {
		t.Errorf("unknown repo: %d", code)
	}
}

func TestAPI_AIReviewOff(t *testing.T) {
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	ts := httptest.NewServer(web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).Handler())
	defer ts.Close()
	if code, _ := req(t, ts, "GET", "/api/v1/ai-reviewers", adminTok, nil); code != http.StatusServiceUnavailable {
		t.Errorf("off: %d", code)
	}
}

// The suggestion shows on the group in the API, the page and /triage, the
// ai= filter selects by it, and the page's button queues a fresh review.
// The rationale is model output about untrusted content: it is escaped.
func TestUI_AIReviewBadgeFilterAndButton(t *testing.T) {
	ts, mem, w, _ := newAIAPIReply(t, `{"suggestion":"likely_false_positive","confidence":0.93,"rationale":"<script>alert(1)</script> a test key"}`)
	ctx := context.Background()
	repo, _ := mem.UpsertRepo(ctx, "https://example.org/r.git", "/m/r.git")
	reviewed, other := "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	for i, leak := range []string{reviewed, other} {
		_ = mem.InsertFinding(ctx, 1, repo, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh,
			RuleID: "github-pat", FilePath: fmt.Sprintf("f%d.go", i), Commit: "c1", Fingerprint: "fp" + leak[:4], LeakID: leak})
	}
	on := map[string]any{"enabled": true}
	for k, v := range localReviewer {
		on[k] = v
	}
	if code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, on); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, body := req(t, ts, "POST", fmt.Sprintf("/api/v1/repos/%d/ai-reviews", repo), adminTok, map[string]string{"leak_id": reviewed}); code != http.StatusAccepted {
		t.Fatalf("request: %d %s", code, body)
	}
	w.RunOnce(ctx)

	// API: the group carries ai_review; the other has none.
	_, body := req(t, ts, "GET", fmt.Sprintf("/api/v1/repos/%d", repo), adminTok, nil)
	var detail struct {
		Groups []struct {
			LeakID string `json:"leak_id"`
			AI     *struct {
				Suggestion string  `json:"suggestion"`
				Confidence float64 `json:"confidence"`
			} `json:"ai_review"`
		} `json:"finding_groups"`
	}
	_ = json.Unmarshal(body, &detail)
	seen := 0
	for _, g := range detail.Groups {
		switch {
		case g.LeakID == reviewed && g.AI != nil && g.AI.Suggestion == "likely_false_positive" && g.AI.Confidence == 0.93:
			seen++
		case g.LeakID == other && g.AI == nil:
			seen++
		}
	}
	if seen != 2 {
		t.Errorf("ai_review on groups: %s", body)
	}

	// The ai= filter.
	for q, want := range map[string]string{"likely_false_positive": reviewed, "none": other} {
		_, body := req(t, ts, "GET", "/api/v1/triage?ai="+q, adminTok, nil)
		var res struct {
			Repos []struct {
				Secrets []struct {
					LeakID string `json:"leak_id"`
				} `json:"secrets"`
			} `json:"items"`
		}
		_ = json.Unmarshal(body, &res)
		if len(res.Repos) != 1 || len(res.Repos[0].Secrets) != 1 || res.Repos[0].Secrets[0].LeakID != want {
			t.Errorf("ai=%s: %s", q, body)
		}
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?ai=likely_real", adminTok, nil); strings.Contains(string(body), reviewed) || strings.Contains(string(body), other) {
		t.Errorf("ai=likely_real matched: %s", body)
	}

	// The pages: badge with confidence, escaped rationale, buttons.
	c := browserLogin(t, ts, adminTok)
	for _, page := range []string{fmt.Sprintf("/repos/%d", repo), "/triage"} {
		code, html := getBody(t, c, ts.URL+page)
		if code != http.StatusOK || !strings.Contains(html, "AI: likely false positive 93%") ||
			!strings.Contains(html, "Ask AI again") || !strings.Contains(html, ">Ask AI<") {
			t.Errorf("%s: badge or buttons missing (%d)", page, code)
		}
		if strings.Contains(html, "<script>alert(1)") || !strings.Contains(html, "&lt;script&gt;alert(1)") {
			t.Errorf("%s: rationale not escaped", page)
		}
	}
	resp, err := postForm(t, c, ts, fmt.Sprintf("/repos/%d/ai-reviews", repo), url.Values{"leak_id": {other}, "return": {"/triage"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/triage" {
		t.Errorf("button: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	rs, _ := mem.ListAIReviews(ctx, repo)
	if len(rs) != 2 {
		t.Errorf("button queued nothing: %+v", rs)
	}
	if _, html := getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d", repo)); !strings.Contains(html, "AI review queued") {
		t.Error("queued review not shown")
	}
}

// Without an enabled reviewer, no button is offered.
func TestUI_AIReviewNoButtonWithoutReviewer(t *testing.T) {
	ts, mem, _, _ := newAIAPI(t)
	ctx := context.Background()
	repo, _ := mem.UpsertRepo(ctx, "https://example.org/r.git", "/m/r.git")
	_ = mem.InsertFinding(ctx, 1, repo, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityHigh,
		RuleID: "github-pat", FilePath: "a.go", Commit: "c1", Fingerprint: "fp", LeakID: "0123456789abcdef0123456789abcdef"})
	c := browserLogin(t, ts, adminTok)
	for _, page := range []string{fmt.Sprintf("/repos/%d", repo), "/triage"} {
		if _, html := getBody(t, c, ts.URL+page); strings.Contains(html, "Ask AI") {
			t.Errorf("%s offers Ask AI without an enabled reviewer", page)
		}
	}
}

// The admin pages: create, edit, test, delete; admins only.
func TestUI_AIReviewerPages(t *testing.T) {
	ts, mem, _, buf := newAIAPI(t)
	ctx := context.Background()
	_, revTok := mkUser(t, ts, "rita", "reviewer", "human")
	if code, _ := getBody(t, browserLogin(t, ts, revTok), ts.URL+"/ai-reviewers"); code != http.StatusForbidden {
		t.Errorf("reviewer sees /ai-reviewers: %d", code)
	}
	c := browserLogin(t, ts, adminTok)
	if code, html := getBody(t, c, ts.URL+"/ai-reviewers"); code != http.StatusOK || !strings.Contains(html, "No AI reviewer yet") {
		t.Fatalf("GET /ai-reviewers: %d", code)
	}
	form := url.Values{"name": {"local"}, "provider": {"openai"}, "model": {"llama3.1:8b"},
		"base_url": {"http://ollama:11434/v1"}, "daily_budget": {"50"}, "enabled": {"on"}}
	// A bad form shows the error and keeps the values.
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Del("base_url")
	resp, err := postForm(t, c, ts, "/ai-reviewers", bad)
	if err != nil {
		t.Fatal(err)
	}
	page := readAll(resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, "llama3.1:8b") {
		t.Errorf("bad create: %d", resp.StatusCode)
	}
	resp, err = postForm(t, c, ts, "/ai-reviewers", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	list, _ := mem.ListAIReviewers(ctx)
	if resp.StatusCode != http.StatusSeeOther || len(list) != 1 || loc != fmt.Sprintf("/ai-reviewers/%d", list[0].ID) ||
		!list[0].Enabled || list[0].DailyBudget != 50 {
		t.Fatalf("create: %d %s %+v", resp.StatusCode, loc, list)
	}
	form.Set("model", "qwen3:14b")
	form.Del("enabled")
	resp, err = postForm(t, c, ts, loc, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rv, _, _ := mem.AIReviewerByID(ctx, list[0].ID); rv.Model != "qwen3:14b" || rv.Enabled {
		t.Errorf("update: %+v", rv)
	}
	resp, err = postForm(t, c, ts, loc+"/test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if page := readAll(resp); resp.StatusCode != http.StatusOK || !strings.Contains(page, "likely_false_positive") {
		t.Errorf("test: %d", resp.StatusCode)
	}
	resp, err = postForm(t, c, ts, loc+"/delete", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if list, _ := mem.ListAIReviewers(ctx); len(list) != 0 {
		t.Errorf("delete left %+v", list)
	}
	for _, a := range []string{"ai-reviewer-create", "ai-reviewer-update", "ai-reviewer-test", "ai-reviewer-delete"} {
		if !strings.Contains(buf.String(), `"event.action":"`+a+`"`) {
			t.Errorf("no audit record %s", a)
		}
	}
}
