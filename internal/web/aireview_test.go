package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func (f fakeModelAPI) Complete(context.Context, string, string) (string, error) { return f.reply, nil }

func newAIAPI(t *testing.T) (*httptest.Server, *store.Mem, *aireview.Worker, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	w := aireview.NewWorker(mem, mem, nil, log).WithClientFactory(
		func(aireview.Reviewer, string, *http.Client) (aireview.Client, error) {
			return fakeModelAPI{`{"suggestion":"likely_false_positive","confidence":0.93,"rationale":"a sample"}`}, nil
		})
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).WithAIReview(mem, w)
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
	code, body := req(t, ts, "POST", "/api/ai-reviewers", adminTok, localReviewer)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var r reviewerJSON
	mustJSON(t, body, &r)
	if r.ID == 0 || r.BaseURL != "http://ollama:11434/v1" || r.DailyBudget != aireview.DefaultDailyBudget ||
		r.PromptVersion != aireview.BuiltinPromptVersion || r.Enabled {
		t.Fatalf("created = %+v", r)
	}
	path := fmt.Sprintf("/api/ai-reviewers/%d", r.ID)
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
	if code, body := req(t, ts, "POST", "/api/ai-reviewers", adminTok, claude); code != http.StatusConflict {
		t.Errorf("second enabled: %d %s", code, body)
	}
	claude["enabled"] = false
	code, body = req(t, ts, "POST", "/api/ai-reviewers", adminTok, claude)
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
		if code, body := req(t, ts, "POST", "/api/ai-reviewers", adminTok, bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d %s", bad, code, body)
		}
	}
	if code, body := req(t, ts, "GET", "/api/ai-reviewers", adminTok, nil); code != http.StatusOK || strings.Count(string(body), `"id"`) != 2 {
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
		if code, _ := req(t, ts, m, "/api/ai-reviewers", revTok, localReviewer); code != http.StatusForbidden {
			t.Errorf("%s by a reviewer: %d", m, code)
		}
	}
}

func TestAPI_AIReviewerTest(t *testing.T) {
	ts, mem, _, _ := newAIAPI(t)
	code, body := req(t, ts, "POST", "/api/ai-reviewers", adminTok, localReviewer)
	var r reviewerJSON
	mustJSON(t, body, &r)
	code, body = req(t, ts, "POST", fmt.Sprintf("/api/ai-reviewers/%d/test", r.ID), adminTok, nil)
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
	path := fmt.Sprintf("/api/repos/%d/ai-reviews", repo)

	// No enabled reviewer: 409.
	if code, body := req(t, ts, "POST", path, revTok, map[string]string{"leak_id": leak}); code != http.StatusConflict {
		t.Errorf("without reviewer: %d %s", code, body)
	}
	on := map[string]any{}
	for k, v := range localReviewer {
		on[k] = v
	}
	on["enabled"] = true
	if code, body := req(t, ts, "POST", "/api/ai-reviewers", adminTok, on); code != http.StatusCreated {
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
	_ = json.Unmarshal(body, &got)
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
	if code, _ := req(t, ts, "GET", "/api/repos/999/ai-reviews", viewTok, nil); code != http.StatusNotFound {
		t.Errorf("unknown repo: %d", code)
	}
}

func TestAPI_AIReviewOff(t *testing.T) {
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	ts := httptest.NewServer(web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).Handler())
	defer ts.Close()
	if code, _ := req(t, ts, "GET", "/api/ai-reviewers", adminTok, nil); code != http.StatusServiceUnavailable {
		t.Errorf("off: %d", code)
	}
}
