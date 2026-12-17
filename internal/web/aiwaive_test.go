package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/verdict"
)

var fixturesRule = map[string]any{"name": "fixtures", "rule_ids": []string{"generic-api-key"}, "path_classes": []string{"test"}}

// Full CRUD with stable IDs (IaC guardrail, #50), defaults, validation,
// admins only, audited.
func TestAPI_AIWaiveRulesCRUD(t *testing.T) {
	ts, _, _, buf := newAIAPI(t)
	_, revTok := mkUser(t, ts, "rita", "reviewer", "human")
	if code, _ := req(t, ts, "GET", "/api/v1/ai-waive-rules", revTok, nil); code != http.StatusForbidden {
		t.Errorf("reviewer list: %d", code)
	}
	code, body := req(t, ts, "POST", "/api/v1/ai-waive-rules", adminTok, fixturesRule)
	var r struct {
		ID            int64    `json:"id"`
		Name          string   `json:"name"`
		RuleIDs       []string `json:"rule_ids"`
		MinConfidence float64  `json:"min_confidence"`
		DailyLimit    int      `json:"daily_limit"`
		Enabled       bool     `json:"enabled"`
	}
	_ = json.Unmarshal(body, &r)
	if code != http.StatusCreated || r.ID == 0 || r.MinConfidence != 0.95 || r.DailyLimit != 20 || r.Enabled {
		t.Fatalf("create: %d %s", code, body)
	}
	path := fmt.Sprintf("/api/v1/ai-waive-rules/%d", r.ID)
	if code, _ := req(t, ts, "POST", "/api/v1/ai-waive-rules", adminTok, fixturesRule); code != http.StatusConflict {
		t.Errorf("duplicate: %d", code)
	}
	for name, body := range map[string]map[string]any{
		"wildcard":      {"name": "w", "rule_ids": []string{"*"}, "path_classes": []string{"test"}},
		"no classes":    {"name": "w", "rule_ids": []string{"x"}},
		"low threshold": {"name": "w", "rule_ids": []string{"x"}, "path_classes": []string{"test"}, "min_confidence": 0.5},
	} {
		if code, _ := req(t, ts, "POST", "/api/v1/ai-waive-rules", adminTok, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	put := map[string]any{"name": "fixtures", "rule_ids": []string{"generic-api-key", "jwt"}, "path_classes": []string{"test", "docs"},
		"min_confidence": 0.9, "daily_limit": 5, "enabled": true}
	if code, body := req(t, ts, "PUT", path, adminTok, put); code != http.StatusOK || !strings.Contains(string(body), `"enabled":true`) {
		t.Errorf("put: %d %s", code, body)
	}
	if code, body := req(t, ts, "GET", path, adminTok, nil); code != http.StatusOK || !strings.Contains(string(body), `"jwt"`) ||
		!strings.Contains(string(body), fmt.Sprintf(`"id":%d`, r.ID)) {
		t.Errorf("get: %d %s", code, body)
	}
	if code, _ := req(t, ts, "PUT", "/api/v1/ai-waive-rules/999", adminTok, put); code != http.StatusNotFound {
		t.Errorf("put missing: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete: %d", code)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("get after delete: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete twice: %d", code)
	}
	for _, a := range []string{"ai-waive-rule-create", "ai-waive-rule-update", "ai-waive-rule-delete"} {
		if !strings.Contains(buf.String(), `"event.action":"`+a+`"`) {
			t.Errorf("no audit %s", a)
		}
	}
}

// End to end: a rule waives a reviewed test fixture; the waiver is marked
// AI in the API and on the page, listed, filterable; removing it through
// the API keeps the AI from waiving it again. A person whose display name
// looks like the AI is not taken for it.
func TestAPI_AIAutoWaiveEndToEnd(t *testing.T) {
	ts, mem, w, buf := newAIAPI(t)
	ctx := context.Background()
	repo, _ := mem.UpsertRepo(ctx, "https://example.org/r.git", "/m/r.git")
	leak := "0123456789abcdef0123456789abcdef"
	_ = mem.InsertFinding(ctx, 1, repo, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: verdict.SeverityMedium,
		RuleID: "generic-api-key", FilePath: "test/a_test.go", Commit: "c1", Fingerprint: "fp1", LeakID: leak})
	on := map[string]any{"enabled": true}
	for k, v := range localReviewer {
		on[k] = v
	}
	if code, body := req(t, ts, "POST", "/api/v1/ai-reviewers", adminTok, on); code != http.StatusCreated {
		t.Fatalf("reviewer: %d %s", code, body)
	}
	rule := map[string]any{"enabled": true, "min_confidence": 0.9}
	for k, v := range fixturesRule {
		rule[k] = v
	}
	if code, body := req(t, ts, "POST", "/api/v1/ai-waive-rules", adminTok, rule); code != http.StatusCreated {
		t.Fatalf("rule: %d %s", code, body)
	}
	reviewPath := fmt.Sprintf("/api/v1/repos/%d/ai-reviews", repo)
	if code, body := req(t, ts, "POST", reviewPath, adminTok, map[string]string{"leak_id": leak}); code != http.StatusAccepted {
		t.Fatalf("request: %d %s", code, body)
	}
	w.RunOnce(ctx) // the fake model answers likely_false_positive 0.93

	code, body := req(t, ts, "GET", fmt.Sprintf("/api/v1/repos/%d/overrides?by=ai", repo), adminTok, nil)
	var ovs []struct {
		ID           int64  `json:"id"`
		Ref          string `json:"ref"`
		Actor        string `json:"actor"`
		AI           bool   `json:"ai"`
		AutoWaiverID int64  `json:"auto_waiver_id"`
	}
	_ = json.Unmarshal(items(t, body), &ovs)
	if code != http.StatusOK || len(ovs) != 1 || !ovs[0].AI || ovs[0].Ref != "refs/heads/main" || ovs[0].Actor != "ai:openai/llama3.1:8b" || ovs[0].AutoWaiverID == 0 {
		t.Fatalf("AI overrides: %d %s", code, body)
	}
	if code, body := req(t, ts, "GET", fmt.Sprintf("/api/v1/ai-auto-waivers?repo=%d", repo), adminTok, nil); code != http.StatusOK ||
		!strings.Contains(string(body), `"rule_name":"fixtures"`) || !strings.Contains(string(body), leak) {
		t.Errorf("auto waivers: %d %s", code, body)
	}
	if !strings.Contains(buf.String(), `"tulli.ai.rule":"fixtures"`) {
		t.Error("no audit with the rule")
	}

	// A person named like the AI writes an ordinary waiver.
	_, _ = mem.PutOverride(ctx, repo, "refs/heads/dev", "fp-other", "looks like a test", "ai:openai/llama3.1:8b")
	if _, body := req(t, ts, "GET", fmt.Sprintf("/api/v1/repos/%d/overrides?by=ai", repo), adminTok, nil); strings.Count(string(body), `"id"`) != 1 {
		t.Errorf("a human waiver taken for the AI's: %s", body)
	}

	c := browserLogin(t, ts, adminTok)
	if _, html := getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d", repo)); !strings.Contains(html, ">AI</span>") || !strings.Contains(html, "waived by AI only") {
		t.Error("repo page: no AI badge or filter")
	}
	if _, html := getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d?waivers=ai", repo)); !strings.Contains(html, "1 by AI") || strings.Contains(html, "fp-other") {
		t.Error("repo page filter: wrong waivers")
	}
	if _, html := getBody(t, c, ts.URL+"/ai-waive-rules"); !strings.Contains(html, "Recent automatic waivers") || !strings.Contains(html, "example.org/r.git") {
		t.Error("rules page: no recent waiver")
	}

	// Removing it brings the finding back for good.
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("/api/v1/repos/%d/overrides/%d", repo, ovs[0].ID), adminTok, nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	if code, body := req(t, ts, "POST", reviewPath, adminTok, map[string]string{"leak_id": leak}); code != http.StatusAccepted {
		t.Fatalf("request again: %d %s", code, body)
	}
	w.RunOnce(ctx)
	if _, body := req(t, ts, "GET", fmt.Sprintf("/api/v1/repos/%d/overrides?by=ai", repo), adminTok, nil); string(items(t, body)) != "[]" {
		t.Errorf("waived again after removal: %s", body)
	}
}

// The admin pages: create, edit, delete; a bad form keeps its values.
func TestUI_AIWaiveRulePages(t *testing.T) {
	ts, mem, _, _ := newAIAPI(t)
	ctx := context.Background()
	_, revTok := mkUser(t, ts, "rita", "reviewer", "human")
	if code, _ := getBody(t, browserLogin(t, ts, revTok), ts.URL+"/ai-waive-rules"); code != http.StatusForbidden {
		t.Errorf("reviewer: %d", code)
	}
	c := browserLogin(t, ts, adminTok)
	if code, html := getBody(t, c, ts.URL+"/ai-waive-rules"); code != http.StatusOK || !strings.Contains(html, "the AI only suggests") {
		t.Fatalf("GET: %d", code)
	}
	form := url.Values{"name": {"fixtures"}, "rule_ids": {"generic-api-key jwt"}, "path_class": {"test", "docs"},
		"min_confidence": {"0.97"}, "daily_limit": {"7"}}
	bad := url.Values{"name": {"fixtures"}, "rule_ids": {"generic-*"}, "path_class": {"test"}, "min_confidence": {"0.97"}, "daily_limit": {"7"}}
	resp, err := postForm(t, c, ts, "/ai-waive-rules", bad)
	if err != nil {
		t.Fatal(err)
	}
	if page := readAll(resp); resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, "generic-*") {
		t.Errorf("bad form: %d", resp.StatusCode)
	}
	resp, err = postForm(t, c, ts, "/ai-waive-rules", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	rules, _ := mem.ListAIWaiveRules(ctx)
	if resp.StatusCode != http.StatusSeeOther || len(rules) != 1 || rules[0].Enabled || rules[0].MinConfidence != 0.97 ||
		rules[0].DailyLimit != 7 || len(rules[0].RuleIDs) != 2 || len(rules[0].PathClasses) != 2 {
		t.Fatalf("create: %d %+v", resp.StatusCode, rules)
	}
	loc := resp.Header.Get("Location")
	form.Set("enabled", "on")
	resp, err = postForm(t, c, ts, loc, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if r, _, _ := mem.AIWaiveRuleByID(ctx, rules[0].ID); !r.Enabled {
		t.Errorf("update: %+v", r)
	}
	if code, html := getBody(t, c, ts.URL+loc); code != http.StatusOK || !strings.Contains(html, `value="0.97"`) {
		t.Errorf("edit page: %d", code)
	}
	resp, err = postForm(t, c, ts, loc+"/delete", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rules, _ := mem.ListAIWaiveRules(ctx); len(rules) != 0 {
		t.Errorf("delete left %+v", rules)
	}
}
