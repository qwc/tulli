package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
	"codeberg.org/qwc/tulli/internal/web"
)

func secretItem(repo int64, leak string) map[string]any {
	return map[string]any{"kind": "secret", "repo_id": repo, "leak_id": leak}
}

// newBulkAPI: an API server whose audit log the test can read.
func newBulkAPI(t *testing.T) (*httptest.Server, *store.Mem, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	ts := httptest.NewServer(web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).Handler())
	t.Cleanup(ts.Close)
	return ts, mem, buf
}

func countAudit(t *testing.T, buf *syncBuf, action string) int {
	n := 0
	for _, m := range auditLines(t, buf.String()) {
		if m["event.action"] == action {
			n++
		}
	}
	return n
}

func TestAPI_BulkWaiveAcrossRepos(t *testing.T) {
	ts, mem, buf := newBulkAPI(t)
	ctx := context.Background()
	a := seedSecrets(t, mem) // open: leakOpen; leakAcked confirmed; leakWaive waived
	b, _ := mem.UpsertRepo(ctx, "https://github.com/acme/other.git", "/m/other.git")
	scanID, _ := mem.InsertScan(ctx, b, "gitleaks", "refs/heads/main", "")
	const leakB, leakNew = "000000000000000000000000000000b1", "000000000000000000000000000000b2"
	for _, l := range []string{leakB, leakNew} {
		mem.InsertFinding(ctx, scanID, b, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: "HIGH",
			RuleID: "r", FilePath: "test/x", Commit: "c", Fingerprint: "fp-" + l, LeakID: l})
	}
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")

	body := map[string]any{"decision": "waive", "reason": "test fixtures",
		"items": []any{secretItem(a, leakOpen), secretItem(b, leakB), secretItem(b, leakB)}} // duplicate: once
	if code, _ := req(t, ts, "POST", "/api/v1/triage/bulk", viewer, body); code != http.StatusForbidden {
		t.Errorf("viewer = %d, want 403", code)
	}
	code, raw := req(t, ts, "POST", "/api/v1/triage/bulk", rev, body)
	var res struct {
		Count     int `json:"count"`
		Overrides []struct {
			ID     int64  `json:"id"`
			LeakID string `json:"leak_id"`
			Ref    string `json:"ref"`
		} `json:"overrides"`
	}
	mustJSON(t, raw, &res)
	if code != http.StatusOK || res.Count != 2 || len(res.Overrides) != 2 || res.Overrides[0].Ref != "" {
		t.Fatalf("bulk = %d %s", code, raw)
	}
	if fps, _ := mem.OverriddenFingerprints(ctx, b, "refs/heads/main"); len(fps) != 1 || fps[0] != verdict.LeakOverrideKey(leakB) {
		t.Errorf("repo b waivers = %v", fps)
	}
	// Explicit selection: the leak that was not ticked is still open.
	_, raw = req(t, ts, "GET", "/api/v1/triage?kind=secret", rev, nil)
	if !strings.Contains(string(raw), leakNew) || strings.Contains(string(raw), leakB) || strings.Contains(string(raw), leakOpen) {
		t.Errorf("queue after bulk = %s", raw)
	}
	// Recorded one by one, plus one bulk event.
	if n := countAudit(t, buf, "finding-waive"); n != 2 {
		t.Errorf("%d finding-waive events, want 2", n)
	}
	if n := countAudit(t, buf, "triage-bulk"); n != 1 {
		t.Errorf("%d triage-bulk events, want 1", n)
	}
}

// All or nothing: one item that is no longer open refuses the whole request.
func TestAPI_BulkValidation(t *testing.T) {
	ts, mem := newAPI(t)
	a := seedSecrets(t, mem)
	_, cveItem := seedTriageItem(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	before, _ := mem.OverridesForRepo(context.Background(), a)

	many := make([]any, 501)
	for i := range many {
		many[i] = secretItem(a, leakOpen)
	}
	for name, c := range map[string]struct {
		body    map[string]any
		invalid string
	}{
		"confirmed leak":   {map[string]any{"decision": "waive", "reason": "x", "items": []any{secretItem(a, leakOpen), secretItem(a, leakAcked)}}, `"field":"items[1]"`},
		"waived leak":      {map[string]any{"decision": "confirm", "reason": "x", "items": []any{secretItem(a, leakWaive), secretItem(a, leakOpen)}}, `"field":"items[0]"`},
		"other repo":       {map[string]any{"decision": "waive", "reason": "x", "items": []any{secretItem(999, leakOpen)}}, `"field":"items[0]"`},
		"bad leak":         {map[string]any{"decision": "waive", "reason": "x", "items": []any{secretItem(a, "XYZ")}}, `"field":"items[0]"`},
		"wrong kind":       {map[string]any{"decision": "waive", "reason": "x", "items": []any{secretItem(a, leakOpen), map[string]any{"kind": "cve", "id": cveItem}}}, `"field":"items[1]"`},
		"decided cve":      {map[string]any{"decision": "dismiss", "items": []any{map[string]any{"kind": "cve", "id": 999}}}, `"field":"items[0]"`},
		"no reason":        {map[string]any{"decision": "waive", "items": []any{secretItem(a, leakOpen)}}, ""},
		"bad decision":     {map[string]any{"decision": "approve", "items": []any{secretItem(a, leakOpen)}}, ""},
		"nothing selected": {map[string]any{"decision": "dismiss", "items": []any{}}, ""},
		"too many":         {map[string]any{"decision": "waive", "reason": "x", "items": many}, ""},
	} {
		code, raw := req(t, ts, "POST", "/api/v1/triage/bulk", rev, c.body)
		if code != http.StatusBadRequest || !strings.Contains(string(raw), c.invalid) {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	if after, _ := mem.OverridesForRepo(context.Background(), a); len(after) != len(before) {
		t.Errorf("a refused bulk request wrote waivers: %+v", after)
	}
	if acks, _ := mem.ListAcks(context.Background(), a); len(acks) != 1 {
		t.Errorf("a refused bulk request wrote acknowledgements: %+v", acks)
	}
	if items, _ := mem.ListPendingTriage(context.Background()); len(items) != 1 {
		t.Error("a refused bulk request decided the CVE")
	}
}

func TestAPI_BulkConfirmAndCVEs(t *testing.T) {
	ts, mem := newAPI(t)
	a := seedSecrets(t, mem)
	repoID, cveItem := seedTriageItem(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	code, raw := req(t, ts, "POST", "/api/v1/triage/bulk", rev, map[string]any{"decision": "confirm", "reason": "rotated", "items": []any{secretItem(a, leakOpen)}})
	if code != http.StatusOK || !strings.Contains(string(raw), `"acks"`) {
		t.Fatalf("confirm = %d %s", code, raw)
	}
	verdict.RecomputeRepo(context.Background(), mem, a)
	if v, _ := mem.ResolveVerdict(context.Background(), a); len(v.HiddenRefs) != 1 {
		t.Errorf("confirming in bulk unblocked: hidden %v", v.HiddenRefs)
	}
	code, raw = req(t, ts, "POST", "/api/v1/triage/bulk", rev, map[string]any{"decision": "quarantine", "items": []any{map[string]any{"kind": "cve", "id": cveItem}}})
	var res struct {
		CVEs []struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"cves"`
	}
	json.Unmarshal(raw, &res)
	if code != http.StatusOK || len(res.CVEs) != 1 || res.CVEs[0].Status != "QUARANTINED" {
		t.Fatalf("quarantine = %d %s", code, raw)
	}
	if active, _, _ := mem.ActiveManualBlock(context.Background(), repoID, "refs/heads/main"); !active {
		t.Error("bulk quarantine wrote no manual block")
	}
}

func TestUI_BulkForm(t *testing.T) {
	ts, mem := newAPI(t)
	a := seedSecrets(t, mem)
	_, cveItem := seedTriageItem(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	c := browserLogin(t, ts, rev)
	_, body := getBody(t, c, ts.URL+"/triage?kind=secret")
	for _, want := range []string{`<form id="bulk" method="post" action="/triage/bulk"`,
		`form="bulk" name="item" value="s:` + itoa(a) + `:leak:` + leakOpen + `"`, `name="return" value="/triage?kind=secret"`} {
		if !strings.Contains(body, want) {
			t.Errorf("triage page lacks %q", want)
		}
	}
	if _, body := getBody(t, c, ts.URL+"/triage"); !strings.Contains(body, `value="c:`+itoa(cveItem)+`"`) {
		t.Error("no checkbox for the CVE match")
	}
	item := "s:" + itoa(a) + ":leak:" + leakOpen

	// Without CSRF: refused, nothing written.
	resp, _ := c.PostForm(ts.URL+"/triage/bulk", url.Values{"decision": {"waive"}, "reason": {"x"}, "item": {item}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("no csrf = %d, want 403", resp.StatusCode)
	}
	// A refused selection re-renders the queue with the reason.
	resp, _ = postForm(t, c, ts, "/triage/bulk", url.Values{"decision": {"waive"}, "reason": {"x"},
		"item": {item, "s:" + itoa(a) + ":leak:" + leakAcked}, "return": {"/triage?kind=secret"}})
	page := readBody(t, resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, "nothing was decided") || !strings.Contains(page, "item 2") {
		t.Errorf("refused bulk = %d", resp.StatusCode)
	}
	if ovs, _ := mem.OverridesForRepo(context.Background(), a); len(ovs) != 1 {
		t.Fatalf("refused bulk wrote: %+v", ovs)
	}
	resp, _ = postForm(t, c, ts, "/triage/bulk", url.Values{"decision": {"waive"}, "reason": {"fixtures"},
		"item": {item}, "return": {"/triage?kind=secret"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/triage?kind=secret" {
		t.Errorf("bulk form = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if ovs, _ := mem.OverridesForRepo(context.Background(), a); len(ovs) != 2 {
		t.Errorf("bulk form wrote %d waivers, want 2", len(ovs))
	}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			return sb.String()
		}
	}
}
