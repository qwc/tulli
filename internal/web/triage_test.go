package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

const (
	leakOpen  = "0000000000000000000000000000000a"
	leakAcked = "0000000000000000000000000000000b"
	leakWaive = "0000000000000000000000000000000c"
)

// seedSecrets: a repo with three leaks: open, confirmed, waived.
func seedSecrets(t *testing.T, mem *store.Mem) int64 {
	t.Helper()
	ctx := context.Background()
	id, _ := mem.UpsertRepo(ctx, "https://github.com/acme/leaky.git", "/m/leaky.git")
	scanID, _ := mem.InsertScan(ctx, id, "gitleaks", "RANGE", "")
	for i, l := range []string{leakOpen, leakAcked, leakWaive} {
		path := []string{"docs/setup.md", "cfg/prod.env", "test/fixture.txt"}[i]
		if err := mem.InsertFinding(ctx, scanID, id, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: "HIGH",
			RuleID: "aws-access-token", FilePath: path, Line: 3, Commit: "c" + l[31:], Fingerprint: "fp-" + l[31:], LeakID: l}); err != nil {
			t.Fatal(err)
		}
	}
	mem.PutAck(ctx, id, verdict.LeakOverrideKey(leakAcked), "rotated", "ann")
	mem.InsertOverride(ctx, id, "", verdict.LeakOverrideKey(leakWaive), "fixture", "ann")
	if err := verdict.RecomputeRepo(ctx, mem, id); err != nil {
		t.Fatal(err)
	}
	return id
}

type triageJSON struct {
	Counts struct{ Secrets, CVEs, Held int } `json:"counts"`
	Repos  []struct {
		RepoID  int64  `json:"repo_id"`
		Repo    string `json:"repo"`
		Worst   string `json:"worst_severity"`
		Secrets []struct {
			LeakID string `json:"leak_id"`
		} `json:"secrets"`
		CVEs []struct {
			Package string `json:"package"`
		} `json:"cves"`
		Held []json.RawMessage `json:"held"`
	} `json:"items"`
}

func TestAPI_TriageByRepoWithFilters(t *testing.T) {
	ts, mem := newAPI(t)
	secrets := seedSecrets(t, mem)
	cveRepo, _ := seedTriageItem(t, mem)
	heldRepo, _, _ := seedUpdates(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")

	if code, _ := req(t, ts, "GET", "/api/v1/triage", viewer, nil); code != http.StatusForbidden {
		t.Errorf("viewer triage = %d, want 403", code)
	}
	get := func(q string) triageJSON {
		t.Helper()
		code, body := req(t, ts, "GET", "/api/v1/triage"+q, rev, nil)
		if code != http.StatusOK {
			t.Fatalf("GET /api/v1/triage%s = %d %s", q, code, body)
		}
		var out triageJSON
		mustJSON(t, body, &out)
		return out
	}

	all := get("")
	if all.Counts.Secrets != 1 || all.Counts.CVEs != 1 || all.Counts.Held != 1 || len(all.Repos) != 3 {
		t.Fatalf("all = %+v: want one open secret (confirmed and waived ones are out), one CVE, one held", all)
	}
	for _, r := range all.Repos {
		if r.RepoID == secrets && (len(r.Secrets) != 1 || r.Secrets[0].LeakID != leakOpen) {
			t.Errorf("secrets repo = %+v, want only the open leak", r)
		}
	}
	for q, want := range map[string][]int64{
		"?kind=secret":                  {secrets},
		"?kind=cve":                     {cveRepo},
		"?kind=held":                    {heldRepo},
		"?q=docs/setup":                 {secrets},
		"?q=requests+CVE-2023":          {cveRepo},
		"?q=refs/tags/v1":               {heldRepo},
		"?severity=CRITICAL":            nil, // the CVE's advisory is HIGH; secrets HIGH
		"?repo=" + itoa(cveRepo):        {cveRepo},
		"?q=prod.env":                   nil,                          // only the confirmed leak lives there
		"?kind=bogus&severity=whatever": {secrets, cveRepo, heldRepo}, // unknown values = no filter
	} {
		got := get(q)
		var ids []int64
		for _, r := range got.Repos {
			ids = append(ids, r.RepoID)
		}
		if len(ids) != len(want) {
			t.Errorf("%s: repos %v, want %v", q, ids, want)
			continue
		}
		for _, w := range want {
			found := false
			for _, id := range ids {
				found = found || id == w
			}
			if !found {
				t.Errorf("%s: repos %v, want %v", q, ids, want)
			}
		}
	}
}

// Confirming a secret takes it out of the queue but never unhides the ref
// (security property); undo puts it back. CRUD by ID, validated like waivers.
func TestAPI_AcksCRUD(t *testing.T) {
	ts, mem := newAPI(t)
	id := seedSecrets(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")
	base := "/api/v1/repos/" + itoa(id) + "/acks"

	if code, _ := req(t, ts, "POST", base, viewer, map[string]any{"leak_id": leakOpen, "reason": "x"}); code != http.StatusForbidden {
		t.Errorf("viewer ack = %d, want 403", code)
	}
	for name, body := range map[string]map[string]any{
		"no reason":      {"leak_id": leakOpen},
		"bad leak":       {"leak_id": "XYZ", "reason": "x"},
		"both":           {"leak_id": leakOpen, "fingerprint": "fp", "reason": "x"},
		"neither":        {"reason": "x"},
		"leak smuggling": {"fingerprint": "leak:" + leakOpen, "reason": "x"},
	} {
		if code, b := req(t, ts, "POST", base, rev, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, b)
		}
	}
	if code, _ := req(t, ts, "POST", "/api/v1/repos/999/acks", rev, map[string]any{"leak_id": leakOpen, "reason": "x"}); code != http.StatusNotFound {
		t.Errorf("unknown repo = %d, want 404", code)
	}

	code, body := req(t, ts, "POST", base, rev, map[string]any{"leak_id": leakOpen, "reason": "rotated today"})
	var ack struct {
		ID     int64  `json:"id"`
		LeakID string `json:"leak_id"`
		Reason string `json:"reason"`
		Actor  string `json:"actor"`
	}
	mustJSON(t, body, &ack)
	if code != http.StatusOK || ack.ID == 0 || ack.LeakID != leakOpen || ack.Actor != "rae" {
		t.Fatalf("ack = %d %s", code, body)
	}
	if code, body := req(t, ts, "GET", base+"/"+itoa(ack.ID), viewer, nil); code != http.StatusOK || !strings.Contains(string(body), "rotated today") {
		t.Errorf("GET ack = %d %s", code, body)
	}
	if _, body := req(t, ts, "GET", base, viewer, nil); strings.Count(string(body), `"id"`) != 2 {
		t.Errorf("list = %s, want 2 acks", body)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/triage?kind=secret", rev, nil); code != http.StatusOK {
		t.Fatal(code)
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?kind=secret", rev, nil); strings.Contains(string(body), leakOpen) {
		t.Error("a confirmed leak is still in the queue")
	}
	verdict.RecomputeRepo(context.Background(), mem, id)
	if v, _ := mem.ResolveVerdict(context.Background(), id); len(v.HiddenRefs) != 1 {
		t.Errorf("hidden = %v: confirming must keep the ref blocked", v.HiddenRefs)
	}

	if code, _ := req(t, ts, "DELETE", base+"/"+itoa(ack.ID), rev, nil); code != http.StatusNoContent {
		t.Errorf("delete = %d, want 204", code)
	}
	if code, _ := req(t, ts, "DELETE", base+"/"+itoa(ack.ID), rev, nil); code != http.StatusNotFound {
		t.Errorf("delete again = %d, want 404", code)
	}
	if code, _ := req(t, ts, "GET", base+"/"+itoa(ack.ID), rev, nil); code != http.StatusNotFound {
		t.Errorf("GET deleted = %d, want 404", code)
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?kind=secret", rev, nil); !strings.Contains(string(body), leakOpen) {
		t.Error("undo did not put the leak back in the queue")
	}
}

func TestAPI_TriageDecide(t *testing.T) {
	ts, mem := newAPI(t)
	repoID, item := seedTriageItem(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")
	path := "/api/v1/triage/" + itoa(item)
	if code, _ := req(t, ts, "POST", path, viewer, map[string]any{"decision": "accept"}); code != http.StatusForbidden {
		t.Errorf("viewer = %d, want 403", code)
	}
	if code, _ := req(t, ts, "POST", path, rev, map[string]any{"decision": "shrug"}); code != http.StatusBadRequest {
		t.Errorf("bad decision = %d, want 400", code)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/triage/999", rev, map[string]any{"decision": "accept"}); code != http.StatusNotFound {
		t.Errorf("unknown item = %d, want 404", code)
	}
	code, body := req(t, ts, "POST", path, rev, map[string]any{"decision": "quarantine", "note": "exploitable here"})
	if code != http.StatusOK || !strings.Contains(string(body), `"status":"QUARANTINED"`) {
		t.Fatalf("quarantine = %d %s", code, body)
	}
	if active, _, _ := mem.ActiveManualBlock(context.Background(), repoID, "refs/heads/main"); !active {
		t.Error("quarantine via API wrote no manual block")
	}
	if items, _ := mem.ListPendingTriage(context.Background()); len(items) != 0 {
		t.Errorf("still pending: %+v", items)
	}
}

func TestUI_TriagePage(t *testing.T) {
	ts, mem := newAPI(t)
	seedSecrets(t, mem)
	seedTriageItem(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	c := browserLogin(t, ts, rev)
	_, body := getBody(t, c, ts.URL+"/triage?q=docs&kind=secret")
	for _, want := range []string{"github.com/acme/leaky", "docs/setup.md", `name="leak_id" value="` + leakOpen + `"`,
		"False positive: waive", "Confirmed: keep blocked", `value="docs"`, `name="return" value="/triage?q=docs&amp;kind=secret"`,
		`<option value="secret" selected>`, "data-search="} {
		if !strings.Contains(body, want) {
			t.Errorf("triage page lacks %q", want)
		}
	}
	if strings.Contains(body, "pkg:pypi/requests") || strings.Contains(body, leakAcked) {
		t.Error("filtered page shows a CVE or the confirmed leak")
	}
	// Confirm from the queue: back to the same filtered view.
	resp, err := postForm(t, c, ts, "/repos/1/acks", url.Values{"leak_id": {leakOpen}, "reason": {"rotated"}, "return": {"/triage?q=docs"}})
	if err != nil || resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/triage?q=docs" {
		t.Fatalf("confirm form = %v %v", resp, err)
	}
	resp.Body.Close()
	if _, body := getBody(t, c, ts.URL+"/repos/1"); !strings.Contains(body, "CONFIRMED") || !strings.Contains(body, "Undo confirmation") {
		t.Error("repo page does not show the confirmation")
	}
	resp, _ = postForm(t, c, ts, "/repos/1/acks", url.Values{"leak_id": {leakOpen}, "reason": {"x"}, "return": {"https://evil.example/"}})
	if loc := resp.Header.Get("Location"); loc != "/repos/1" {
		t.Errorf("open redirect: Location %q", loc)
	}
	resp.Body.Close()
}
