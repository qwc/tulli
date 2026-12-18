package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/retention"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// API v1 conventions (spec §5.8).

type problemOut struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Errors []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
	} `json:"errors"`
}

// rawReq sends a raw body and returns status, content type and body.
func rawReq(t *testing.T, base, method, path, token, body string) (int, string, []byte) {
	t.Helper()
	r, _ := http.NewRequest(method, base+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	checkResponse(t, method, path, resp.StatusCode, resp.Header.Get("Content-Type"), b)
	return resp.StatusCode, resp.Header.Get("Content-Type"), b
}

func mustProblem(t *testing.T, ctype string, raw []byte, status int) problemOut {
	t.Helper()
	if ctype != "application/problem+json" {
		t.Errorf("content type = %q, want application/problem+json (%s)", ctype, raw)
	}
	var p problemOut
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("not JSON: %s", raw)
	}
	if p.Status != status || p.Type != "about:blank" || p.Title != http.StatusText(status) || p.Detail == "" {
		t.Errorf("problem = %+v, want status %d with title and detail", p, status)
	}
	return p
}

func TestAPIv1_OldPathsAreGone(t *testing.T) {
	ts, _ := newAPI(t)
	for _, p := range []string{"/api/repos", "/api/settings", "/api/webhooks"} {
		if code, _, _ := rawReq(t, ts.URL, "GET", p, adminTok, ""); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, code)
		}
	}
	if code, _, _ := rawReq(t, ts.URL, "GET", "/api/v1/repos", adminTok, ""); code != http.StatusOK {
		t.Errorf("GET /api/v1/repos = %d", code)
	}
}

func TestAPIv1_Problems(t *testing.T) {
	ts, _ := newAPI(t)
	_, viewer := mkUser(t, ts, "vio", "viewer", "human")

	code, ct, raw := rawReq(t, ts.URL, "GET", "/api/v1/repos", "", "")
	mustProblem(t, ct, raw, http.StatusUnauthorized)
	if code != http.StatusUnauthorized {
		t.Errorf("no token = %d", code)
	}
	_, ct, raw = rawReq(t, ts.URL, "GET", "/api/v1/webhooks", viewer, "")
	mustProblem(t, ct, raw, http.StatusForbidden)
	_, ct, raw = rawReq(t, ts.URL, "GET", "/api/v1/webhooks/999", adminTok, "")
	mustProblem(t, ct, raw, http.StatusNotFound)

	hook := `{"name":"dup","format":"json","url":"https://hooks.example/x","events":["audit"],"enabled":true}`
	if code, _, raw := rawReq(t, ts.URL, "POST", "/api/v1/webhooks", adminTok, hook); code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", code, raw)
	}
	_, ct, raw = rawReq(t, ts.URL, "POST", "/api/v1/webhooks", adminTok, hook)
	mustProblem(t, ct, raw, http.StatusConflict)

	// A field the object does not have.
	_, ct, raw = rawReq(t, ts.URL, "POST", "/api/v1/webhooks", adminTok, `{"name":"x","colour":"red"}`)
	p := mustProblem(t, ct, raw, http.StatusBadRequest)
	if len(p.Errors) != 1 || p.Errors[0].Field != "colour" || p.Errors[0].Message != "unknown field" {
		t.Errorf("unknown field errors = %+v", p.Errors)
	}
	// A value of the wrong type.
	_, ct, raw = rawReq(t, ts.URL, "POST", "/api/v1/webhooks", adminTok, `{"name":"x","enabled":"yes"}`)
	p = mustProblem(t, ct, raw, http.StatusBadRequest)
	if len(p.Errors) != 1 || p.Errors[0].Field != "enabled" || p.Errors[0].Message != "must be true or false" {
		t.Errorf("type errors = %+v", p.Errors)
	}
	// An empty body.
	_, ct, raw = rawReq(t, ts.URL, "POST", "/api/v1/webhooks", adminTok, "")
	mustProblem(t, ct, raw, http.StatusBadRequest)
}

type pageOut struct {
	Items []struct {
		ID int64 `json:"id"`
	} `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

func TestAPIv1_Paging(t *testing.T) {
	ts, mem := newAPI(t)
	var want []int64
	for i := range 5 {
		id, err := mem.UpsertRepo(context.Background(), fmt.Sprintf("https://example.org/r%d.git", i), fmt.Sprintf("/m/r%d.git", i))
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, id)
	}

	var got []int64
	path := "/api/v1/repos?limit=2"
	pages := 0
	for {
		code, raw := req(t, ts, "GET", path, adminTok, nil)
		var p pageOut
		if code != http.StatusOK || json.Unmarshal(raw, &p) != nil {
			t.Fatalf("GET %s = %d %s", path, code, raw)
		}
		pages++
		if len(p.Items) > 2 {
			t.Fatalf("page of %d items with limit 2", len(p.Items))
		}
		for _, it := range p.Items {
			got = append(got, it.ID)
		}
		if p.NextCursor == nil {
			break
		}
		path = "/api/v1/repos?limit=2&cursor=" + *p.NextCursor
		if pages > 5 {
			t.Fatal("paging does not end")
		}
	}
	if pages != 3 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("pages = %d, ids = %v, want 3 pages of %v", pages, got, want)
	}

	// Without limit: everything (under the default) on one page.
	code, raw := req(t, ts, "GET", "/api/v1/repos", adminTok, nil)
	var all pageOut
	if code != http.StatusOK || json.Unmarshal(raw, &all) != nil || len(all.Items) != 5 || all.NextCursor != nil {
		t.Errorf("default page = %d %s", code, raw)
	}

	for _, q := range []string{"limit=0", "limit=501", "limit=x", "cursor=nonsense", "cursor=aWQ6LTE"} {
		_, ct, raw := rawReq(t, ts.URL, "GET", "/api/v1/repos?"+q, adminTok, "")
		p := mustProblem(t, ct, raw, http.StatusBadRequest)
		if len(p.Errors) != 1 || !strings.HasPrefix(q, p.Errors[0].Field+"=") {
			t.Errorf("?%s: errors = %+v", q, p.Errors)
		}
	}
}

// Configuration lists come whole, in the same envelope.
func TestAPIv1_UnpagedListsHaveTheEnvelope(t *testing.T) {
	ts, _ := newAPI(t)
	for _, p := range []string{"/api/v1/webhooks", "/api/v1/teams", "/api/v1/repo-rules", "/api/v1/robots", "/api/v1/oidc-providers", "/api/v1/triage"} {
		code, raw := req(t, ts, "GET", p, adminTok, nil)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d %s", p, code, raw)
			continue
		}
		var l struct {
			Items      json.RawMessage `json:"items"`
			NextCursor *string         `json:"next_cursor"`
		}
		if json.Unmarshal(raw, &l) != nil || string(l.Items) != "[]" || l.NextCursor != nil || !strings.Contains(string(raw), `"next_cursor":null`) {
			t.Errorf("GET %s = %s, want {\"items\": [], \"next_cursor\": null}", p, raw)
		}
	}
}

// The domain validators name the field they refuse (spec §5.8), so a client
// such as Terraform can point at the attribute.
func TestAPIv1_ValidatorFieldErrors(t *testing.T) {
	ts, _ := newFullAPI(t)
	cases := []struct {
		method, path, body, field string
	}{
		{"POST", "/api/v1/webhooks", `{"name":"x","format":"json","url":"https://h.example/x","events":["audit","nope"]}`, "events[1]"},
		{"POST", "/api/v1/webhooks", `{"name":"","format":"json","url":"https://h.example/x","events":["audit"]}`, "name"},
		{"POST", "/api/v1/teams", `{"name":"t","members":[]}`, ""}, // valid: control
		{"POST", "/api/v1/repo-rules", `{"team_id":1,"pattern":"*/x","role":"reviewer"}`, "pattern"},
		{"POST", "/api/v1/robots", `{"name":"ci","role":"boss"}`, "role"},
		{"POST", "/api/v1/oidc-providers", `{"slug":"Bad Slug","name":"x","type":"oidc","client_id":"c","secret_ref":"env:TULLI_OIDC_SECRET_X"}`, "slug"},
		{"POST", "/api/v1/ai-waive-rules", `{"name":"r","rule_ids":[],"path_classes":["docs"],"min_confidence":0.9,"daily_limit":5}`, "rule_ids"},
		{"PUT", "/api/v1/settings/refresh_cooldown", `{"value":"soon"}`, "value"},
	}
	for _, c := range cases {
		code, ct, raw := rawReq(t, ts.URL, c.method, c.path, adminTok, c.body)
		if c.field == "" {
			if code >= 300 {
				t.Errorf("%s %s control = %d %s", c.method, c.path, code, raw)
			}
			continue
		}
		p := mustProblem(t, ct, raw, http.StatusBadRequest)
		if len(p.Errors) != 1 || p.Errors[0].Field != c.field || p.Errors[0].Message != p.Detail {
			t.Errorf("%s %s: errors = %+v, want field %q with the detail as message", c.method, c.path, p.Errors, c.field)
		}
	}
}

// newFullAPI is a server with every optional part wired: runtime settings
// and the AI stores (no worker).
func newFullAPI(t *testing.T) (*httptest.Server, *store.Mem) {
	t.Helper()
	mem := store.NewMem()
	l, err := settings.NewLayered(mem, settings.Start{}, false, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger()).
		WithSettings(l).WithAIReview(mem, nil).WithAIAutoWaive(mem).
		WithFetchPurge(retention.New(mem, l.FetchRetention, discardLogger()).Sweep)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem
}
