package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
	"codeberg.org/qwc/tulli/internal/web"
)

type fakeRescanner struct {
	mu      sync.Mutex
	pending map[int64]string
	calls   int
}

func (f *fakeRescanner) Rescan(id int64, path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.pending[id]; ok {
		return false
	}
	f.pending[id] = path
	return true
}

func (f *fakeRescanner) RescanPending(id int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.pending[id]
	return ok
}

func newRescanAPI(t *testing.T, rs web.Rescanner) (*httptest.Server, *store.Mem) {
	t.Helper()
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger())
	if rs != nil {
		srv.WithRescanner(rs)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem
}

func TestAPI_Rescan(t *testing.T) {
	rs := &fakeRescanner{pending: map[int64]string{}}
	ts, mem := newRescanAPI(t, rs)
	id, _ := mem.UpsertRepo(context.Background(), "https://h/o/r", "/m/r.git")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	path := "/api/v1/repos/" + itoa(id) + "/rescan"

	if code, _ := req(t, ts, "POST", path, viewer, nil); code != http.StatusForbidden {
		t.Errorf("viewer rescan = %d, want 403", code)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/repos/999/rescan", rev, nil); code != http.StatusNotFound {
		t.Errorf("unknown repo = %d, want 404", code)
	}
	code, body := req(t, ts, "POST", path, rev, nil)
	if code != http.StatusAccepted || !strings.Contains(string(body), `"queued":true`) || rs.pending[id] != "/m/r.git" {
		t.Fatalf("rescan = %d %s, pending %v", code, body, rs.pending)
	}
	if code, body := req(t, ts, "POST", path, rev, nil); code != http.StatusAccepted || !strings.Contains(string(body), `"queued":false`) {
		t.Errorf("second rescan = %d %s, want 202 queued:false (idempotent)", code, body)
	}
	if _, body := req(t, ts, "GET", "/api/v1/repos/"+itoa(id), rev, nil); !strings.Contains(string(body), `"rescan_pending":true`) {
		t.Errorf("repo API lacks rescan_pending: %s", body)
	}

	ts2, mem2 := newRescanAPI(t, nil)
	id2, _ := mem2.UpsertRepo(context.Background(), "https://h/o/r", "/m/r.git")
	if code, _ := req(t, ts2, "POST", "/api/v1/repos/"+itoa(id2)+"/rescan", adminTok, nil); code != http.StatusServiceUnavailable {
		t.Errorf("without a rescanner = %d, want 503", code)
	}
}

func TestUI_RescanButton(t *testing.T) {
	rs := &fakeRescanner{pending: map[int64]string{}}
	ts, mem := newRescanAPI(t, rs)
	ctx := context.Background()
	id, _ := mem.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	scanID, _ := mem.InsertScan(ctx, id, "gitleaks", "RANGE", "")
	mem.InsertFinding(ctx, scanID, id, "refs/heads/main", verdict.Finding{Scanner: "gitleaks", Severity: "HIGH", Fingerprint: "fp", Commit: "c"})
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	c := browserLogin(t, ts, rev)

	if _, body := getBody(t, c, ts.URL+"/repos/"+itoa(id)); !strings.Contains(body, `action="/repos/`+itoa(id)+`/rescan"><input type="hidden" name="csrf"`) {
		t.Fatalf("no rescan form with a csrf field:\n%s", body)
	}
	resp, err := postForm(t, c, ts, "/repos/"+itoa(id)+"/rescan", url.Values{})
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("rescan form = %v %v", resp, err)
	}
	resp.Body.Close()
	_, body := getBody(t, c, ts.URL+"/repos/"+itoa(id))
	if !strings.Contains(body, "A full rescan is running") || strings.Contains(body, "/rescan\"><input") {
		t.Errorf("want the running banner and no second button:\n%s", body)
	}
}
