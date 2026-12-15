package httpsrv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeNotices map[string]string // token → message

func (f fakeNotices) StaleByToken(_ context.Context, tok string) (string, bool) {
	m, ok := f[tok]
	return m, ok
}

// A token whose owner the sign-in window disabled gets the explanation: an
// ERR pkt-line at info/refs (status 200, so git prints it), 403 elsewhere.
// Never 401 (git would erase the stored token) and never the gate.
func TestServeRepos_StaleTokenExplained(t *testing.T) {
	const msg = "tulli: your access ended on 2027-01-13 because you have not signed in for 30 days. Sign in at https://t.example/login to restore it."
	g := &fakeGate{admitFn: allow("/m/x.git")}
	h := &fakeHandoff{}
	srv := New(g, fakeAuth{}, h, discardLogger()).WithNotices(fakeNotices{"stale": msg})

	get := func(target, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", target, nil)
		req.SetBasicAuth("x", tok)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}
	rr := get("/repos/github.com/o/r/info/refs?service=git-upload-pack", "stale")
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "ERR "+msg) ||
		rr.Header().Get("Content-Type") != "application/x-git-upload-pack-advertisement" {
		t.Errorf("info/refs = %d %q %q", rr.Code, rr.Header().Get("Content-Type"), body)
	}
	if rr.Header().Get("WWW-Authenticate") != "" {
		t.Error("a stale token got an authentication challenge")
	}

	req := httptest.NewRequest("POST", "/repos/github.com/o/r/git-upload-pack", nil)
	req.SetBasicAuth("x", "stale")
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), msg) {
		t.Errorf("upload-pack = %d %q", rr.Code, rr.Body.String())
	}

	// Any other unknown token is still a plain 401.
	if rr := get("/repos/github.com/o/r/info/refs?service=git-upload-pack", "bogus"); rr.Code != http.StatusUnauthorized {
		t.Errorf("unknown token = %d, want 401", rr.Code)
	}
	if g.admitCalls != 0 || h.called {
		t.Errorf("a stale token reached the gate or the backend (admit=%d handoff=%v)", g.admitCalls, h.called)
	}
}
