package httpsrv

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
)

type fakeNotices struct {
	stale map[string]string  // token → message
	warn  map[int64][]string // user → warning lines
	calls int                // GitWarning lookups
}

func (f *fakeNotices) StaleByToken(_ context.Context, tok string) (string, bool) {
	m, ok := f.stale[tok]
	return m, ok
}

func (f *fakeNotices) GitWarning(_ context.Context, uid int64) []string {
	f.calls++
	return f.warn[uid]
}

// A token whose owner the sign-in window disabled gets the explanation: an
// ERR pkt-line at info/refs (status 200, so git prints it), 403 elsewhere.
// Never 401 (git would erase the stored token) and never the gate.
func TestServeRepos_StaleTokenExplained(t *testing.T) {
	const msg = "tulli: your access ended on 2027-01-13 because you have not signed in for 30 days. Sign in at https://t.example/login to restore it."
	g := &fakeGate{admitFn: allow("/m/x.git")}
	h := &fakeHandoff{}
	srv := New(g, fakeAuth{}, h, discardLogger()).WithNotices(&fakeNotices{stale: map[string]string{"stale": msg}})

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

// v2Handoff answers like git http-backend does to a protocol v2 fetch.
type v2Handoff struct{ called bool }

const v2Resp = "000dpackfile\n" + "0009\x01PACK" + "0000"

func (h *v2Handoff) Serve(w http.ResponseWriter, _ *http.Request, _, _ string) {
	h.called = true
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, v2Resp)
}

// The warning before the window closes rides a band-2 packet in the response
// of a protocol v2 fetch by that person; nothing else is touched or looked up.
func TestServeRepos_WindowWarningInV2Fetch(t *testing.T) {
	lines := []string{"tulli: your access ends on 2027-01-13 (no sign-in for 23 days).", "tulli: sign in at https://t.example/login to keep git working."}
	n := &fakeNotices{warn: map[int64][]string{7: lines}}
	authr := fakeAuth{tokens: map[string]auth.Identity{
		"pat": {UserID: 7, Login: "pat", Kind: auth.KindHuman, Scopes: []auth.Scope{auth.ScopeGit}},
		"sam": {UserID: 8, Login: "sam", Kind: auth.KindHuman, Scopes: []auth.Scope{auth.ScopeGit}},
	}}
	h := &v2Handoff{}
	srv := New(&fakeGate{admitFn: allow("/m/x.git")}, authr, h, discardLogger()).WithNotices(n)

	fetch := func(method, path, tok, proto string) string {
		req := httptest.NewRequest(method, path, strings.NewReader("0014command=fetch\n0000"))
		if tok != "" {
			req.SetBasicAuth("x", tok)
		}
		if proto != "" {
			req.Header.Set("Git-Protocol", proto)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr.Body.String()
	}
	const up = "/repos/github.com/o/r/git-upload-pack"
	notice := "\x02" + strings.Join(lines, "\n") + "\n"
	want := "000dpackfile\n" + "0009\x01PACK" + fmt.Sprintf("%04x", len(notice)+4) + notice + "0000"
	if got := fetch("POST", up, "pat", "version=2"); got != want {
		t.Errorf("v2 fetch by pat:\n got %q\nwant %q", got, want)
	}
	if n.calls != 1 {
		t.Errorf("lookups = %d, want 1", n.calls)
	}

	// Another person, anonymous, protocol v0/v1, info/refs: untouched.
	for _, c := range []struct{ method, path, tok, proto string }{
		{"POST", up, "sam", "version=2"},
		{"POST", up, "", "version=2"},
		{"POST", up, "pat", ""},
		{"POST", up, "pat", "version=1"},
		{"GET", "/repos/github.com/o/r/info/refs?service=git-upload-pack", "pat", "version=2"},
	} {
		if got := fetch(c.method, c.path, c.tok, c.proto); got != v2Resp {
			t.Errorf("%+v: response changed: %q", c, got)
		}
	}
	if n.calls != 2 { // only sam's v2 fetch looked one up (and got none)
		t.Errorf("lookups = %d, want 2", n.calls)
	}
}
